use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::future::{self, Future, Ready};
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant, SystemTime};

use aioduct::__fuzz::chunk_download::response_new;
use aioduct::__fuzz::http_date::{assemble_http_date, format_imf_fixdate};
use aioduct::chunk_download::{ChunkSink, ChunkedDownloadResult};
use aioduct::error::{AioductError, ChunkDownloadError, IoError};
use aioduct::mode::{LocalMode, SendMode};
use aioduct::response::Response;
use aioduct::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, Uri};
use http_body::{Body, Frame};

use crate::types::*;

// ── Deterministic virtual clock & dual-mode cooperative executor ─────────────

pub(crate) type BoxSendTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
pub(crate) type BoxLocalTask = Pin<Box<dyn Future<Output = ()> + 'static>>;

pub(crate) struct FuzzClockState {
    elapsed: Duration,
    next_id: u64,
    timers: BTreeMap<(Instant, u64), Waker>,
}

pub(crate) struct FuzzClock {
    origin: Instant,
    state: Mutex<FuzzClockState>,
}

pub(crate) fn fuzz_clock_origin() -> Instant {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *ORIGIN.get_or_init(Instant::now)
}

impl FuzzClock {
    fn new() -> Self {
        Self {
            origin: fuzz_clock_origin(),
            state: Mutex::new(FuzzClockState {
                elapsed: Duration::ZERO,
                next_id: 1,
                timers: BTreeMap::new(),
            }),
        }
    }

    fn now(&self) -> Instant {
        let elapsed = self.state.lock().unwrap_or_else(|e| e.into_inner()).elapsed;
        self.origin.checked_add(elapsed).unwrap_or(self.origin)
    }

    fn advance_to_next_timer(&self) -> bool {
        let wakers = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some((&(deadline, _), _)) = st.timers.first_key_value() else {
                return false;
            };
            let target_elapsed = deadline.saturating_duration_since(self.origin);
            if target_elapsed > st.elapsed {
                st.elapsed = target_elapsed;
            }
            let now = self.origin.checked_add(st.elapsed).unwrap_or(self.origin);
            let mut due = Vec::new();
            while let Some((&(d, id), _)) = st.timers.first_key_value() {
                if d <= now {
                    if let Some(waker) = st.timers.remove(&(d, id)) {
                        due.push(waker);
                    }
                } else {
                    break;
                }
            }
            due
        };
        for w in wakers {
            w.wake();
        }
        true
    }

    fn active_timer_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .timers
            .len()
    }
}

thread_local! {
    static FUZZ_SPAWNED_TASKS: RefCell<VecDeque<BoxSendTask>> = const { RefCell::new(VecDeque::new()) };
    static FUZZ_LOCAL_TASKS: RefCell<VecDeque<BoxLocalTask>> = const { RefCell::new(VecDeque::new()) };
    static FUZZ_CLOCK: RefCell<Option<Arc<FuzzClock>>> = const { RefCell::new(None) };
}

pub(crate) fn active_fuzz_clock() -> Option<Arc<FuzzClock>> {
    FUZZ_CLOCK.with_borrow(Clone::clone)
}

pub(crate) struct QueueResetGuard {
    prev_clock: Option<Arc<FuzzClock>>,
}

impl Drop for QueueResetGuard {
    fn drop(&mut self) {
        FUZZ_SPAWNED_TASKS.with(|q| q.borrow_mut().clear());
        FUZZ_LOCAL_TASKS.with(|q| q.borrow_mut().clear());
        FUZZ_CLOCK.with_borrow_mut(|slot| *slot = self.prev_clock.take());
    }
}

#[derive(Default)]
pub(crate) struct NotifyFlag(AtomicBool);

impl NotifyFlag {
    fn take(&self) -> bool {
        self.0.swap(false, Ordering::AcqRel)
    }
}

impl Wake for NotifyFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

pub(crate) struct FuzzVirtualSleep {
    clock: Option<Arc<FuzzClock>>,
    deadline: Instant,
    id: Option<u64>,
    done: bool,
}

impl FuzzVirtualSleep {
    fn until(deadline: Instant) -> Self {
        Self {
            clock: active_fuzz_clock(),
            deadline,
            id: None,
            done: false,
        }
    }
}

impl Unpin for FuzzVirtualSleep {}

impl Future for FuzzVirtualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(());
        }
        let Some(ref clock) = this.clock else {
            this.done = true;
            return Poll::Ready(());
        };
        let mut st = clock.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = clock.origin.checked_add(st.elapsed).unwrap_or(clock.origin);
        if this.deadline <= now {
            if let Some(id) = this.id.take() {
                st.timers.remove(&(this.deadline, id));
            }
            this.done = true;
            return Poll::Ready(());
        }
        let id = match this.id {
            Some(existing) => existing,
            None => {
                let next = st.next_id;
                st.next_id = st.next_id.saturating_add(1);
                this.id = Some(next);
                next
            }
        };
        st.timers.insert((this.deadline, id), cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for FuzzVirtualSleep {
    fn drop(&mut self) {
        if let (Some(clock), Some(id)) = (&self.clock, self.id.take()) {
            clock
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .timers
                .remove(&(self.deadline, id));
        }
    }
}

pub(crate) struct FuzzSendRuntime;

impl RuntimeCompletion for FuzzSendRuntime {
    type Mode = SendMode;
    type Sleep = FuzzVirtualSleep;

    fn now() -> Instant {
        active_fuzz_clock().map_or_else(fuzz_clock_origin, |c| c.now())
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(FUZZ_WALL_SECS)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        let now = Self::now();
        FuzzVirtualSleep::until(now.checked_add(duration).unwrap_or(now))
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        FuzzVirtualSleep::until(deadline)
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        block_on_cooperative(future).ok_or(AioductError::Internal {
            message: "fuzz runtime exceeded poll budget",
        })
    }
}

impl RuntimePoll for FuzzSendRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        FUZZ_SPAWNED_TASKS.with(|q| q.borrow_mut().push_back(Box::pin(future)));
    }
}

pub(crate) struct FuzzLocalRuntime;

impl RuntimeCompletion for FuzzLocalRuntime {
    type Mode = LocalMode;
    type Sleep = FuzzVirtualSleep;

    fn now() -> Instant {
        active_fuzz_clock().map_or_else(fuzz_clock_origin, |c| c.now())
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(FUZZ_WALL_SECS)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        let now = Self::now();
        FuzzVirtualSleep::until(now.checked_add(duration).unwrap_or(now))
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        FuzzVirtualSleep::until(deadline)
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        block_on_driver_cooperative(future).ok_or(AioductError::Internal {
            message: "fuzz local runtime exceeded poll budget",
        })
    }
}

impl RuntimeLocal for FuzzLocalRuntime {
    fn spawn_local<F: Future<Output = ()> + 'static>(future: F) {
        FUZZ_LOCAL_TASKS.with(|q| q.borrow_mut().push_back(Box::pin(future)));
    }
}

/// Runtime that drops every spawned worker task without polling it, exercising
/// `WorkerDropGuard` -> `WorkerExit::Aborted` -> `ChunkWorkerFailureKind::Cancelled`.
pub(crate) struct DropSpawnRuntime;

impl RuntimeCompletion for DropSpawnRuntime {
    type Mode = SendMode;
    type Sleep = Ready<()>;

    fn now() -> Instant {
        fuzz_clock_origin()
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(FUZZ_WALL_SECS)
    }

    fn sleep(_duration: Duration) -> Self::Sleep {
        future::ready(())
    }

    fn sleep_until(_deadline: Instant) -> Self::Sleep {
        future::ready(())
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        block_on_cooperative(future).ok_or(AioductError::Internal {
            message: "drop runtime exceeded poll budget",
        })
    }
}

impl RuntimePoll for DropSpawnRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        drop(future);
    }
}

pub(crate) fn block_on_cooperative<F: Future>(fut: F) -> Option<F::Output> {
    let clock = Arc::new(FuzzClock::new());
    let prev_clock = FUZZ_CLOCK.with_borrow_mut(|slot| slot.replace(Arc::clone(&clock)));
    let _reset = QueueResetGuard { prev_clock };
    FUZZ_SPAWNED_TASKS.with(|q| q.borrow_mut().clear());
    FUZZ_LOCAL_TASKS.with(|q| q.borrow_mut().clear());
    let notify = Arc::new(NotifyFlag::default());
    let waker = Waker::from(Arc::clone(&notify));
    let mut cx = Context::from_waker(&waker);
    let mut main_fut = pin!(fut);
    let mut main_out = None;

    for _ in 0..MAX_POLL_ROUNDS {
        notify.0.store(false, Ordering::Release);
        if main_out.is_none()
            && let Poll::Ready(val) = main_fut.as_mut().poll(&mut cx)
        {
            main_out = Some(val);
        }

        let batch = FUZZ_SPAWNED_TASKS.with(|q| std::mem::take(&mut *q.borrow_mut()));
        if main_out.is_some() {
            assert!(
                batch.is_empty(),
                "parallel chunk download returned before draining all spawned worker tasks"
            );
            assert_eq!(
                clock.active_timer_count(),
                0,
                "fuzz virtual clock leaked active timer(s)"
            );
            return main_out;
        }

        let mut remaining = VecDeque::new();
        for mut task in batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                remaining.push_back(task);
            }
        }
        let spawned_more = FUZZ_SPAWNED_TASKS.with(|q| {
            let mut newly_spawned = q.borrow_mut();
            let more = !newly_spawned.is_empty();
            remaining.append(&mut *newly_spawned);
            *newly_spawned = remaining;
            more
        });

        if !spawned_more && !notify.take() && !clock.advance_to_next_timer() {
            // Keep polling only if main or tasks still exist; otherwise no progress possible.
            let any_tasks = FUZZ_SPAWNED_TASKS.with(|q| !q.borrow().is_empty());
            if !any_tasks && main_out.is_none() {
                // Allow another round in case Waker::noop was ignored by a leaf future.
                continue;
            }
        }
    }

    main_out
}

/// Cooperative executor for `driver.rs` scenarios that supports both `SendMode`
/// and `LocalMode` spawned tasks (including Hyper H1 connection driver cleanup
/// tasks that exit after the main download future resolves).
pub(crate) fn block_on_driver_cooperative<F: Future>(fut: F) -> Option<F::Output> {
    let clock = Arc::new(FuzzClock::new());
    let prev_clock = FUZZ_CLOCK.with_borrow_mut(|slot| slot.replace(Arc::clone(&clock)));
    let _reset = QueueResetGuard { prev_clock };
    FUZZ_SPAWNED_TASKS.with(|q| q.borrow_mut().clear());
    FUZZ_LOCAL_TASKS.with(|q| q.borrow_mut().clear());
    let notify = Arc::new(NotifyFlag::default());
    let waker = Waker::from(Arc::clone(&notify));
    let mut cx = Context::from_waker(&waker);
    let mut main_fut = pin!(fut);
    let mut main_out = None;

    for _ in 0..MAX_POLL_ROUNDS {
        notify.0.store(false, Ordering::Release);
        if main_out.is_none()
            && let Poll::Ready(val) = main_fut.as_mut().poll(&mut cx)
        {
            main_out = Some(val);
        }

        let send_batch = FUZZ_SPAWNED_TASKS.with(|q| std::mem::take(&mut *q.borrow_mut()));
        let mut send_rem = VecDeque::new();
        for mut task in send_batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                send_rem.push_back(task);
            }
        }
        let send_more = FUZZ_SPAWNED_TASKS.with(|q| {
            let mut newly = q.borrow_mut();
            let more = !newly.is_empty();
            send_rem.append(&mut *newly);
            *newly = send_rem;
            more
        });

        let local_batch = FUZZ_LOCAL_TASKS.with(|q| std::mem::take(&mut *q.borrow_mut()));
        let mut local_rem = VecDeque::new();
        for mut task in local_batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                local_rem.push_back(task);
            }
        }
        let local_more = FUZZ_LOCAL_TASKS.with(|q| {
            let mut newly = q.borrow_mut();
            let more = !newly.is_empty();
            local_rem.append(&mut *newly);
            *newly = local_rem;
            more
        });

        let any_tasks = FUZZ_SPAWNED_TASKS.with(|q| !q.borrow().is_empty())
            || FUZZ_LOCAL_TASKS.with(|q| !q.borrow().is_empty());
        if main_out.is_some() && !any_tasks {
            assert_eq!(
                clock.active_timer_count(),
                0,
                "driver virtual clock leaked active timer(s)"
            );
            return main_out;
        }
        if !send_more && !local_more && !notify.take() {
            let _ = clock.advance_to_next_timer();
        }
    }

    main_out
}

/// Poll `fut` for at most `max_polls` rounds and drop it early if incomplete,
/// then drain any remaining spawned tasks so `WorkerDropGuard` and leases clean up.
pub(crate) fn poll_and_cancel_cooperative<F: Future>(fut: F, max_polls: usize) -> bool {
    let clock = Arc::new(FuzzClock::new());
    let prev_clock = FUZZ_CLOCK.with_borrow_mut(|slot| slot.replace(Arc::clone(&clock)));
    let _reset = QueueResetGuard { prev_clock };
    FUZZ_SPAWNED_TASKS.with(|q| q.borrow_mut().clear());
    FUZZ_LOCAL_TASKS.with(|q| q.borrow_mut().clear());
    let notify = Arc::new(NotifyFlag::default());
    let waker = Waker::from(Arc::clone(&notify));
    let mut cx = Context::from_waker(&waker);
    let completed = {
        let mut pinned = pin!(fut);
        let mut done = false;
        for _ in 0..max_polls {
            if pinned.as_mut().poll(&mut cx).is_ready() {
                done = true;
                break;
            }
            let send_batch = FUZZ_SPAWNED_TASKS.with(|q| std::mem::take(&mut *q.borrow_mut()));
            let mut send_rem = VecDeque::new();
            for mut task in send_batch {
                if task.as_mut().poll(&mut cx).is_pending() {
                    send_rem.push_back(task);
                }
            }
            FUZZ_SPAWNED_TASKS.with(|q| {
                let mut newly = q.borrow_mut();
                send_rem.append(&mut *newly);
                *newly = send_rem;
            });
            let local_batch = FUZZ_LOCAL_TASKS.with(|q| std::mem::take(&mut *q.borrow_mut()));
            let mut local_rem = VecDeque::new();
            for mut task in local_batch {
                if task.as_mut().poll(&mut cx).is_pending() {
                    local_rem.push_back(task);
                }
            }
            FUZZ_LOCAL_TASKS.with(|q| {
                let mut newly = q.borrow_mut();
                local_rem.append(&mut *newly);
                *newly = local_rem;
            });
        }
        done
    };
    // Drain any tasks that were still unwinding after `fut` dropped.
    for _ in 0..64 {
        let send_batch = FUZZ_SPAWNED_TASKS.with(|q| std::mem::take(&mut *q.borrow_mut()));
        let local_batch = FUZZ_LOCAL_TASKS.with(|q| std::mem::take(&mut *q.borrow_mut()));
        if send_batch.is_empty() && local_batch.is_empty() {
            break;
        }
        let mut send_rem = VecDeque::new();
        for mut task in send_batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                send_rem.push_back(task);
            }
        }
        FUZZ_SPAWNED_TASKS.with(|q| {
            let mut newly = q.borrow_mut();
            send_rem.append(&mut *newly);
            *newly = send_rem;
        });
        let mut local_rem = VecDeque::new();
        for mut task in local_batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                local_rem.push_back(task);
            }
        }
        FUZZ_LOCAL_TASKS.with(|q| {
            let mut newly = q.borrow_mut();
            local_rem.append(&mut *newly);
            *newly = local_rem;
        });
        let _ = clock.advance_to_next_timer();
    }
    completed
}

// ── In-memory deterministic Body, Sleep, Sink, and DownloadTransport ─────────

pub(crate) struct YieldOnceSleep {
    pub(crate) pending_left: u8,
}

impl Future for YieldOnceSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.pending_left > 0 {
            self.pending_left -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

pub(crate) struct FuzzBody {
    frames: VecDeque<Bytes>,
    trailing_fault: FuzzBodyFault,
    yield_per_frame: bool,
    pending_next: bool,
}

impl FuzzBody {
    pub(crate) fn from_frames(
        frames: Vec<Bytes>,
        trailing_fault: FuzzBodyFault,
        yield_once: bool,
    ) -> Self {
        Self {
            frames: frames.into(),
            trailing_fault,
            yield_per_frame: yield_once,
            pending_next: yield_once,
        }
    }

    pub(crate) fn from_slice(data: &[u8], split: usize, yield_once: bool) -> Self {
        let split = split.clamp(1, 4);
        let mut frames = VecDeque::new();
        if !data.is_empty() {
            let chunk_size = data.len().div_ceil(split).max(1);
            for chunk in data.chunks(chunk_size) {
                frames.push_back(Bytes::copy_from_slice(chunk));
            }
        }
        Self {
            frames,
            trailing_fault: FuzzBodyFault::None,
            yield_per_frame: yield_once,
            pending_next: yield_once,
        }
    }
}

pub(crate) fn fault_to_error(fault: FuzzBodyFault) -> Option<AioductError> {
    match fault {
        FuzzBodyFault::None => None,
        FuzzBodyFault::RetryableIo => Some(AioductError::Io(IoError::new(
            io::ErrorKind::ConnectionReset,
            "fuzz retryable reset",
        ))),
        FuzzBodyFault::FatalOther => Some(AioductError::BodyStream {
            message: "fuzz fatal error".into(),
        }),
    }
}

impl Body for FuzzBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.pending_next {
            self.pending_next = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if let Some(bytes) = self.frames.pop_front() {
            if self.yield_per_frame {
                self.pending_next = true;
            }
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        if let Some(err) = fault_to_error(self.trailing_fault) {
            self.trailing_fault = FuzzBodyFault::None;
            return Poll::Ready(Some(Err(err)));
        }
        Poll::Ready(None)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RecordedReq {
    pub(crate) method: &'static str,
    pub(crate) range: Option<String>,
    pub(crate) if_range: Option<String>,
    pub(crate) no_decompression: bool,
}

#[derive(Default)]
pub(crate) struct InMemorySinkState {
    pub(crate) buf: Vec<u8>,
    pub(crate) prepare_calls: usize,
    pub(crate) write_calls: usize,
    pub(crate) failed_since_prepare: bool,
}

pub(crate) struct FuzzInMemorySink {
    pub(crate) state: Arc<Mutex<InMemorySinkState>>,
    pub(crate) fail_on_prepare: bool,
    pub(crate) fail_on_write_idx: Option<usize>,
}

impl FuzzInMemorySink {
    pub(crate) fn new(fail_on_prepare: bool, fail_on_write_idx: Option<usize>) -> Self {
        Self {
            state: Arc::new(Mutex::new(InMemorySinkState::default())),
            fail_on_prepare,
            fail_on_write_idx,
        }
    }
}

impl ChunkSink for FuzzInMemorySink {
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.prepare_calls += 1;
        guard.failed_since_prepare = false;
        if self.fail_on_prepare {
            guard.failed_since_prepare = true;
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "fuzz sink prepare error".into(),
            )));
        }
        if let Some(sz) = total_size
            && sz > MAX_FUZZ_SINK_BYTES
        {
            guard.failed_since_prepare = true;
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "fuzz sink size cap exceeded".into(),
            )));
        }
        guard.buf.clear();
        if let Some(sz) = total_size {
            guard.buf.resize(sz as usize, 0);
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let idx = guard.write_calls;
        guard.write_calls += 1;
        if self.fail_on_write_idx == Some(idx) {
            guard.failed_since_prepare = true;
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "fuzz sink write error".into(),
            )));
        }
        let end = offset.checked_add(data.len() as u64).ok_or_else(|| {
            AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "fuzz sink offset overflow".into(),
            ))
        })?;
        if end > MAX_FUZZ_SINK_BYTES {
            guard.failed_since_prepare = true;
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "fuzz sink write cap exceeded".into(),
            )));
        }
        let start_usize = offset as usize;
        let end_usize = end as usize;
        if guard.buf.len() < end_usize {
            guard.buf.resize(end_usize, 0);
        }
        guard.buf[start_usize..end_usize].copy_from_slice(&data);
        Ok(())
    }
}

pub(crate) fn build_response(
    url_str: &str,
    status: StatusCode,
    headers: HeaderMap,
    body: FuzzBody,
) -> Result<Response<FuzzBody>, AioductError> {
    let mut http_resp = http::Response::new(body);
    *http_resp.status_mut() = status;
    *http_resp.headers_mut() = headers;
    let uri: Uri = url_str
        .parse()
        .unwrap_or_else(|_| Uri::from_static(PRIMARY_URL));
    Ok(response_new(http_resp, uri))
}

pub(crate) fn verify_request_invariants(req: &RecordedReq) {
    if req.method == "HEAD" {
        assert!(
            req.range.is_none() && req.if_range.is_none() && req.no_decompression,
            "HEAD probe must not send Range/If-Range and must disable auto-decompression: {req:?}"
        );
    }
    // RFC 9110 §13.1.5: A client MUST NOT generate an If-Range header field in
    // a request that does not contain a Range header field.
    assert!(
        req.if_range.is_none() || req.range.is_some(),
        "chunk_download emitted If-Range without Range: {req:?}"
    );
    // RFC 9110 §13.1.5: A client MUST NOT generate an If-Range header field
    // containing an entity tag that is marked as weak.
    if let Some(if_range) = req.if_range.as_deref() {
        assert!(
            !if_range.starts_with("W/") && !if_range.starts_with("w/"),
            "chunk_download emitted weak entity tag in If-Range: {if_range}"
        );
    }
}

pub(crate) fn verify_chunks_contiguous(res: &ChunkedDownloadResult) -> Vec<u8> {
    let mut cursor: u64 = 0;
    let mut flat = Vec::new();
    for chunk in &res.chunks {
        assert!(
            !chunk.data.is_empty(),
            "ChunkedDownloadResult must not contain empty chunks: {res:?}"
        );
        assert_eq!(
            chunk.offset, cursor,
            "ChunkedDownloadResult chunks must be contiguous and ascending: {res:?}"
        );
        cursor = cursor.saturating_add(chunk.data.len() as u64);
        flat.extend_from_slice(&chunk.data);
    }
    assert_eq!(
        cursor, res.total_size,
        "ChunkedDownloadResult total_size must equal sum of chunk lengths: {res:?}"
    );
    flat
}

pub(crate) fn unix_secs_to_imf_fixdate(secs: u64) -> Option<HeaderValue> {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3600) as u8;
    let min = ((rem % 3600) / 60) as u8;
    let sec = (rem % 60) as u8;
    // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
    if month <= 2 {
        year += 1;
    }
    let parsed = assemble_http_date(year, month, day, hour, min, sec)?;
    format_imf_fixdate(parsed)
}

pub(crate) fn is_valid_etagc_oracle(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80
}
