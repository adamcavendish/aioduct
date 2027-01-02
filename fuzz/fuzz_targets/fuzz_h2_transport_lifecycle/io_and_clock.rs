use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use aioduct::__fuzz::pool::FuzzConnectionMetrics;
use aioduct::error::AioductError;
use aioduct::mode::SendMode;
use aioduct::observer::{
    ConnectionObservation, ConnectionObservationEvent, Interest, NoopRequestObservation, Observer,
    RequestInfo,
};
use aioduct::runtime::RuntimeCompletion;
use hyper::rt::{Read, ReadBufCursor, Write};

pub(crate) const MAX_OPS: usize = 64;
pub(crate) const MAX_STREAMS_OPEN: usize = 16;
pub(crate) const MAX_DATA_CHUNK: usize = 4_096;
pub(crate) const MAX_DRIVER_POLLS: usize = 16;

pub(crate) struct FastMutex<T>(Mutex<T>);

impl<T> FastMutex<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

// ── Deterministic virtual clock & RuntimeCompletion ─────────────────────────

pub(crate) struct VirtualClockState {
    elapsed: Duration,
    next_id: u64,
    timers: BTreeMap<(Instant, u64), Waker>,
}

pub(crate) struct VirtualClock {
    origin: Instant,
    state: Mutex<VirtualClockState>,
}

pub(crate) fn fixed_origin() -> Instant {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *ORIGIN.get_or_init(Instant::now)
}

impl VirtualClock {
    pub(crate) fn new() -> Self {
        Self {
            origin: fixed_origin(),
            state: Mutex::new(VirtualClockState {
                elapsed: Duration::ZERO,
                next_id: 1,
                timers: BTreeMap::new(),
            }),
        }
    }

    pub(crate) fn now(&self) -> Instant {
        let elapsed = self.state.lock().unwrap_or_else(|e| e.into_inner()).elapsed;
        self.origin.checked_add(elapsed).unwrap_or(self.origin)
    }

    pub(crate) fn advance(&self, delta: Duration) {
        let wakers = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let next_elapsed = st.elapsed.saturating_add(delta);
            let now = match self.origin.checked_add(next_elapsed) {
                Some(t) => {
                    st.elapsed = next_elapsed;
                    t
                }
                None => self.origin.checked_add(st.elapsed).unwrap_or(self.origin),
            };
            let mut due = Vec::new();
            while let Some((&(deadline, id), _)) = st.timers.first_key_value() {
                if deadline <= now {
                    if let Some(waker) = st.timers.remove(&(deadline, id)) {
                        due.push(waker);
                    }
                } else {
                    break;
                }
            }
            due
        };
        for waker in wakers {
            waker.wake();
        }
    }

    pub(crate) fn active_timer_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .timers
            .len()
    }
}

thread_local! {
    static CURRENT_CLOCK: RefCell<Option<Arc<VirtualClock>>> = const { RefCell::new(None) };
}

pub(crate) fn with_virtual_clock<R>(f: impl FnOnce(Arc<VirtualClock>) -> R) -> R {
    let clock = Arc::new(VirtualClock::new());
    let prev = CURRENT_CLOCK.with_borrow_mut(|slot| slot.replace(Arc::clone(&clock)));
    let out = f(Arc::clone(&clock));
    CURRENT_CLOCK.with_borrow_mut(|slot| *slot = prev);
    assert_eq!(
        clock.active_timer_count(),
        0,
        "virtual clock leaked {} active timer(s) after teardown",
        clock.active_timer_count()
    );
    out
}

pub(crate) fn active_clock() -> Option<Arc<VirtualClock>> {
    CURRENT_CLOCK.with_borrow(Clone::clone)
}

pub(crate) struct VirtualSleep {
    clock: Option<Arc<VirtualClock>>,
    deadline: Instant,
    id: Option<u64>,
    done: bool,
}

impl VirtualSleep {
    pub(crate) fn new(deadline: Instant) -> Self {
        Self {
            clock: active_clock(),
            deadline,
            id: None,
            done: false,
        }
    }
}

impl Unpin for VirtualSleep {}

impl Future for VirtualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(());
        }
        let Some(clock) = &this.clock else {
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

impl Drop for VirtualSleep {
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

pub(crate) struct FuzzRuntime;

impl RuntimeCompletion for FuzzRuntime {
    type Mode = SendMode;
    type Sleep = VirtualSleep;

    fn sleep(duration: Duration) -> Self::Sleep {
        let now = Self::now();
        VirtualSleep::new(now.checked_add(duration).unwrap_or(now))
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        VirtualSleep::new(deadline)
    }

    fn now() -> Instant {
        active_clock().map_or_else(fixed_origin, |c| c.now())
    }

    fn system_time() -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        let mut fut = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..MAX_DRIVER_POLLS {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return Ok(out);
            }
        }
        Err(AioductError::Unsupported(
            "fuzz runtime block_on exceeded poll budget".to_owned(),
        ))
    }
}

// ── Tracking waker & observer ────────────────────────────────────────────────

#[derive(Default)]
pub(crate) struct CountingWake(AtomicUsize);

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

pub(crate) fn counting_waker() -> (Waker, Arc<CountingWake>) {
    let counter = Arc::new(CountingWake::default());
    (Waker::from(Arc::clone(&counter)), counter)
}

#[derive(Clone, Default)]
pub(crate) struct RecordingConnObserver {
    closed: Arc<Mutex<Vec<Option<AioductError>>>>,
}

impl RecordingConnObserver {
    pub(crate) fn closed_events(&self) -> Vec<Option<AioductError>> {
        self.closed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Observer for RecordingConnObserver {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = Self;

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
        (Interest::EMPTY, NoopRequestObservation)
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::CONNECTION_LIFECYCLE, self.clone())
    }
}

impl ConnectionObservation for RecordingConnObserver {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        if let ConnectionObservationEvent::Closed { error, .. } = event {
            self.closed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(error.cloned());
        }
    }
}

pub(crate) fn make_metrics(observer: &RecordingConnObserver) -> Option<FuzzConnectionMetrics> {
    FuzzConnectionMetrics::from_observer(observer)
}

// ── Fault-injecting in-memory duplex I/O ─────────────────────────────────────

pub(crate) struct DuplexState {
    peer_to_client: VecDeque<u8>,
    client_to_peer: Vec<u8>,
    peer_eof: bool,
    read_error: Option<io::ErrorKind>,
    write_error: Option<io::ErrorKind>,
    write_zero_once: bool,
    flush_error: Option<io::ErrorKind>,
    pause_reads: bool,
    pause_writes: bool,
    pause_flush: bool,
    read_chunk_cap: usize,
    write_chunk_cap: usize,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

#[derive(Clone)]
pub(crate) struct MockPeer {
    state: Arc<FastMutex<DuplexState>>,
}

pub(crate) struct MockClientIo {
    state: Arc<FastMutex<DuplexState>>,
}

pub(crate) fn mock_duplex(
    read_chunk_cap: usize,
    write_chunk_cap: usize,
) -> (MockClientIo, MockPeer) {
    let state = Arc::new(FastMutex::new(DuplexState {
        peer_to_client: VecDeque::new(),
        client_to_peer: Vec::new(),
        peer_eof: false,
        read_error: None,
        write_error: None,
        write_zero_once: false,
        flush_error: None,
        pause_reads: false,
        pause_writes: false,
        pause_flush: false,
        read_chunk_cap,
        write_chunk_cap,
        read_waker: None,
        write_waker: None,
    }));
    (
        MockClientIo {
            state: Arc::clone(&state),
        },
        MockPeer { state },
    )
}

impl MockPeer {
    pub(crate) fn push_bytes(&self, bytes: &[u8]) {
        let waker = {
            let mut st = self.state.lock();
            st.peer_to_client.extend(bytes);
            st.read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn close_eof(&self) {
        let waker = {
            let mut st = self.state.lock();
            st.peer_eof = true;
            st.read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn inject_read_error(&self, kind: io::ErrorKind) {
        let waker = {
            let mut st = self.state.lock();
            st.read_error = Some(kind);
            st.read_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn inject_write_error(&self, kind: Option<io::ErrorKind>) {
        let waker = {
            let mut st = self.state.lock();
            st.write_error = kind;
            st.write_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn inject_write_zero_once(&self) {
        let waker = {
            let mut st = self.state.lock();
            st.write_zero_once = true;
            st.write_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn inject_flush_error(&self, kind: Option<io::ErrorKind>) {
        let waker = {
            let mut st = self.state.lock();
            st.flush_error = kind;
            st.write_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn set_pause_reads(&self, paused: bool) {
        let waker = {
            let mut st = self.state.lock();
            st.pause_reads = paused;
            if !paused { st.read_waker.take() } else { None }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn set_pause_writes(&self, paused: bool) {
        let waker = {
            let mut st = self.state.lock();
            st.pause_writes = paused;
            if !paused { st.write_waker.take() } else { None }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn set_pause_flush(&self, paused: bool) {
        let waker = {
            let mut st = self.state.lock();
            st.pause_flush = paused;
            if !paused { st.write_waker.take() } else { None }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn set_read_chunk_cap(&self, cap: usize) {
        self.state.lock().read_chunk_cap = cap;
    }

    pub(crate) fn set_write_chunk_cap(&self, cap: usize) {
        self.state.lock().write_chunk_cap = cap;
    }

    pub(crate) fn snapshot_client_bytes(&self) -> Vec<u8> {
        self.state.lock().client_to_peer.clone()
    }
}

impl Read for MockClientIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        if st.pause_reads {
            st.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if !st.peer_to_client.is_empty() {
            let cap = if st.read_chunk_cap == 0 {
                buf.remaining()
            } else {
                st.read_chunk_cap.min(buf.remaining())
            };
            let n = st.peer_to_client.len().min(cap);
            let mut tmp = vec![0u8; n];
            for slot in &mut tmp {
                if let Some(b) = st.peer_to_client.pop_front() {
                    *slot = b;
                }
            }
            buf.put_slice(&tmp);
            return Poll::Ready(Ok(()));
        }
        if let Some(kind) = st.read_error.take() {
            return Poll::Ready(Err(io::Error::new(kind, "injected read failure")));
        }
        if st.peer_eof {
            return Poll::Ready(Ok(()));
        }
        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Write for MockClientIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.state.lock();
        if let Some(kind) = st.write_error {
            return Poll::Ready(Err(io::Error::new(kind, "injected write failure")));
        }
        if st.write_zero_once {
            st.write_zero_once = false;
            return Poll::Ready(Ok(0));
        }
        if st.pause_writes {
            st.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = if st.write_chunk_cap == 0 {
            buf.len()
        } else {
            buf.len().min(st.write_chunk_cap)
        };
        st.client_to_peer.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        if let Some(kind) = st.flush_error.take().or(st.write_error) {
            return Poll::Ready(Err(io::Error::new(kind, "injected flush failure")));
        }
        if st.pause_flush {
            st.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
