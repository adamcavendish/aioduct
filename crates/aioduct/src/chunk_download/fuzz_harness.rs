use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::future::{self, Future, Ready};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http::header::{
    ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, DATE, ETAG, LAST_MODIFIED,
};
use http::{HeaderMap, HeaderValue, StatusCode, Uri};
use http_body::{Body, Frame, SizeHint};
use hyper::rt::{Read, ReadBufCursor, Write};

use crate::client::{HttpEngine, HttpEngineBuilder};
use crate::content_range::is_multipart_byteranges;
use crate::core::time::{MonoTime, UnixTime};
use crate::decompress::{AcceptEncoding, parse_content_encodings};
use crate::error::{AioductError, ChunkDownloadError, IoError};
use crate::http_date::fuzz_harness::{assemble_http_date, format_imf_fixdate};
use crate::message_framing::parse_content_length;
use crate::mode::{ChunkDownloadMode, ChunkParallelMode, ChunkSinkMode, LocalMode, SendMode};
use crate::observer::NoopObserver;
use crate::response::Response;
use crate::retry::{RetryBudget, RetryConfig};
use crate::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
    TransportLifetime,
};

use super::driver::{ChunkDriverMode, EngineTransport, LeasedBody};
use super::engine::{
    DownloadTransport, GetOptions, OmittedEncodingPolicy, reconcile_part_encodings,
    run_download_into,
};
use super::machine::{
    BodyStreamOutcome, ChunkDownloadCoordinator, CoordinatorAction, CoordinatorEvent,
    DecodeCapabilities, DeliveryMode, DownloadCompletion, EncodedPartPolicy, FrameDisposition,
    PartAction, PartFinish, PartId, PartStreamMachine, PolicySnapshot, RangedPartSpec,
    RangedPhaseConfig, RetryBudgetEffect,
};
use super::parallel::{
    run_download_chunks_local, run_download_chunks_send, run_download_to_sink_local,
    run_download_to_sink_send,
};
use super::validator::{SelectedValidator, extract_validator, trim_ows};
use super::{
    ChunkDownload, ChunkEngineProvider, ChunkSink, ChunkedDownloadResult, DownloadConfig,
    ExpectedChunkRange, HeadProbe, PartSizing, Probe, Validator, accept_ranges_supports_bytes,
    classify_head_probe, finish_head_probe, plan_ranges, validate_part_headers,
    validate_probe_get_headers,
};

const CALLER_PREFIX: &[u8] = b"CALLER-PREFIX:";
const PRIMARY_URL: &str = "http://example.com/object";
const ALT_URL: &str = "http://example.com/other";
const MAX_POLL_ROUNDS: usize = 4096;
const MAX_FUZZ_REQUESTS: usize = 32;
const MAX_FUZZ_SINK_BYTES: u64 = 64 * 1024;
const STRONG_ETAG_V1: &str = "\"fuzz-v1\"";
const STRONG_LM_DATE: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
const STRONG_DATE_HEADER: &str = "Wed, 21 Oct 2015 07:29:05 GMT";
const FUZZ_WALL_SECS: u64 = 1_796_947_200;
const FUZZ_WALL_TIME: UnixTime = UnixTime::from_secs(FUZZ_WALL_SECS as i64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzProbe {
    Head,
    Get,
}

impl From<FuzzProbe> for Probe {
    fn from(value: FuzzProbe) -> Self {
        match value {
            FuzzProbe::Head => Self::Head,
            FuzzProbe::Get => Self::Get,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzPartSizing {
    Chunks(usize),
    ChunkBytes(u64),
}

impl From<FuzzPartSizing> for PartSizing {
    fn from(value: FuzzPartSizing) -> Self {
        match value {
            FuzzPartSizing::Chunks(n) => Self::Chunks(n),
            FuzzPartSizing::ChunkBytes(sz) => Self::ChunkBytes(sz),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzValidator {
    Strong,
    StrongEtag,
    None,
}

impl From<FuzzValidator> for Validator {
    fn from(value: FuzzValidator) -> Self {
        match value {
            FuzzValidator::Strong => Self::Strong,
            FuzzValidator::StrongEtag => Self::StrongEtag,
            FuzzValidator::None => Self::None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzServerValidator {
    StrongEtag,
    StrongLastModified,
    WeakEtag,
    Absent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzOracleServerMode {
    CleanRanged,
    PrefixSubrange {
        max_part_len: u64,
    },
    FullReplacementOnPart {
        trigger_get_idx: usize,
        status_203: bool,
    },
    HeadFallbackGet {
        head_status: u16,
    },
    ProbeGet416 {
        unsatisfied_total: Option<u64>,
    },
    TransientRetryThenSucceed {
        fail_get_idx: usize,
        mid_body_fail: bool,
    },
    EncodedOmittedOn206 {
        use_gzip: bool,
    },
}

#[derive(Clone, Debug)]
pub struct FuzzOracleScenario {
    pub payload: Vec<u8>,
    pub replacement_payload: Vec<u8>,
    pub probe: FuzzProbe,
    pub sizing: FuzzPartSizing,
    pub concurrency: Option<usize>,
    pub validator_policy: FuzzValidator,
    pub server_validator: FuzzServerValidator,
    pub server_mode: FuzzOracleServerMode,
    pub no_decompression: bool,
    pub max_bytes: Option<u64>,
    pub max_retries: u32,
    pub frame_split: usize,
    pub yield_pending_once: bool,
    pub cancel_after_polls: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzBodyFault {
    None,
    RetryableIo,
    FatalOther,
}

#[derive(Clone, Debug)]
pub struct FuzzScriptedResponse {
    pub send_fault: FuzzBodyFault,
    pub status: u16,
    pub use_alt_url: bool,
    pub headers: HeaderMap,
    pub body_frames: Vec<Vec<u8>>,
    pub trailing_body_fault: FuzzBodyFault,
    pub yield_pending_once: bool,
}

#[derive(Clone, Debug)]
pub struct FuzzAdversarialScenario {
    pub probe: FuzzProbe,
    pub sizing: FuzzPartSizing,
    pub concurrency: Option<usize>,
    pub validator_policy: FuzzValidator,
    pub no_decompression: bool,
    pub max_bytes: Option<u64>,
    pub max_retries: u32,
    pub fail_sink_on_prepare: bool,
    pub fail_sink_on_write_idx: Option<usize>,
    pub head_response: FuzzScriptedResponse,
    pub get_responses: Vec<FuzzScriptedResponse>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzDriverMode {
    Send,
    Local,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzDriverServerMode {
    CleanRanged,
    FallbackNoRanges,
    PrefixSubrange {
        max_part_len: u64,
    },
    FullReplacement {
        trigger_get_idx: usize,
        status_203: bool,
    },
    ProbeGet416Empty,
    TransientTruncatedBody {
        fail_get_idx: usize,
    },
    ValidatorMismatchOnPart {
        trigger_get_idx: usize,
    },
}

#[derive(Clone, Debug)]
pub struct FuzzDriverScenario {
    pub payload: Vec<u8>,
    pub replacement_payload: Vec<u8>,
    pub probe: FuzzProbe,
    pub sizing: FuzzPartSizing,
    pub concurrency: Option<usize>,
    pub validator_policy: FuzzValidator,
    pub server_validator: FuzzServerValidator,
    pub server_mode: FuzzDriverServerMode,
    pub no_decompression: bool,
    pub engine_no_decompression: bool,
    pub use_default_engine_retry: bool,
    pub use_custom_provider: bool,
    pub fail_checkout: bool,
    pub max_bytes: Option<u64>,
    pub max_retries: u32,
    pub read_chunk_cap: usize,
    pub yield_pending_once: bool,
    pub entry_mask: u8,
    pub cancel_after_polls: usize,
}

// ── Deterministic virtual clock & dual-mode cooperative executor ─────────────

type BoxSendTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
type BoxLocalTask = Pin<Box<dyn Future<Output = ()> + 'static>>;

struct FuzzClockState {
    elapsed: Duration,
    next_id: u64,
    timers: BTreeMap<(Instant, u64), Waker>,
}

struct FuzzClock {
    origin: Instant,
    state: Mutex<FuzzClockState>,
}

fn fuzz_clock_origin() -> Instant {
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

fn active_fuzz_clock() -> Option<Arc<FuzzClock>> {
    FUZZ_CLOCK.with_borrow(Clone::clone)
}

struct QueueResetGuard {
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
struct NotifyFlag(AtomicBool);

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

struct FuzzVirtualSleep {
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

struct FuzzSendRuntime;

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

struct FuzzLocalRuntime;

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
struct DropSpawnRuntime;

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

fn block_on_cooperative<F: Future>(fut: F) -> Option<F::Output> {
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
fn block_on_driver_cooperative<F: Future>(fut: F) -> Option<F::Output> {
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
fn poll_and_cancel_cooperative<F: Future>(fut: F, max_polls: usize) -> bool {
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

struct YieldOnceSleep {
    pending_left: u8,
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

struct FuzzBody {
    frames: VecDeque<Bytes>,
    trailing_fault: FuzzBodyFault,
    yield_per_frame: bool,
    pending_next: bool,
}

impl FuzzBody {
    fn from_frames(frames: Vec<Bytes>, trailing_fault: FuzzBodyFault, yield_once: bool) -> Self {
        Self {
            frames: frames.into(),
            trailing_fault,
            yield_per_frame: yield_once,
            pending_next: yield_once,
        }
    }

    fn from_slice(data: &[u8], split: usize, yield_once: bool) -> Self {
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

fn fault_to_error(fault: FuzzBodyFault) -> Option<AioductError> {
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
struct RecordedReq {
    method: &'static str,
    range: Option<String>,
    if_range: Option<String>,
    no_decompression: bool,
}

#[derive(Default)]
struct InMemorySinkState {
    buf: Vec<u8>,
    prepare_calls: usize,
    write_calls: usize,
    failed_since_prepare: bool,
}

struct FuzzInMemorySink {
    state: Arc<Mutex<InMemorySinkState>>,
    fail_on_prepare: bool,
    fail_on_write_idx: Option<usize>,
}

impl FuzzInMemorySink {
    fn new(fail_on_prepare: bool, fail_on_write_idx: Option<usize>) -> Self {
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

fn build_response(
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
    Ok(Response::new(http_resp, uri))
}

fn verify_request_invariants(req: &RecordedReq) {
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

fn verify_chunks_contiguous(res: &ChunkedDownloadResult) -> Vec<u8> {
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

fn unix_secs_to_imf_fixdate(secs: u64) -> Option<HeaderValue> {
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

fn is_valid_etagc_oracle(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80
}

// ── 1. Validator invariants (chunk_download/validator.rs) ────────────────────

pub fn check_validator_invariants(
    probe_headers: &HeaderMap,
    part_headers: &HeaderMap,
    lm_unix_secs: u64,
    date_delta_secs: i16,
) {
    let strong = extract_validator(probe_headers, Validator::Strong, FUZZ_WALL_TIME);
    let strong_etag = extract_validator(probe_headers, Validator::StrongEtag, FUZZ_WALL_TIME);
    let unvalidated = extract_validator(probe_headers, Validator::None, FUZZ_WALL_TIME);

    // Validator::None always yields Unvalidated, sends no If-Range, and accepts any part headers.
    assert_eq!(unvalidated, Some(SelectedValidator::Unvalidated));
    if let Some(ref val) = unvalidated {
        assert!(!val.sends_if_range());
        assert!(val.if_range_header().is_none());
        assert!(
            val.validate_part_headers(part_headers, FUZZ_WALL_TIME)
                .is_ok()
        );
    }

    // Validator::StrongEtag never returns StrongLastModified or Unvalidated.
    assert!(
        !matches!(
            strong_etag,
            Some(SelectedValidator::StrongLastModified(_) | SelectedValidator::Unvalidated)
        ),
        "Validator::StrongEtag returned non-etag validator: {strong_etag:?}"
    );

    let etag_count = probe_headers.get_all(ETAG).iter().count();

    match &strong {
        Some(SelectedValidator::StrongEtag(val)) => {
            assert_eq!(etag_count, 1);
            assert_eq!(strong_etag, strong);
            let bytes = val.as_bytes();
            assert!(bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"');
            assert!(
                bytes[1..bytes.len() - 1]
                    .iter()
                    .all(|&b| is_valid_etagc_oracle(b))
            );
            assert!(
                strong
                    .as_ref()
                    .is_some_and(SelectedValidator::sends_if_range)
            );
            assert_eq!(
                strong.as_ref().and_then(SelectedValidator::if_range_header),
                Some(val.clone())
            );

            // Exact match (including OWS) must succeed.
            let mut exact = HeaderMap::new();
            exact.insert(ETAG, val.clone());
            assert!(
                strong
                    .as_ref()
                    .is_some_and(|v| v.validate_part_headers(&exact, FUZZ_WALL_TIME).is_ok())
            );

            // Missing ETag must fail with ValidatorMismatch.
            let empty_res = strong
                .as_ref()
                .map(|v| v.validate_part_headers(&HeaderMap::new(), FUZZ_WALL_TIME));
            assert!(matches!(empty_res, Some(Err(ref e)) if e.is_validator_mismatch()));

            // Weak version of the same opaque-tag must fail with ValidatorMismatch.
            let mut weak_bytes = Vec::with_capacity(bytes.len() + 2);
            weak_bytes.extend_from_slice(b"W/");
            weak_bytes.extend_from_slice(bytes);
            if let Ok(weak_hv) = HeaderValue::from_bytes(&weak_bytes) {
                let mut weak_map = HeaderMap::new();
                weak_map.insert(ETAG, weak_hv);
                let weak_res = strong
                    .as_ref()
                    .map(|v| v.validate_part_headers(&weak_map, FUZZ_WALL_TIME));
                assert!(matches!(weak_res, Some(Err(ref e)) if e.is_validator_mismatch()));
            }

            // Duplicate ETag must fail with ValidatorMismatch.
            let mut dup = HeaderMap::new();
            dup.append(ETAG, val.clone());
            dup.append(ETAG, val.clone());
            let dup_res = strong
                .as_ref()
                .map(|v| v.validate_part_headers(&dup, FUZZ_WALL_TIME));
            assert!(matches!(dup_res, Some(Err(ref e)) if e.is_validator_mismatch()));
        }
        Some(SelectedValidator::StrongLastModified(val)) => {
            // RFC 9110 §13.1.5: Last-Modified must NEVER be chosen when any ETag header exists.
            assert_eq!(
                etag_count, 0,
                "StrongLastModified selected despite ETag presence: {probe_headers:?}"
            );
            assert!(strong_etag.is_none());
            assert!(!val.as_bytes().starts_with(b"\"") && !val.as_bytes().starts_with(b"W/"));
            assert!(
                strong
                    .as_ref()
                    .is_some_and(SelectedValidator::sends_if_range)
            );
            assert_eq!(
                strong.as_ref().and_then(SelectedValidator::if_range_header),
                Some(val.clone())
            );

            // Omitted Last-Modified on 206 is allowed (RFC 9110 §15.3.7).
            assert!(strong.as_ref().is_some_and(|v| {
                v.validate_part_headers(&HeaderMap::new(), FUZZ_WALL_TIME)
                    .is_ok()
            }));

            // Matching Last-Modified is allowed.
            let mut same = HeaderMap::new();
            same.insert(LAST_MODIFIED, val.clone());
            assert!(
                strong
                    .as_ref()
                    .is_some_and(|v| v.validate_part_headers(&same, FUZZ_WALL_TIME).is_ok())
            );

            // Unexpected ETag (strong, weak, or malformed) must fail.
            for bad_etag in ["\"v1\"", "W/\"v1\"", "not-an-etag"] {
                let mut with_etag = same.clone();
                with_etag.insert(ETAG, HeaderValue::from_static(bad_etag));
                let res = strong
                    .as_ref()
                    .map(|v| v.validate_part_headers(&with_etag, FUZZ_WALL_TIME));
                assert!(matches!(res, Some(Err(ref e)) if e.is_validator_mismatch()));
            }

            // Duplicate Last-Modified must fail.
            let mut dup = same;
            dup.append(LAST_MODIFIED, val.clone());
            let dup_res = strong
                .as_ref()
                .map(|v| v.validate_part_headers(&dup, FUZZ_WALL_TIME));
            assert!(matches!(dup_res, Some(Err(ref e)) if e.is_validator_mismatch()));
        }
        Some(SelectedValidator::Unvalidated) => {
            assert!(
                !matches!(strong, Some(SelectedValidator::Unvalidated)),
                "Validator::Strong must never return Unvalidated"
            );
        }
        None => {
            assert!(strong_etag.is_none());
        }
    }

    // Exercise validate_part_headers on fuzzed part_headers and verify postconditions.
    if let Some(ref sel) = strong {
        let res = sel.validate_part_headers(part_headers, FUZZ_WALL_TIME);
        if res.is_ok() {
            match sel {
                SelectedValidator::StrongEtag(exp) => {
                    let etags: Vec<_> = part_headers.get_all(ETAG).iter().collect();
                    assert_eq!(etags.len(), 1);
                    assert_eq!(trim_ows(etags[0].as_bytes()), exp.as_bytes());
                }
                SelectedValidator::StrongLastModified(_) => {
                    assert_eq!(part_headers.get_all(ETAG).iter().count(), 0);
                    assert!(part_headers.get_all(LAST_MODIFIED).iter().count() <= 1);
                }
                SelectedValidator::Unvalidated => {}
            }
        } else if let Err(ref err) = res {
            assert!(err.is_validator_mismatch());
        }
    }

    // Also exercise fixed StrongEtag and StrongLastModified validators against fuzzed part_headers.
    let fixed_etag = SelectedValidator::StrongEtag(HeaderValue::from_static(STRONG_ETAG_V1));
    if fixed_etag
        .validate_part_headers(part_headers, FUZZ_WALL_TIME)
        .is_ok()
    {
        let etags: Vec<_> = part_headers.get_all(ETAG).iter().collect();
        assert_eq!(etags.len(), 1);
        assert_eq!(trim_ows(etags[0].as_bytes()), STRONG_ETAG_V1.as_bytes());
    }
    let fixed_lm = SelectedValidator::StrongLastModified(HeaderValue::from_static(STRONG_LM_DATE));
    if fixed_lm
        .validate_part_headers(part_headers, FUZZ_WALL_TIME)
        .is_ok()
    {
        assert_eq!(part_headers.get_all(ETAG).iter().count(), 0);
        assert!(part_headers.get_all(LAST_MODIFIED).iter().count() <= 1);
    }

    // Structured 60-second clock-skew margin oracle (RFC 9110 §8.8.2.2 + Appendix B.4).
    let clamped_lm = lm_unix_secs % 4_102_444_800; // 1970..2100
    let delta = i64::from(date_delta_secs).clamp(-120, 300);
    if let Some(date_secs) = clamped_lm.checked_add_signed(delta)
        && date_secs < 4_102_444_800
        && let (Some(lm_hv), Some(date_hv)) = (
            unix_secs_to_imf_fixdate(clamped_lm),
            unix_secs_to_imf_fixdate(date_secs),
        )
    {
        let mut h = HeaderMap::new();
        h.insert(LAST_MODIFIED, lm_hv.clone());
        h.insert(DATE, date_hv);

        assert!(extract_validator(&h, Validator::StrongEtag, FUZZ_WALL_TIME).is_none());
        let got = extract_validator(&h, Validator::Strong, FUZZ_WALL_TIME);
        if delta >= 60 {
            assert_eq!(got, Some(SelectedValidator::StrongLastModified(lm_hv)));
        } else {
            assert_eq!(got, None);
        }

        // Weak ETag alongside qualifying Date/Last-Modified must still block fallback.
        h.insert(ETAG, HeaderValue::from_static("W/\"weak\""));
        assert_eq!(
            extract_validator(&h, Validator::Strong, FUZZ_WALL_TIME),
            None
        );
    }
}

// ── 2. Planning, HEAD probe, and 206 header validation (chunk_download/mod.rs)

#[allow(clippy::too_many_arguments)]
pub fn check_planning_and_header_invariants(
    small_total: u64,
    huge_total: u64,
    sizing: FuzzPartSizing,
    concurrency: Option<usize>,
    head_status: u16,
    head_headers: &HeaderMap,
    head_trailing_body: &[u8],
    validator_policy: FuzzValidator,
    max_bytes: Option<u64>,
    probe_get_headers: &HeaderMap,
    probe_end: u64,
    part_headers: &HeaderMap,
    range_start: u64,
    range_end: u64,
    range_total: u64,
) {
    // 2a. DownloadConfig validation and probe_get_end invariants.
    let cfg = DownloadConfig {
        probe: Probe::Get,
        sizing: sizing.into(),
        concurrency,
        max_bytes,
        validator: validator_policy.into(),
        retry: None,
        no_decompression: false,
    };
    let expect_zero = matches!(
        cfg.sizing,
        PartSizing::Chunks(0) | PartSizing::ChunkBytes(0)
    ) || cfg.concurrency == Some(0);
    match cfg.validate() {
        Ok(()) => {
            assert!(!expect_zero);
            let p_end = cfg.probe_get_end();
            match cfg.sizing {
                PartSizing::Chunks(_) => assert_eq!(p_end, 0),
                PartSizing::ChunkBytes(sz) => match max_bytes {
                    Some(0) => assert_eq!(p_end, 0),
                    Some(limit) => assert_eq!(p_end, (sz - 1).min(limit - 1)),
                    None => assert_eq!(p_end, sz - 1),
                },
            }
        }
        Err(err) => {
            assert!(expect_zero);
            assert!(matches!(err, AioductError::ZeroLimit { .. }));
        }
    }

    // 2b. ExpectedChunkRange::new invariants.
    match ExpectedChunkRange::new(range_start, range_end, range_total) {
        Ok(r) => {
            assert!(range_start <= range_end && range_end < range_total);
            assert_eq!(r.start(), range_start);
            assert_eq!(r.end(), range_end);
            assert_eq!(r.total(), range_total);
            assert_eq!(r.len(), (range_end - range_start) + 1);
            let hv = r.range_header_value();
            assert!(hv.is_ok());
            if let Ok(hv) = hv {
                assert!(hv.as_bytes().starts_with(b"bytes="));
            }
        }
        Err(_) => {
            assert!(range_start > range_end || range_end >= range_total);
        }
    }

    // 2c. plan_ranges exact partition coverage on bounded totals.
    let safe_sizing = match sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 32)),
        FuzzPartSizing::ChunkBytes(sz) => PartSizing::ChunkBytes(sz.clamp(1, 512)),
    };
    let bounded_total = small_total % 2049;
    let mut iter = plan_ranges(bounded_total, safe_sizing);
    let initial_rem = iter.remaining();
    let mut ranges = Vec::new();
    while let Some(r) = iter.next() {
        ranges.push(r);
        assert_eq!(
            iter.remaining(),
            initial_rem.saturating_sub(ranges.len() as u64)
        );
    }
    assert_eq!(iter.remaining(), 0);
    if bounded_total == 0 {
        assert!(ranges.is_empty());
    } else {
        assert!(!ranges.is_empty());
        assert_eq!(ranges[0].start(), 0);
        assert_eq!(ranges[ranges.len() - 1].end(), bounded_total - 1);
        let mut sum: u64 = 0;
        for (idx, r) in ranges.iter().enumerate() {
            assert!(r.start() <= r.end() && r.end() < bounded_total);
            assert_eq!(r.total(), bounded_total);
            assert_eq!(r.len(), (r.end() - r.start()) + 1);
            if idx > 0 {
                assert_eq!(
                    ranges[idx - 1].end() + 1,
                    r.start(),
                    "plan_ranges gap or overlap"
                );
            }
            sum += r.len();
        }
        assert_eq!(sum, bounded_total);
        match safe_sizing {
            PartSizing::Chunks(n) => {
                assert_eq!(ranges.len() as u64, (n as u64).min(bounded_total));
            }
            PartSizing::ChunkBytes(sz) => {
                assert_eq!(ranges.len() as u64, bounded_total.div_ceil(sz));
                for r in &ranges {
                    assert!(r.len() <= sz);
                }
            }
        }
    }

    // 2d. Lazy non-overflowing prefix check on huge totals (including u64::MAX).
    let huge_sizing = match sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 64)),
        FuzzPartSizing::ChunkBytes(sz) => PartSizing::ChunkBytes(sz.max(1)),
    };
    let mut prev_end: Option<u64> = None;
    for r in plan_ranges(huge_total, huge_sizing).take(8) {
        assert!(r.start() <= r.end() && r.end() < huge_total);
        assert_eq!(r.total(), huge_total);
        assert!(r.len() >= 1);
        if let Some(pe) = prev_end {
            assert_eq!(pe + 1, r.start());
        } else {
            assert_eq!(r.start(), 0);
        }
        prev_end = Some(r.end());
    }

    // 2e. classify_head_probe and finish_head_probe invariants.
    let status = StatusCode::from_u16(head_status).unwrap_or(StatusCode::OK);
    let policy: Validator = validator_policy.into();
    let classified = classify_head_probe(status, head_headers, policy, max_bytes, FUZZ_WALL_TIME);

    match &classified {
        Ok(HeadProbe::Ranged {
            total_size,
            validator,
            ..
        }) => {
            assert!(matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ));
            assert!(*total_size > 0);
            assert!(max_bytes.is_none_or(|limit| *total_size <= limit));
            assert!(accept_ranges_supports_bytes(head_headers));
            assert_eq!(
                extract_validator(head_headers, policy, FUZZ_WALL_TIME).as_ref(),
                Some(validator)
            );
        }
        Ok(HeadProbe::FallbackGet) => {}
        Err(err) => {
            assert!(matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ));
            assert!(err.is_download_too_large());
            if let AioductError::DownloadTooLarge {
                limit_bytes,
                actual_bytes: Some(actual),
            } = err
            {
                assert!(actual > limit_bytes);
            }
        }
    }

    if let Ok(head_resp) = build_response(
        PRIMARY_URL,
        status,
        head_headers.clone(),
        FuzzBody::from_slice(head_trailing_body, 2, false),
    ) {
        let finished = block_on_cooperative(finish_head_probe(
            head_resp,
            policy,
            max_bytes,
            FUZZ_WALL_TIME,
        ));
        assert!(finished.is_some());
        if let Some(fin_res) = finished {
            match (&classified, &fin_res) {
                (Ok(a), Ok(b)) => assert_eq!(a, b),
                (Err(a), Err(b)) => {
                    assert_eq!(a.is_download_too_large(), b.is_download_too_large())
                }
                _ => {
                    assert!(
                        classified.is_ok() == fin_res.is_ok(),
                        "finish_head_probe disagreed with classify_head_probe"
                    );
                }
            }
        }
    }

    // 2f. validate_probe_get_headers invariants.
    if let Ok(parsed) = validate_probe_get_headers(probe_get_headers, probe_end) {
        assert!(!is_multipart_byteranges(probe_get_headers));
        assert_eq!(probe_get_headers.get_all(CONTENT_RANGE).iter().count(), 1);
        assert_eq!(parsed.first, 0);
        assert!(parsed.last <= probe_end);
        assert_eq!(parsed.len, (parsed.last - parsed.first) + 1);
        assert!(parsed.complete_length.is_none_or(|t| parsed.last < t));
        if let Ok(Some(cl)) = parse_content_length(probe_get_headers, "probe") {
            assert_eq!(cl, parsed.len);
        }
    }

    // 2g. validate_part_headers invariants.
    let safe_total = range_total.max(1);
    let safe_start = range_start % safe_total;
    let safe_end = (safe_start + (range_end % (safe_total - safe_start))).min(safe_total - 1);
    if let Ok(expected) = ExpectedChunkRange::new(safe_start, safe_end, safe_total) {
        let sel = extract_validator(head_headers, policy, FUZZ_WALL_TIME).unwrap_or_else(|| {
            SelectedValidator::StrongEtag(HeaderValue::from_static(STRONG_ETAG_V1))
        });
        if let Ok(validated) = validate_part_headers(part_headers, expected, &sel, FUZZ_WALL_TIME) {
            assert!(!is_multipart_byteranges(part_headers));
            assert_eq!(part_headers.get_all(CONTENT_RANGE).iter().count(), 1);
            assert!(
                sel.validate_part_headers(part_headers, FUZZ_WALL_TIME)
                    .is_ok()
            );
            assert!(expected.start() <= validated.last && validated.last <= expected.end());
            assert_eq!(validated.len, (validated.last - expected.start()) + 1);
            if let Ok(Some(cl)) = parse_content_length(part_headers, "chunk") {
                assert_eq!(cl, validated.len);
            }
        }
    }

    // 2h. reconcile_part_encodings invariants under both policies.
    let probe_enc = parse_content_encodings(head_headers);
    let part_enc = parse_content_encodings(part_headers);
    let uri = Uri::from_static(PRIMARY_URL);
    let mut agreed_inherit = (!probe_enc.is_empty()).then(|| probe_enc.clone());
    let inherit_res = reconcile_part_encodings(
        &mut agreed_inherit,
        part_enc.clone(),
        OmittedEncodingPolicy::InheritProbe,
        &uri,
    );
    if !probe_enc.is_empty() && part_enc.is_empty() {
        assert!(inherit_res.is_ok());
        assert_eq!(agreed_inherit.as_deref(), Some(probe_enc.as_slice()));
    } else if !probe_enc.is_empty() && probe_enc != part_enc {
        assert!(inherit_res.is_err());
    }
    let mut agreed_explicit = (!probe_enc.is_empty()).then(|| probe_enc.clone());
    let explicit_res = reconcile_part_encodings(
        &mut agreed_explicit,
        part_enc.clone(),
        OmittedEncodingPolicy::RequireExplicit,
        &uri,
    );
    if !probe_enc.is_empty() && part_enc.is_empty() {
        assert!(explicit_res.is_err());
    } else if !probe_enc.is_empty() && probe_enc == part_enc {
        assert!(explicit_res.is_ok());
    }
    // Exercise agreed == None adoption path and subsequent mismatch detection.
    let mut agreed_none = None;
    assert!(
        reconcile_part_encodings(
            &mut agreed_none,
            part_enc.clone(),
            OmittedEncodingPolicy::RequireExplicit,
            &uri,
        )
        .is_ok()
    );
    assert_eq!(agreed_none.as_deref(), Some(part_enc.as_slice()));
    let mismatch_enc = if part_enc.is_empty() {
        vec!["gzip".to_owned()]
    } else {
        vec!["x-mismatch".to_owned()]
    };
    assert!(
        reconcile_part_encodings(
            &mut agreed_none,
            mismatch_enc,
            OmittedEncodingPolicy::RequireExplicit,
            &uri,
        )
        .is_err()
    );

    // 2i. DownloadConfig edge errors (Chunks(0), ChunkBytes(0), concurrency: Some(0), max_bytes: Some(0)).
    for bad_cfg in [
        DownloadConfig {
            sizing: PartSizing::Chunks(0),
            ..DownloadConfig::default()
        },
        DownloadConfig {
            sizing: PartSizing::ChunkBytes(0),
            ..DownloadConfig::default()
        },
        DownloadConfig {
            concurrency: Some(0),
            ..DownloadConfig::default()
        },
    ] {
        assert!(matches!(
            bad_cfg.validate(),
            Err(AioductError::ZeroLimit { .. })
        ));
    }
    let zero_max = DownloadConfig {
        probe: Probe::Get,
        sizing: PartSizing::ChunkBytes(16),
        max_bytes: Some(0),
        ..DownloadConfig::default()
    };
    assert!(zero_max.validate().is_ok());
    assert_eq!(zero_max.probe_get_end(), 0);
}

// ── 3. Structured end-to-end download oracle across all 5 engine entry points ─

struct OracleTransport {
    scenario: FuzzOracleScenario,
    wire_payload: Vec<u8>,
    wire_encoding: Option<&'static str>,
    accept_encoding: AcceptEncoding,
    state: Mutex<OracleTransportState>,
}

#[derive(Default)]
struct OracleTransportState {
    get_count: usize,
    failed_once: bool,
    recorded: Vec<RecordedReq>,
}

fn maybe_encode_payload(payload: &[u8], use_gzip: bool) -> (Vec<u8>, Option<&'static str>) {
    if use_gzip {
        #[cfg(feature = "gzip")]
        {
            return (
                crate::decompress::fuzz_harness::encode_gzip(payload),
                Some("gzip"),
            );
        }
        #[cfg(not(feature = "gzip"))]
        {
            return (payload.to_vec(), Some("x-fuzz-custom"));
        }
    }
    (payload.to_vec(), Some("x-fuzz-custom"))
}

fn make_accept_encoding() -> AcceptEncoding {
    #[allow(unused_mut)]
    let mut accept = AcceptEncoding::none();
    #[cfg(feature = "gzip")]
    {
        accept.gzip = true;
    }
    accept
}

fn insert_server_validator(headers: &mut HeaderMap, kind: FuzzServerValidator, is_206_part: bool) {
    match kind {
        FuzzServerValidator::StrongEtag => {
            headers.insert(ETAG, HeaderValue::from_static(STRONG_ETAG_V1));
        }
        FuzzServerValidator::StrongLastModified => {
            if !is_206_part {
                headers.insert(LAST_MODIFIED, HeaderValue::from_static(STRONG_LM_DATE));
                headers.insert(DATE, HeaderValue::from_static(STRONG_DATE_HEADER));
            }
        }
        FuzzServerValidator::WeakEtag => {
            headers.insert(ETAG, HeaderValue::from_static("W/\"weak-v1\""));
        }
        FuzzServerValidator::Absent => {}
    }
}

fn parse_range_header(raw: &str) -> Option<(usize, usize)> {
    let spec = raw.strip_prefix("bytes=")?;
    let (a, b) = spec.split_once('-')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

impl OracleTransport {
    fn new(scenario: FuzzOracleScenario) -> Self {
        let (wire_payload, wire_encoding) = match scenario.server_mode {
            FuzzOracleServerMode::EncodedOmittedOn206 { use_gzip } => {
                maybe_encode_payload(&scenario.payload, use_gzip)
            }
            _ => (scenario.payload.clone(), None),
        };
        Self {
            scenario,
            wire_payload,
            wire_encoding,
            accept_encoding: make_accept_encoding(),
            state: Mutex::new(OracleTransportState::default()),
        }
    }

    fn check_all_recorded(&self) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for req in &guard.recorded {
            verify_request_invariants(req);
        }
    }

    fn full_get_bytes(&self, no_decompression: bool) -> &[u8] {
        // Real HttpEngine decompresses full 200/203 responses automatically when
        // `!opts.no_decompression` and `accept_encoding.supports_encoding(enc)`.
        if let Some(enc) = self.wire_encoding
            && !no_decompression
            && self.accept_encoding.supports_encoding(enc)
        {
            &self.scenario.payload
        } else {
            &self.wire_payload
        }
    }
}

impl DownloadTransport for OracleTransport {
    type Body = FuzzBody;
    type Sleep = YieldOnceSleep;
    type RequestFut<'a>
        = Ready<Result<Response<FuzzBody>, AioductError>>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        _url: &'a str,
        _retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        let rec = RecordedReq {
            method: "HEAD",
            range: None,
            if_range: None,
            no_decompression: true,
        };
        verify_request_invariants(&rec);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recorded
            .push(rec);

        let mut headers = HeaderMap::new();
        if let FuzzOracleServerMode::HeadFallbackGet { head_status } = self.scenario.server_mode {
            let status =
                StatusCode::from_u16(head_status).unwrap_or(StatusCode::METHOD_NOT_ALLOWED);
            if matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ) {
                headers.insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
                if let Ok(hv) = HeaderValue::from_str(&self.wire_payload.len().to_string()) {
                    headers.insert(CONTENT_LENGTH, hv);
                }
            }
            return future::ready(build_response(
                PRIMARY_URL,
                status,
                headers,
                FuzzBody::from_slice(&[], 1, false),
            ));
        }

        headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Ok(hv) = HeaderValue::from_str(&self.wire_payload.len().to_string()) {
            headers.insert(CONTENT_LENGTH, hv);
        }
        if let Some(enc) = self.wire_encoding {
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static(enc));
        }
        insert_server_validator(&mut headers, self.scenario.server_validator, false);

        future::ready(build_response(
            PRIMARY_URL,
            StatusCode::OK,
            headers,
            FuzzBody::from_slice(&[], 1, false),
        ))
    }

    fn send_get<'a>(
        &'a self,
        _url: &'a str,
        opts: GetOptions,
        _retry: Option<&'a RetryConfig>,
        _attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        let range_str = opts
            .range
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let if_range_str = opts
            .if_range
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let rec = RecordedReq {
            method: "GET",
            range: range_str.clone(),
            if_range: if_range_str,
            no_decompression: opts.no_decompression,
        };
        verify_request_invariants(&rec);

        let (get_idx, should_fail_now) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let idx = guard.get_count;
            guard.get_count += 1;
            guard.recorded.push(rec);
            if idx >= MAX_FUZZ_REQUESTS {
                return future::ready(Err(AioductError::Internal {
                    message: "fuzz request cap",
                }));
            }
            let fail = matches!(
                self.scenario.server_mode,
                FuzzOracleServerMode::TransientRetryThenSucceed { fail_get_idx, .. }
                if idx == fail_get_idx && !guard.failed_once
            );
            if fail {
                guard.failed_once = true;
            }
            (idx, fail)
        };

        // Full GET (no Range header).
        let Some(ref raw_range) = range_str else {
            let data = self.full_get_bytes(opts.no_decompression);
            let mut headers = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&data.len().to_string()) {
                headers.insert(CONTENT_LENGTH, hv);
            }
            if should_fail_now {
                let mid = matches!(
                    self.scenario.server_mode,
                    FuzzOracleServerMode::TransientRetryThenSucceed {
                        mid_body_fail: true,
                        ..
                    }
                );
                if mid {
                    let partial = &data[..data.len() / 2];
                    let body = FuzzBody::from_frames(
                        vec![Bytes::copy_from_slice(partial)],
                        FuzzBodyFault::RetryableIo,
                        self.scenario.yield_pending_once,
                    );
                    return future::ready(build_response(
                        PRIMARY_URL,
                        StatusCode::OK,
                        headers,
                        body,
                    ));
                }
            }
            let body = FuzzBody::from_slice(
                data,
                self.scenario.frame_split,
                self.scenario.yield_pending_once,
            );
            return future::ready(build_response(PRIMARY_URL, StatusCode::OK, headers, body));
        };

        // Probe::Get 416 scenario on the first GET.
        if let FuzzOracleServerMode::ProbeGet416 { unsatisfied_total } = self.scenario.server_mode
            && get_idx == 0
        {
            let mut headers = HeaderMap::new();
            if let Some(tot) = unsatisfied_total
                && let Ok(hv) = HeaderValue::from_str(&format!("bytes */{tot}"))
            {
                headers.insert(CONTENT_RANGE, hv);
            }
            return future::ready(build_response(
                PRIMARY_URL,
                StatusCode::RANGE_NOT_SATISFIABLE,
                headers,
                FuzzBody::from_slice(&[], 1, false),
            ));
        }

        // Full 200/203 replacement triggered on a chosen GET index.
        if let FuzzOracleServerMode::FullReplacementOnPart {
            trigger_get_idx,
            status_203,
        } = self.scenario.server_mode
            && get_idx == trigger_get_idx
        {
            let status = if status_203 {
                StatusCode::NON_AUTHORITATIVE_INFORMATION
            } else {
                StatusCode::OK
            };
            let mut headers = HeaderMap::new();
            if let Ok(hv) =
                HeaderValue::from_str(&self.scenario.replacement_payload.len().to_string())
            {
                headers.insert(CONTENT_LENGTH, hv);
            }
            headers.insert(ETAG, HeaderValue::from_static("\"fuzz-v2\""));
            let body = FuzzBody::from_slice(
                &self.scenario.replacement_payload,
                self.scenario.frame_split,
                self.scenario.yield_pending_once,
            );
            return future::ready(build_response(PRIMARY_URL, status, headers, body));
        }

        // Empty payload cannot satisfy bytes=0-*; return 416 bytes */0.
        if self.wire_payload.is_empty() {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_RANGE, HeaderValue::from_static("bytes */0"));
            return future::ready(build_response(
                PRIMARY_URL,
                StatusCode::RANGE_NOT_SATISFIABLE,
                headers,
                FuzzBody::from_slice(&[], 1, false),
            ));
        }

        let Some((start, req_end)) = parse_range_header(raw_range) else {
            return future::ready(Err(AioductError::InvalidHeader("invalid range".into())));
        };
        let mut end = req_end.min(self.wire_payload.len() - 1);
        if let FuzzOracleServerMode::PrefixSubrange { max_part_len } = self.scenario.server_mode {
            let cap = (max_part_len.max(1) as usize).saturating_sub(1);
            end = end.min(start.saturating_add(cap));
        }
        let slice = &self.wire_payload[start..=end];

        let mut headers = HeaderMap::new();
        if let Ok(hv) =
            HeaderValue::from_str(&format!("bytes {start}-{end}/{}", self.wire_payload.len()))
        {
            headers.insert(CONTENT_RANGE, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&slice.len().to_string()) {
            headers.insert(CONTENT_LENGTH, hv);
        }
        let is_probe_get_first = self.scenario.probe == FuzzProbe::Get && get_idx == 0;
        // Under EncodedOmittedOn206, omit Content-Encoding on non-probe 206 parts when
        // If-Range was sent (to test OmittedEncodingPolicy::InheritProbe); otherwise echo it.
        if let Some(enc) = self.wire_encoding
            && (is_probe_get_first || opts.if_range.is_none())
        {
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static(enc));
        }
        insert_server_validator(
            &mut headers,
            self.scenario.server_validator,
            !is_probe_get_first,
        );

        let body = if should_fail_now {
            let partial = &slice[..slice.len() / 2];
            FuzzBody::from_frames(
                vec![Bytes::copy_from_slice(partial)],
                FuzzBodyFault::RetryableIo,
                self.scenario.yield_pending_once,
            )
        } else {
            FuzzBody::from_slice(
                slice,
                self.scenario.frame_split,
                self.scenario.yield_pending_once,
            )
        };
        future::ready(build_response(
            PRIMARY_URL,
            StatusCode::PARTIAL_CONTENT,
            headers,
            body,
        ))
    }

    fn sleep(&self, _duration: Duration) -> Self::Sleep {
        YieldOnceSleep {
            pending_left: u8::from(self.scenario.yield_pending_once),
        }
    }

    fn wall_now(&self) -> UnixTime {
        FUZZ_WALL_TIME
    }

    fn accept_encoding(&self) -> AcceptEncoding {
        self.accept_encoding.clone()
    }

    fn default_retry(&self) -> Option<&RetryConfig> {
        None
    }
}

pub fn run_oracle_download_scenario(scenario: FuzzOracleScenario) {
    let safe_sizing = match scenario.sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 8)),
        FuzzPartSizing::ChunkBytes(sz) => PartSizing::ChunkBytes(sz.clamp(1, 128)),
    };
    let retry_cfg = if scenario.max_retries > 0 {
        Some(RetryConfig {
            max_retries: scenario.max_retries.min(3),
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(2),
            backoff_multiplier: 1.0,
            retry_on_status: true,
            budget: Some(RetryBudget::new(8, 1)),
            classifier: None,
        })
    } else {
        None
    };

    let config = DownloadConfig {
        probe: scenario.probe.into(),
        sizing: safe_sizing,
        concurrency: scenario.concurrency.map(|c| c.clamp(1, 6)),
        max_bytes: scenario.max_bytes,
        validator: scenario.validator_policy.into(),
        retry: retry_cfg,
        no_decompression: scenario.no_decompression,
    };

    // 1. run_download_into (with caller prefix to verify OutputGuard rollback/preservation)
    let t_into = OracleTransport::new(scenario.clone());
    let mut out = CALLER_PREFIX.to_vec();
    let res_into = block_on_cooperative(run_download_into(&t_into, PRIMARY_URL, &config, &mut out));
    t_into.check_all_recorded();
    assert!(res_into.is_some());
    let Some(res_into) = res_into else {
        return;
    };

    let is_expected_bytes = |actual: &[u8]| -> bool {
        actual == scenario.payload.as_slice()
            || actual == t_into.wire_payload.as_slice()
            || (matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
            ) && actual == scenario.replacement_payload.as_slice())
            || (matches!(
                scenario.server_mode,
                FuzzOracleServerMode::ProbeGet416 {
                    unsatisfied_total: Some(0)
                }
            ) && actual.is_empty())
    };

    let expected_bytes = match &res_into {
        Ok(written) => {
            assert_eq!(&out[..CALLER_PREFIX.len()], CALLER_PREFIX);
            let appended = &out[CALLER_PREFIX.len()..];
            assert_eq!(*written, appended.len() as u64);
            assert!(
                config.max_bytes.is_none_or(|limit| *written <= limit),
                "run_download_into exceeded max_bytes"
            );
            assert!(
                is_expected_bytes(appended),
                "reassembled bytes did not match expected representation (len={})",
                appended.len()
            );
            Some(appended.to_vec())
        }
        Err(_) => {
            assert_eq!(
                out.as_slice(),
                CALLER_PREFIX,
                "OutputGuard must restore caller buffer on error"
            );
            None
        }
    };

    // 2. run_download_chunks_local
    let t_chunks_local = OracleTransport::new(scenario.clone());
    let res_chunks_local = block_on_cooperative(run_download_chunks_local(
        &t_chunks_local,
        PRIMARY_URL,
        &config,
    ));
    t_chunks_local.check_all_recorded();
    assert!(res_chunks_local.is_some());
    if let Some(Ok(chunks_res)) = res_chunks_local {
        let flat = verify_chunks_contiguous(&chunks_res);
        assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        assert!(is_expected_bytes(&flat));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &flat, exp,
                "download_chunks_local disagreed with download_into"
            );
        }
    }

    // 3. run_download_to_sink_local
    let t_sink_local = OracleTransport::new(scenario.clone());
    let sink_local = FuzzInMemorySink::new(false, None);
    let sink_local_state = Arc::clone(&sink_local.state);
    let res_sink_local = block_on_cooperative(run_download_to_sink_local(
        &t_sink_local,
        PRIMARY_URL,
        &config,
        sink_local,
    ));
    t_sink_local.check_all_recorded();
    assert!(res_sink_local.is_some());
    if let Some(Ok(written)) = res_sink_local {
        assert!(config.max_bytes.is_none_or(|l| written <= l));
        let buf = sink_local_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buf
            .clone();
        assert_eq!(buf.len() as u64, written);
        assert!(is_expected_bytes(&buf));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &buf, exp,
                "download_to_sink_local disagreed with download_into"
            );
        }
    }

    // 4. run_download_chunks_send (exercises TaskGroup, WorkerDropGuard, SharedParallelJob)
    let t_chunks_send = Arc::new(OracleTransport::new(scenario.clone()));
    let res_chunks_send = block_on_cooperative(run_download_chunks_send::<FuzzSendRuntime, _>(
        Arc::clone(&t_chunks_send),
        PRIMARY_URL.to_owned(),
        config.clone(),
    ));
    t_chunks_send.check_all_recorded();
    assert!(res_chunks_send.is_some());
    if let Some(Ok(chunks_res)) = res_chunks_send {
        let flat = verify_chunks_contiguous(&chunks_res);
        assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        assert!(is_expected_bytes(&flat));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &flat, exp,
                "download_chunks_send disagreed with download_into"
            );
        }
    }

    // 5. run_download_to_sink_send
    let t_sink_send = Arc::new(OracleTransport::new(scenario.clone()));
    let sink_send = FuzzInMemorySink::new(false, None);
    let sink_send_state = Arc::clone(&sink_send.state);
    let res_sink_send = block_on_cooperative(run_download_to_sink_send::<FuzzSendRuntime, _, _>(
        Arc::clone(&t_sink_send),
        PRIMARY_URL.to_owned(),
        config.clone(),
        sink_send,
    ));
    t_sink_send.check_all_recorded();
    assert!(res_sink_send.is_some());
    if let Some(Ok(written)) = res_sink_send {
        assert!(config.max_bytes.is_none_or(|l| written <= l));
        let buf = sink_send_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buf
            .clone();
        assert_eq!(buf.len() as u64, written);
        assert!(is_expected_bytes(&buf));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &buf, exp,
                "download_to_sink_send disagreed with download_into"
            );
        }
    }

    // 6. RetryBudget exhaustion & refund-on-cancel exercise on transient failure mode.
    if matches!(
        scenario.server_mode,
        FuzzOracleServerMode::TransientRetryThenSucceed { .. }
    ) && scenario.max_retries > 0
    {
        let tight_cfg = DownloadConfig {
            retry: Some(RetryConfig {
                max_retries: scenario.max_retries.min(3),
                initial_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(10),
                backoff_multiplier: 1.0,
                retry_on_status: true,
                budget: Some(RetryBudget::new(1, 0)),
                classifier: None,
            }),
            ..config.clone()
        };
        let mut tight_scenario = scenario.clone();
        tight_scenario.yield_pending_once = true;
        let t_budget = OracleTransport::new(tight_scenario.clone());
        let mut budget_out = CALLER_PREFIX.to_vec();
        let budget_res = block_on_cooperative(run_download_into(
            &t_budget,
            PRIMARY_URL,
            &tight_cfg,
            &mut budget_out,
        ));
        assert!(budget_res.is_some());
        if let Some(Err(_)) = budget_res {
            assert_eq!(budget_out.as_slice(), CALLER_PREFIX);
        }
        t_budget.check_all_recorded();

        // Cancel during backoff sleep so `BodyRetryReservation::drop` refunds the budget token.
        let t_refund = OracleTransport::new(tight_scenario);
        let mut refund_out = CALLER_PREFIX.to_vec();
        let completed = poll_and_cancel_cooperative(
            run_download_into(&t_refund, PRIMARY_URL, &tight_cfg, &mut refund_out),
            2,
        );
        if !completed {
            assert_eq!(refund_out.as_slice(), CALLER_PREFIX);
        }
        t_refund.check_all_recorded();
    }

    // 7. Mid-flight cancellation rollback check across engine.rs and parallel.rs
    if scenario.cancel_after_polls > 0 && !scenario.payload.is_empty() {
        let mut cancel_scenario = scenario;
        cancel_scenario.yield_pending_once = true;
        cancel_scenario.frame_split = cancel_scenario.frame_split.max(2);
        let max_polls = cancel_scenario_polls(config.effective_concurrency());

        let t_cancel = OracleTransport::new(cancel_scenario.clone());
        let mut cancel_out = CALLER_PREFIX.to_vec();
        let completed = poll_and_cancel_cooperative(
            run_download_into(&t_cancel, PRIMARY_URL, &config, &mut cancel_out),
            max_polls,
        );
        if !completed {
            assert_eq!(
                cancel_out.as_slice(),
                CALLER_PREFIX,
                "OutputGuard must restore caller buffer on mid-flight future cancellation"
            );
        }
        t_cancel.check_all_recorded();

        let t_cancel_cl = OracleTransport::new(cancel_scenario.clone());
        let _ = poll_and_cancel_cooperative(
            run_download_chunks_local(&t_cancel_cl, PRIMARY_URL, &config),
            max_polls,
        );
        t_cancel_cl.check_all_recorded();

        let t_cancel_sl = OracleTransport::new(cancel_scenario.clone());
        let sink_cl = FuzzInMemorySink::new(false, None);
        let _ = poll_and_cancel_cooperative(
            run_download_to_sink_local(&t_cancel_sl, PRIMARY_URL, &config, sink_cl),
            max_polls,
        );
        t_cancel_sl.check_all_recorded();

        let t_cancel_cs = Arc::new(OracleTransport::new(cancel_scenario.clone()));
        let _ = poll_and_cancel_cooperative(
            run_download_chunks_send::<FuzzSendRuntime, _>(
                Arc::clone(&t_cancel_cs),
                PRIMARY_URL.to_owned(),
                config.clone(),
            ),
            max_polls,
        );
        t_cancel_cs.check_all_recorded();

        let t_cancel_ss = Arc::new(OracleTransport::new(cancel_scenario.clone()));
        let sink_ss = FuzzInMemorySink::new(false, None);
        let _ = poll_and_cancel_cooperative(
            run_download_to_sink_send::<FuzzSendRuntime, _, _>(
                Arc::clone(&t_cancel_ss),
                PRIMARY_URL.to_owned(),
                config.clone(),
                sink_ss,
            ),
            max_polls,
        );
        t_cancel_ss.check_all_recorded();

        // Exercise unpolled dropped worker task path (`WorkerDropGuard` -> `WorkerExit::Aborted`).
        if config.effective_concurrency() >= 2
            && cancel_scenario.server_validator == FuzzServerValidator::StrongEtag
            && cancel_scenario.probe == FuzzProbe::Head
            && matches!(
                cancel_scenario.server_mode,
                FuzzOracleServerMode::CleanRanged
            )
        {
            let t_drop = Arc::new(OracleTransport::new(cancel_scenario));
            let res_drop = block_on_cooperative(run_download_chunks_send::<DropSpawnRuntime, _>(
                Arc::clone(&t_drop),
                PRIMARY_URL.to_owned(),
                config,
            ));
            assert!(matches!(res_drop, Some(Err(_))));
            t_drop.check_all_recorded();
        }
    }
}

fn cancel_scenario_polls(concurrency: usize) -> usize {
    concurrency.clamp(1, 3)
}

// ── 4. Adversarial scripted download fuzzing ─────────────────────────────────

struct ScriptedTransport {
    head: FuzzScriptedResponse,
    gets: Vec<FuzzScriptedResponse>,
    accept_encoding: AcceptEncoding,
    state: Mutex<ScriptedTransportState>,
}

#[derive(Default)]
struct ScriptedTransportState {
    get_idx: usize,
    recorded: Vec<RecordedReq>,
    part_206_count: usize,
    saw_200_or_203: bool,
    saw_416_empty: bool,
    all_206_lacked_strong_validator: bool,
}

impl ScriptedTransport {
    fn new(head: FuzzScriptedResponse, gets: Vec<FuzzScriptedResponse>) -> Self {
        Self {
            head,
            gets,
            accept_encoding: make_accept_encoding(),
            state: Mutex::new(ScriptedTransportState {
                all_206_lacked_strong_validator: true,
                ..ScriptedTransportState::default()
            }),
        }
    }

    fn materialize(
        &self,
        spec: &FuzzScriptedResponse,
        is_get: bool,
    ) -> Result<Response<FuzzBody>, AioductError> {
        if let Some(err) = fault_to_error(spec.send_fault) {
            return Err(err);
        }
        let status = StatusCode::from_u16(spec.status).unwrap_or(StatusCode::OK);
        if is_get {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ) {
                guard.saw_200_or_203 = true;
            } else if status == StatusCode::RANGE_NOT_SATISFIABLE {
                guard.saw_416_empty = true;
            } else if status == StatusCode::PARTIAL_CONTENT {
                guard.part_206_count += 1;
                if extract_validator(&spec.headers, Validator::Strong, FUZZ_WALL_TIME).is_some() {
                    guard.all_206_lacked_strong_validator = false;
                }
            }
        }
        let url = if spec.use_alt_url {
            ALT_URL
        } else {
            PRIMARY_URL
        };
        let frames = spec
            .body_frames
            .iter()
            .map(|f| Bytes::copy_from_slice(f))
            .collect();
        let body = FuzzBody::from_frames(frames, spec.trailing_body_fault, spec.yield_pending_once);
        build_response(url, status, spec.headers.clone(), body)
    }

    fn check_invariants(&self, policy: Validator, succeeded: bool) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for req in &guard.recorded {
            verify_request_invariants(req);
        }
        // Under Validator::StrongEtag, if the server never returned a 200/203 or 416
        // and no 206 had a strong validator, combining >= 2 partial responses must never succeed.
        if succeeded
            && policy == Validator::StrongEtag
            && !guard.saw_200_or_203
            && !guard.saw_416_empty
            && guard.part_206_count >= 2
        {
            assert!(
                !guard.all_206_lacked_strong_validator,
                "multi-part 206 assembly succeeded under Validator::StrongEtag with zero strong validators"
            );
        }
    }
}

impl DownloadTransport for ScriptedTransport {
    type Body = FuzzBody;
    type Sleep = YieldOnceSleep;
    type RequestFut<'a>
        = Ready<Result<Response<FuzzBody>, AioductError>>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        _url: &'a str,
        _retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        let rec = RecordedReq {
            method: "HEAD",
            range: None,
            if_range: None,
            no_decompression: true,
        };
        verify_request_invariants(&rec);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recorded
            .push(rec);
        future::ready(self.materialize(&self.head, false))
    }

    fn send_get<'a>(
        &'a self,
        _url: &'a str,
        opts: GetOptions,
        _retry: Option<&'a RetryConfig>,
        _attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        let rec = RecordedReq {
            method: "GET",
            range: opts.range.and_then(|v| v.to_str().ok().map(str::to_owned)),
            if_range: opts
                .if_range
                .and_then(|v| v.to_str().ok().map(str::to_owned)),
            no_decompression: opts.no_decompression,
        };
        verify_request_invariants(&rec);
        let idx = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let idx = guard.get_idx;
            guard.get_idx += 1;
            guard.recorded.push(rec);
            idx
        };
        if idx >= MAX_FUZZ_REQUESTS || self.gets.is_empty() {
            return future::ready(Err(AioductError::Internal {
                message: "fuzz scripted GET budget exhausted",
            }));
        }
        let spec = &self.gets[idx % self.gets.len()];
        future::ready(self.materialize(spec, true))
    }

    fn sleep(&self, _duration: Duration) -> Self::Sleep {
        YieldOnceSleep { pending_left: 0 }
    }

    fn wall_now(&self) -> UnixTime {
        FUZZ_WALL_TIME
    }

    fn accept_encoding(&self) -> AcceptEncoding {
        self.accept_encoding.clone()
    }

    fn default_retry(&self) -> Option<&RetryConfig> {
        None
    }
}

pub fn run_adversarial_download_scenario(scenario: FuzzAdversarialScenario) {
    let retry_cfg = if scenario.max_retries > 0 {
        Some(RetryConfig {
            max_retries: scenario.max_retries.min(2),
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(2),
            backoff_multiplier: 1.0,
            retry_on_status: true,
            budget: Some(RetryBudget::new(4, 1)),
            classifier: None,
        })
    } else {
        None
    };

    let policy: Validator = scenario.validator_policy.into();
    let config = DownloadConfig {
        probe: scenario.probe.into(),
        sizing: scenario.sizing.into(),
        concurrency: scenario.concurrency.map(|c| c.min(6)),
        max_bytes: scenario.max_bytes,
        validator: policy,
        retry: retry_cfg,
        no_decompression: scenario.no_decompression,
    };

    // 1. run_download_into
    let t1 = ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    );
    let mut out = CALLER_PREFIX.to_vec();
    let r1 = block_on_cooperative(run_download_into(&t1, PRIMARY_URL, &config, &mut out));
    assert!(r1.is_some());
    if let Some(res) = r1 {
        t1.check_invariants(policy, res.is_ok());
        match res {
            Ok(written) => {
                assert_eq!(&out[..CALLER_PREFIX.len()], CALLER_PREFIX);
                assert_eq!(out.len() - CALLER_PREFIX.len(), written as usize);
                assert!(config.max_bytes.is_none_or(|l| written <= l));
            }
            Err(_) => {
                assert_eq!(
                    out.as_slice(),
                    CALLER_PREFIX,
                    "OutputGuard must restore caller buffer on adversarial error"
                );
            }
        }
    }

    // 2. run_download_chunks_local
    let t2 = ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    );
    let r2 = block_on_cooperative(run_download_chunks_local(&t2, PRIMARY_URL, &config));
    assert!(r2.is_some());
    if let Some(res) = r2 {
        t2.check_invariants(policy, res.is_ok());
        if let Ok(chunks_res) = res {
            let _ = verify_chunks_contiguous(&chunks_res);
            assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        }
    }

    // 3. run_download_to_sink_local (including injected sink errors)
    let t3 = ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    );
    let sink3 = FuzzInMemorySink::new(
        scenario.fail_sink_on_prepare,
        scenario.fail_sink_on_write_idx,
    );
    let sink3_state = Arc::clone(&sink3.state);
    let r3 = block_on_cooperative(run_download_to_sink_local(&t3, PRIMARY_URL, &config, sink3));
    assert!(r3.is_some());
    if let Some(res) = r3 {
        t3.check_invariants(policy, res.is_ok());
        let sink_failed = sink3_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed_since_prepare;
        if sink_failed {
            assert!(
                res.is_err(),
                "download_to_sink_local must abort with Err when sink returns an error"
            );
        }
        if let Ok(written) = res {
            assert!(config.max_bytes.is_none_or(|l| written <= l));
        }
    }

    // 4. run_download_chunks_send
    let t4 = Arc::new(ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    ));
    let r4 = block_on_cooperative(run_download_chunks_send::<FuzzSendRuntime, _>(
        Arc::clone(&t4),
        PRIMARY_URL.to_owned(),
        config.clone(),
    ));
    assert!(r4.is_some());
    if let Some(res) = r4 {
        t4.check_invariants(policy, res.is_ok());
        if let Ok(chunks_res) = res {
            let _ = verify_chunks_contiguous(&chunks_res);
            assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        }
    }

    // 5. run_download_to_sink_send
    let t5 = Arc::new(ScriptedTransport::new(
        scenario.head_response,
        scenario.get_responses,
    ));
    let sink5 = FuzzInMemorySink::new(
        scenario.fail_sink_on_prepare,
        scenario.fail_sink_on_write_idx,
    );
    let sink5_state = Arc::clone(&sink5.state);
    let r5 = block_on_cooperative(run_download_to_sink_send::<FuzzSendRuntime, _, _>(
        Arc::clone(&t5),
        PRIMARY_URL.to_owned(),
        config.clone(),
        sink5,
    ));
    assert!(r5.is_some());
    if let Some(res) = r5 {
        t5.check_invariants(policy, res.is_ok());
        let sink_failed = sink5_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed_since_prepare;
        if sink_failed {
            assert!(
                res.is_err(),
                "download_to_sink_send must abort with Err when sink returns an error"
            );
        }
        if let Ok(written) = res {
            assert!(scenario.max_bytes.is_none_or(|l| written <= l));
        }
    }

    // 6. Exercise mid-flight cancellation on SendMode parallel workers under adversarial scripts.
    if config.effective_concurrency() >= 2 && config.validate().is_ok() {
        let t_cancel = Arc::new(ScriptedTransport::new(t5.head.clone(), t5.gets.clone()));
        let _ = poll_and_cancel_cooperative(
            run_download_chunks_send::<FuzzSendRuntime, _>(
                Arc::clone(&t_cancel),
                PRIMARY_URL.to_owned(),
                config,
            ),
            2,
        );
        t_cancel.check_invariants(policy, false);
    }
}

// ── 5. Driver end-to-end fuzzing (chunk_download/driver.rs) ──────────────────

const DRIVER_URL: &str = "http://chunk-fuzz.test/object.bin";
const DRIVER_INVALID_URL: &str = "://invalid url";

struct FuzzTcpTransport<S> {
    stream: S,
    _disposal: FuzzSyncDisposal,
}

struct FuzzSyncDisposal(Option<TransportLifetime>);

impl Drop for FuzzSyncDisposal {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(lifetime) = self.0.take()
        {
            lifetime.finish(Ok(()));
        }
    }
}

impl<S> FuzzTcpTransport<S> {
    fn connected(result: io::Result<S>, lifetime: TransportLifetime) -> io::Result<Self> {
        match result {
            Ok(stream) => Ok(Self {
                stream,
                _disposal: FuzzSyncDisposal(Some(lifetime)),
            }),
            Err(err) => {
                lifetime.finish(Ok(()));
                Err(err)
            }
        }
    }
}

impl<S: Read + Unpin> Read for FuzzTcpTransport<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: Write + Unpin> Write for FuzzTcpTransport<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

impl<S: SocketConfig> SocketConfig for FuzzTcpTransport<S> {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        self.stream.set_keepalive(time, interval, retries)
    }
}

struct DriverServerState {
    scenario: FuzzDriverScenario,
    get_count: usize,
    failed_once: bool,
    recorded: Vec<RecordedReq>,
}

impl DriverServerState {
    fn validator_header_lines(&self, is_206_part: bool) -> String {
        match self.scenario.server_validator {
            FuzzServerValidator::StrongEtag => format!("ETag: {STRONG_ETAG_V1}\r\n"),
            FuzzServerValidator::StrongLastModified => {
                if is_206_part {
                    String::new()
                } else {
                    format!("Last-Modified: {STRONG_LM_DATE}\r\nDate: {STRONG_DATE_HEADER}\r\n")
                }
            }
            FuzzServerValidator::WeakEtag => "ETag: W/\"weak-v1\"\r\n".to_owned(),
            FuzzServerValidator::Absent => String::new(),
        }
    }

    fn build_http1_response(&mut self, request_bytes: &[u8]) -> Vec<u8> {
        let req = String::from_utf8_lossy(request_bytes);
        let first_line = req.lines().next().unwrap_or("");
        let header_value = |target: &str| {
            req.lines().skip(1).find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.eq_ignore_ascii_case(target).then(|| val.trim())
            })
        };

        if first_line.starts_with("HEAD ") {
            let range = header_value("range");
            let if_range = header_value("if-range");
            let rec = RecordedReq {
                method: "HEAD",
                range: range.map(str::to_owned),
                if_range: if_range.map(str::to_owned),
                no_decompression: header_value("accept-encoding").is_none(),
            };
            verify_request_invariants(&rec);
            self.recorded.push(rec);

            let accept_ranges = match self.scenario.server_mode {
                FuzzDriverServerMode::FallbackNoRanges => "none",
                _ => "bytes",
            };
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nAccept-Ranges: {accept_ranges}\r\nContent-Length: {}\r\n",
                self.scenario.payload.len()
            );
            out.push_str(&self.validator_header_lines(false));
            out.push_str("Connection: close\r\n\r\n");
            return out.into_bytes();
        }

        let range = header_value("range").map(str::to_owned);
        let if_range = header_value("if-range").map(str::to_owned);
        let no_decompression = header_value("accept-encoding").is_none();
        let rec = RecordedReq {
            method: "GET",
            range: range.clone(),
            if_range: if_range.clone(),
            no_decompression,
        };
        verify_request_invariants(&rec);
        let idx = self.get_count;
        self.get_count += 1;
        self.recorded.push(rec);

        if idx >= MAX_FUZZ_REQUESTS {
            return b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        }

        let payload = &self.scenario.payload;
        let replacement = &self.scenario.replacement_payload;

        let Some(ref raw_range) = range else {
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
            .into_bytes();
            out.extend_from_slice(payload);
            return out;
        };

        if matches!(
            self.scenario.server_mode,
            FuzzDriverServerMode::ProbeGet416Empty
        ) && idx == 0
        {
            return b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        }

        if let FuzzDriverServerMode::FullReplacement {
            trigger_get_idx,
            status_203,
        } = self.scenario.server_mode
            && idx == trigger_get_idx
        {
            let status_line = if status_203 {
                "203 Non-Authoritative Information"
            } else {
                "200 OK"
            };
            let mut out = format!(
                "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nETag: \"fuzz-v2\"\r\nConnection: close\r\n\r\n",
                replacement.len()
            )
            .into_bytes();
            out.extend_from_slice(replacement);
            return out;
        }

        if payload.is_empty() {
            return b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        }

        let Some((start, req_end)) = parse_range_header(raw_range) else {
            return b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec();
        };
        let mut end = req_end.min(payload.len() - 1);
        if let FuzzDriverServerMode::PrefixSubrange { max_part_len } = self.scenario.server_mode {
            let cap = (max_part_len.max(1) as usize).saturating_sub(1);
            end = end.min(start.saturating_add(cap));
        }
        let slice = &payload[start..=end];

        let validator_lines = if matches!(
            self.scenario.server_mode,
            FuzzDriverServerMode::ValidatorMismatchOnPart { trigger_get_idx } if idx == trigger_get_idx
        ) {
            "ETag: \"changed-v9\"\r\n".to_owned()
        } else {
            let is_probe_get_first = self.scenario.probe == FuzzProbe::Get && idx == 0;
            self.validator_header_lines(!is_probe_get_first)
        };

        let header = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\n{validator_lines}Connection: close\r\n\r\n",
            payload.len(),
            slice.len()
        );
        let mut out = header.into_bytes();

        if matches!(
            self.scenario.server_mode,
            FuzzDriverServerMode::TransientTruncatedBody { fail_get_idx } if idx == fail_get_idx
        ) && !self.failed_once
        {
            self.failed_once = true;
            // Truncate body so HTTP/1.1 reports IncompleteMessage, triggering retry.
            out.extend_from_slice(&slice[..slice.len() / 2]);
            return out;
        }
        out.extend_from_slice(slice);
        out
    }
}

struct FuzzRangeStubStream {
    server: Arc<Mutex<DriverServerState>>,
    req_buf: Vec<u8>,
    resp_buf: Vec<u8>,
    resp_offset: usize,
    read_chunk_cap: usize,
    yield_pending_left: u8,
    read_waker: Option<Waker>,
}

impl FuzzRangeStubStream {
    fn new(server: Arc<Mutex<DriverServerState>>, read_chunk_cap: usize, yield_once: bool) -> Self {
        Self {
            server,
            req_buf: Vec::new(),
            resp_buf: Vec::new(),
            resp_offset: 0,
            read_chunk_cap: read_chunk_cap.max(1),
            yield_pending_left: u8::from(yield_once),
            read_waker: None,
        }
    }
}

impl Read for FuzzRangeStubStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if self.resp_buf.is_empty() {
            self.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if self.yield_pending_left > 0 {
            self.yield_pending_left -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let remaining = &self.resp_buf[self.resp_offset..];
        let n = remaining
            .len()
            .min(buf.remaining())
            .min(self.read_chunk_cap);
        buf.put_slice(&remaining[..n]);
        self.resp_offset += n;
        Poll::Ready(Ok(()))
    }
}

impl Write for FuzzRangeStubStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.req_buf.extend_from_slice(buf);
        if self.resp_buf.is_empty() && self.req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let resp = self
                .server
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .build_http1_response(&self.req_buf);
            self.resp_buf = resp;
            if let Some(waker) = self.read_waker.take() {
                waker.wake();
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl SocketConfig for FuzzRangeStubStream {
    fn set_keepalive(
        &self,
        _time: Duration,
        _interval: Option<Duration>,
        _retries: Option<u32>,
    ) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
struct SendRangeStubConnector {
    server: Arc<Mutex<DriverServerState>>,
    read_chunk_cap: usize,
    yield_once: bool,
}

impl ConnectorSend for SendRangeStubConnector {
    type Stream = FuzzTcpTransport<FuzzRangeStubStream>;

    async fn connect(
        &self,
        _addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        FuzzTcpTransport::connected(
            Ok(FuzzRangeStubStream::new(
                Arc::clone(&self.server),
                self.read_chunk_cap,
                self.yield_once,
            )),
            lifetime,
        )
    }
}

#[derive(Clone)]
struct LocalRangeStubConnector {
    server: Arc<Mutex<DriverServerState>>,
    read_chunk_cap: usize,
    yield_once: bool,
    _not_send: Rc<()>,
}

impl ConnectorLocal for LocalRangeStubConnector {
    type Stream = FuzzTcpTransport<FuzzRangeStubStream>;

    async fn connect(
        &self,
        _addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        FuzzTcpTransport::connected(
            Ok(FuzzRangeStubStream::new(
                Arc::clone(&self.server),
                self.read_chunk_cap,
                self.yield_once,
            )),
            lifetime,
        )
    }
}

struct SendLease {
    engine: HttpEngine<FuzzSendRuntime, SendRangeStubConnector, NoopObserver, SendMode>,
    active: Arc<AtomicUsize>,
}

impl Deref for SendLease {
    type Target = HttpEngine<FuzzSendRuntime, SendRangeStubConnector, NoopObserver, SendMode>;

    fn deref(&self) -> &Self::Target {
        &self.engine
    }
}

impl Drop for SendLease {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct SendCountingProvider {
    engine: HttpEngine<FuzzSendRuntime, SendRangeStubConnector, NoopObserver, SendMode>,
    active: Arc<AtomicUsize>,
    fail_checkout: bool,
}

impl ChunkEngineProvider<FuzzSendRuntime, SendRangeStubConnector, NoopObserver, SendMode>
    for SendCountingProvider
{
    type Lease = SendLease;

    fn checkout(&self) -> Result<Self::Lease, AioductError> {
        if self.fail_checkout {
            return Err(AioductError::Unsupported("send checkout failed".into()));
        }
        self.active.fetch_add(1, Ordering::AcqRel);
        Ok(SendLease {
            engine: self.engine.clone(),
            active: Arc::clone(&self.active),
        })
    }
}

struct LocalLease {
    engine: HttpEngine<FuzzLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>,
    active: Rc<Cell<usize>>,
}

impl Deref for LocalLease {
    type Target = HttpEngine<FuzzLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>;

    fn deref(&self) -> &Self::Target {
        &self.engine
    }
}

impl Drop for LocalLease {
    fn drop(&mut self) {
        self.active.set(self.active.get().saturating_sub(1));
    }
}

struct LocalCountingProvider {
    engine: HttpEngine<FuzzLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>,
    active: Rc<Cell<usize>>,
    fail_checkout: bool,
}

impl ChunkEngineProvider<FuzzLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>
    for LocalCountingProvider
{
    type Lease = LocalLease;

    fn checkout(&self) -> Result<Self::Lease, AioductError> {
        if self.fail_checkout {
            return Err(AioductError::Unsupported("local checkout failed".into()));
        }
        self.active.set(self.active.get() + 1);
        Ok(LocalLease {
            engine: self.engine.clone(),
            active: Rc::clone(&self.active),
        })
    }
}

struct LocalDriverSink(Rc<RefCell<Vec<u8>>>);

impl ChunkSink for LocalDriverSink {
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        let mut buf = self.0.borrow_mut();
        buf.clear();
        if let Some(sz) = total_size
            && sz <= MAX_FUZZ_SINK_BYTES
        {
            buf.resize(sz as usize, 0);
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        let mut buf = self.0.borrow_mut();
        let end = offset.checked_add(data.len() as u64).ok_or_else(|| {
            AioductError::ChunkDownload(ChunkDownloadError::Sink("offset overflow".into()))
        })?;
        if end > MAX_FUZZ_SINK_BYTES {
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "sink cap".into(),
            )));
        }
        if buf.len() < end as usize {
            buf.resize(end as usize, 0);
        }
        buf[offset as usize..end as usize].copy_from_slice(&data);
        Ok(())
    }
}

struct SimpleLeaseGuard(Arc<AtomicUsize>);

impl Drop for SimpleLeaseGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn verify_leased_body_lifecycle() {
    let active = Arc::new(AtomicUsize::new(0));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    // 1. Full drain releases lease on EOF.
    active.fetch_add(1, Ordering::AcqRel);
    let mut full = LeasedBody::new(
        FuzzBody::from_slice(b"abcdef", 2, false),
        SimpleLeaseGuard(Arc::clone(&active)),
    );
    assert!(!full.is_end_stream());
    let _hint: SizeHint = full.size_hint();
    assert_eq!(active.load(Ordering::Acquire), 1);
    while let Poll::Ready(Some(Ok(_))) = Pin::new(&mut full).poll_frame(&mut cx) {}
    assert_eq!(active.load(Ordering::Acquire), 0);

    // 2. Mid-body error releases lease immediately.
    active.fetch_add(1, Ordering::AcqRel);
    let mut err_body = LeasedBody::new(
        FuzzBody::from_frames(
            vec![Bytes::from_static(b"hi")],
            FuzzBodyFault::FatalOther,
            false,
        ),
        SimpleLeaseGuard(Arc::clone(&active)),
    );
    assert!(matches!(
        Pin::new(&mut err_body).poll_frame(&mut cx),
        Poll::Ready(Some(Ok(_)))
    ));
    assert_eq!(active.load(Ordering::Acquire), 1);
    assert!(matches!(
        Pin::new(&mut err_body).poll_frame(&mut cx),
        Poll::Ready(Some(Err(_)))
    ));
    assert_eq!(active.load(Ordering::Acquire), 0);

    // 3. Early drop releases lease immediately.
    active.fetch_add(1, Ordering::AcqRel);
    let early = LeasedBody::new(
        FuzzBody::from_slice(b"never-drained", 1, false),
        SimpleLeaseGuard(Arc::clone(&active)),
    );
    assert_eq!(active.load(Ordering::Acquire), 1);
    drop(early);
    assert_eq!(active.load(Ordering::Acquire), 0);
}

fn configure_chunk_download<R, C, O, M, P>(
    mut dl: ChunkDownload<R, C, O, M, P>,
    scenario: &FuzzDriverScenario,
) -> ChunkDownload<R, C, O, M, P>
where
    M: crate::mode::ExecutionMode,
{
    dl = dl
        .probe(scenario.probe.into())
        .if_range(scenario.validator_policy.into());
    dl = match scenario.sizing {
        FuzzPartSizing::Chunks(n) => dl.chunks(n.clamp(1, 6)),
        FuzzPartSizing::ChunkBytes(sz) => dl.chunk_bytes(sz.clamp(1, 128)),
    };
    if let Some(c) = scenario.concurrency {
        dl = dl.concurrency(c.clamp(1, 4));
    }
    if let Some(limit) = scenario.max_bytes {
        dl = dl.max_bytes(limit);
    }
    if scenario.max_retries > 0 {
        dl = dl.retry(
            RetryConfig::default()
                .max_retries(scenario.max_retries.min(2))
                .initial_backoff(Duration::from_millis(1))
                .max_backoff(Duration::from_millis(2)),
        );
    }
    if scenario.no_decompression {
        dl = dl.no_decompression();
    }
    dl
}

fn verify_driver_result_bytes(scenario: &FuzzDriverScenario, actual: &[u8]) {
    let valid = actual == scenario.payload.as_slice()
        || (matches!(
            scenario.server_mode,
            FuzzDriverServerMode::FullReplacement { .. }
        ) && actual == scenario.replacement_payload.as_slice())
        || (matches!(scenario.server_mode, FuzzDriverServerMode::ProbeGet416Empty)
            && actual.is_empty());
    assert!(
        valid,
        "driver download returned unexpected bytes (len={})",
        actual.len()
    );
}

fn verify_driver_mode<R, C, M, P>(
    scenario: &FuzzDriverScenario,
    server: &Mutex<DriverServerState>,
    engine: &HttpEngine<R, C, NoopObserver, M>,
    make_provider: impl Fn(bool) -> P,
    active_leases: impl Fn() -> usize,
    make_sink: impl Fn() -> (FuzzInMemorySink, Arc<Mutex<InMemorySinkState>>),
    expected_retry: Option<u32>,
) where
    R: RuntimeCompletion,
    C: Clone + 'static,
    M: ChunkDriverMode<R, C, NoopObserver, P>
        + ChunkDriverMode<R, C, NoopObserver, HttpEngine<R, C, NoopObserver, M>>
        + ChunkDownloadMode<R, C, NoopObserver, P>
        + ChunkDownloadMode<R, C, NoopObserver, HttpEngine<R, C, NoopObserver, M>>
        + ChunkParallelMode<R, C, NoopObserver, P>
        + ChunkParallelMode<R, C, NoopObserver, HttpEngine<R, C, NoopObserver, M>>
        + ChunkSinkMode<R, C, FuzzInMemorySink, NoopObserver, P>
        + ChunkSinkMode<R, C, FuzzInMemorySink, NoopObserver, HttpEngine<R, C, NoopObserver, M>>,
    P: ChunkEngineProvider<R, C, NoopObserver, M>,
    P::Lease: 'static,
{
    let entry = scenario.entry_mask % 4;
    let run_cancel = scenario.cancel_after_polls > 0 && !scenario.payload.is_empty();

    // Direct PolicyCache / EngineTransport checks (before & after checkout, sleep, wall_now).
    let transport = EngineTransport::new(make_provider(false));
    assert!(transport.default_retry().is_none());
    let _ = transport.accept_encoding();
    assert_eq!(transport.wall_now(), FUZZ_WALL_TIME);
    if let Ok(lease) = transport.checkout() {
        assert_eq!(
            transport.default_retry().map(|r| r.max_retries),
            expected_retry
        );
        if scenario.engine_no_decompression {
            assert!(transport.accept_encoding().is_empty());
        }
        drop(lease);
    }
    assert_eq!(active_leases(), 0);
    let _ = block_on_driver_cooperative(transport.sleep(Duration::from_millis(2)));

    // Checkout-failure path on both HEAD and GET probes.
    if scenario.fail_checkout {
        let err = block_on_driver_cooperative(
            configure_chunk_download(
                ChunkDownload::from_provider(make_provider(true), DRIVER_URL),
                scenario,
            )
            .download(),
        );
        assert!(matches!(err, Some(Err(_))));
        assert_eq!(active_leases(), 0);
        return;
    }

    // Invalid URL rejection path (exercises build_head_request / build_get_request Err branch).
    if scenario.entry_mask & 0x10 != 0 {
        let bad = block_on_driver_cooperative(
            configure_chunk_download(
                ChunkDownload::from_provider(make_provider(false), DRIVER_INVALID_URL),
                scenario,
            )
            .download(),
        );
        assert!(matches!(bad, Some(Err(_))));
        assert_eq!(active_leases(), 0);
    }

    if run_cancel {
        let max_polls = scenario.cancel_after_polls.clamp(1, 3);
        let mut out = CALLER_PREFIX.to_vec();
        let completed = if scenario.use_custom_provider {
            poll_and_cancel_cooperative(
                configure_chunk_download(
                    ChunkDownload::from_provider(make_provider(false), DRIVER_URL),
                    scenario,
                )
                .download_into(&mut out),
                max_polls,
            )
        } else {
            poll_and_cancel_cooperative(
                configure_chunk_download(engine.chunk_download(DRIVER_URL), scenario)
                    .download_into(&mut out),
                max_polls,
            )
        };
        if !completed {
            assert_eq!(out.as_slice(), CALLER_PREFIX);
        }
        assert_eq!(active_leases(), 0);
        return;
    }

    match entry {
        0 => {
            let res = if scenario.use_custom_provider {
                block_on_driver_cooperative(
                    configure_chunk_download(
                        ChunkDownload::from_provider(make_provider(false), DRIVER_URL),
                        scenario,
                    )
                    .download(),
                )
            } else {
                block_on_driver_cooperative(
                    configure_chunk_download(engine.chunk_download(DRIVER_URL), scenario)
                        .download(),
                )
            };
            assert_eq!(active_leases(), 0);
            if let Some(Ok(dl_res)) = res {
                assert_eq!(dl_res.total_size, dl_res.data.len() as u64);
                assert!(scenario.max_bytes.is_none_or(|l| dl_res.total_size <= l));
                verify_driver_result_bytes(scenario, &dl_res.data);
            }
        }
        1 => {
            let mut out = CALLER_PREFIX.to_vec();
            let res = if scenario.use_custom_provider {
                block_on_driver_cooperative(
                    configure_chunk_download(
                        ChunkDownload::from_provider(make_provider(false), DRIVER_URL),
                        scenario,
                    )
                    .download_into(&mut out),
                )
            } else {
                block_on_driver_cooperative(
                    configure_chunk_download(engine.chunk_download(DRIVER_URL), scenario)
                        .download_into(&mut out),
                )
            };
            assert_eq!(active_leases(), 0);
            match res {
                Some(Ok(written)) => {
                    assert_eq!(&out[..CALLER_PREFIX.len()], CALLER_PREFIX);
                    let appended = &out[CALLER_PREFIX.len()..];
                    assert_eq!(written, appended.len() as u64);
                    assert!(scenario.max_bytes.is_none_or(|l| written <= l));
                    verify_driver_result_bytes(scenario, appended);
                }
                Some(Err(_)) => {
                    assert_eq!(out.as_slice(), CALLER_PREFIX);
                }
                None => {}
            }
        }
        2 => {
            let res = if scenario.use_custom_provider {
                block_on_driver_cooperative(
                    configure_chunk_download(
                        ChunkDownload::from_provider(make_provider(false), DRIVER_URL),
                        scenario,
                    )
                    .download_chunks(),
                )
            } else {
                block_on_driver_cooperative(
                    configure_chunk_download(engine.chunk_download(DRIVER_URL), scenario)
                        .download_chunks(),
                )
            };
            assert_eq!(active_leases(), 0);
            if let Some(Ok(chunks_res)) = res {
                let flat = verify_chunks_contiguous(&chunks_res);
                assert!(
                    scenario
                        .max_bytes
                        .is_none_or(|l| chunks_res.total_size <= l)
                );
                verify_driver_result_bytes(scenario, &flat);
            }
        }
        _ => {
            let (sink, sink_state) = make_sink();
            let res = if scenario.use_custom_provider {
                block_on_driver_cooperative(
                    configure_chunk_download(
                        ChunkDownload::from_provider(make_provider(false), DRIVER_URL),
                        scenario,
                    )
                    .download_to_sink(sink),
                )
            } else {
                block_on_driver_cooperative(
                    configure_chunk_download(engine.chunk_download(DRIVER_URL), scenario)
                        .download_to_sink(sink),
                )
            };
            assert_eq!(active_leases(), 0);
            if let Some(Ok(written)) = res {
                assert!(scenario.max_bytes.is_none_or(|l| written <= l));
                let buf = sink_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .buf
                    .clone();
                assert_eq!(buf.len() as u64, written);
                verify_driver_result_bytes(scenario, &buf);
            }
        }
    }

    let guard = server.lock().unwrap_or_else(|e| e.into_inner());
    for req in &guard.recorded {
        verify_request_invariants(req);
    }
}

pub fn run_driver_download_scenario(mode: FuzzDriverMode, scenario: FuzzDriverScenario) {
    verify_leased_body_lifecycle();

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)), 80);
    let server = Arc::new(Mutex::new(DriverServerState {
        scenario: scenario.clone(),
        get_count: 0,
        failed_once: false,
        recorded: Vec::new(),
    }));
    let expected_retry = scenario.use_default_engine_retry.then_some(1);

    let make_sink = || {
        let sink = FuzzInMemorySink::new(false, None);
        let state = Arc::clone(&sink.state);
        (sink, state)
    };

    match mode {
        FuzzDriverMode::Send => {
            let connector = SendRangeStubConnector {
                server: Arc::clone(&server),
                read_chunk_cap: scenario.read_chunk_cap.clamp(1, 64),
                yield_once: scenario.yield_pending_once,
            };
            let mut builder = HttpEngineBuilder::<
                FuzzSendRuntime,
                SendRangeStubConnector,
                NoopObserver,
                SendMode,
            >::new(connector)
            .resolve("chunk-fuzz.test", addr)
            .tcp_keepalive(Duration::from_secs(30));
            if scenario.engine_no_decompression {
                builder = builder.no_decompression();
            }
            if scenario.use_default_engine_retry {
                builder = builder.retry(
                    RetryConfig::default()
                        .max_retries(1)
                        .initial_backoff(Duration::from_millis(1))
                        .max_backoff(Duration::from_millis(2)),
                );
            }
            let Ok(engine) = builder.build() else {
                return;
            };
            let active = Arc::new(AtomicUsize::new(0));
            verify_driver_mode(
                &scenario,
                &server,
                &engine,
                |fail_checkout| SendCountingProvider {
                    engine: engine.clone(),
                    active: Arc::clone(&active),
                    fail_checkout,
                },
                || active.load(Ordering::Acquire),
                make_sink,
                expected_retry,
            );
            assert_eq!(active.load(Ordering::Acquire), 0);
        }
        FuzzDriverMode::Local => {
            let connector = LocalRangeStubConnector {
                server: Arc::clone(&server),
                read_chunk_cap: scenario.read_chunk_cap.clamp(1, 64),
                yield_once: scenario.yield_pending_once,
                _not_send: Rc::new(()),
            };
            let mut builder = HttpEngineBuilder::<
                FuzzLocalRuntime,
                LocalRangeStubConnector,
                NoopObserver,
                LocalMode,
            >::new(connector)
            .resolve("chunk-fuzz.test", addr)
            .tcp_keepalive(Duration::from_secs(30));
            if scenario.engine_no_decompression {
                builder = builder.no_decompression();
            }
            if scenario.use_default_engine_retry {
                builder = builder.retry(
                    RetryConfig::default()
                        .max_retries(1)
                        .initial_backoff(Duration::from_millis(1))
                        .max_backoff(Duration::from_millis(2)),
                );
            }
            let Ok(engine) = builder.build() else {
                return;
            };
            let active = Rc::new(Cell::new(0usize));
            verify_driver_mode(
                &scenario,
                &server,
                &engine,
                |fail_checkout| LocalCountingProvider {
                    engine: engine.clone(),
                    active: Rc::clone(&active),
                    fail_checkout,
                },
                || active.get(),
                make_sink,
                expected_retry,
            );
            assert_eq!(active.get(), 0);

            // Also verify LocalDriverSink is usable without Send/Sync.
            let local_sink = LocalDriverSink(Rc::new(RefCell::new(Vec::new())));
            assert!(local_sink.prepare(Some(0)).is_ok());
            assert!(local_sink.write_at(0, Bytes::from_static(b"ok")).is_ok());
        }
    }
}

// ── Synchronous pure Sans-IO ChunkDownloadCoordinator + PartStreamMachine fuzzing ──

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzDeliveryMode {
    SingleBuffer,
    Chunks,
    Sink,
}

impl From<FuzzDeliveryMode> for DeliveryMode {
    fn from(value: FuzzDeliveryMode) -> Self {
        match value {
            FuzzDeliveryMode::SingleBuffer => Self::SingleBuffer,
            FuzzDeliveryMode::Chunks => Self::Chunks,
            FuzzDeliveryMode::Sink => Self::Sink,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FuzzMachineScenario {
    pub delivery: FuzzDeliveryMode,
    pub probe: FuzzProbe,
    pub sizing: FuzzPartSizing,
    pub concurrency: Option<usize>,
    pub validator_policy: FuzzValidator,
    pub no_decompression: bool,
    pub max_bytes: Option<u64>,
    pub max_retries: u32,
    pub budget_tokens: Option<u32>,
    pub gzip_supported: bool,
    pub client_max_decoded_size: Option<u64>,
    pub head_response: FuzzScriptedResponse,
    pub get_responses: Vec<FuzzScriptedResponse>,
    pub order_seed: u64,
    pub early_timer_wake: bool,
    pub cancel_at_step: Option<usize>,
    pub inject_prepare_error: bool,
    pub inject_sink_error_frame_idx: Option<usize>,
    pub inject_decompress_error: bool,
    pub chunk_invariance_payload: Vec<u8>,
    pub chunk_invariance_splits: Vec<u8>,
}

fn slice_payload_by_splits<'a>(payload: &'a [u8], splits: &[u8]) -> Vec<&'a [u8]> {
    let mut slices = Vec::new();
    let mut cursor = 0usize;
    for &s in splits {
        if cursor >= payload.len() {
            break;
        }
        let step = usize::from(s % 16);
        let end = cursor.saturating_add(step).min(payload.len());
        slices.push(&payload[cursor..end]);
        cursor = end;
    }
    if cursor < payload.len() {
        slices.push(&payload[cursor..]);
    }
    slices
}

fn check_part_stream_chunk_invariance(payload: &[u8], splits: &[u8], max_bytes: Option<u64>) {
    let url: Uri = PRIMARY_URL
        .parse()
        .unwrap_or_else(|_| Uri::from_static("/"));
    let custom_slices = slice_payload_by_splits(payload, splits);
    let one_byte_slices: Vec<&[u8]> = payload.chunks(1).collect();

    // 1. Full-body frame-split invariance.
    let run_full = |chunks: &[&[u8]]| -> Result<Vec<u8>, AioductError> {
        let mut m =
            PartStreamMachine::full_body(max_bytes, None, PRIMARY_URL.to_owned(), url.clone());
        let mut out = Vec::new();
        let mut aborted = false;
        for chunk in chunks {
            match m.on_frame(chunk.len()) {
                FrameDisposition::Write {
                    part_offset,
                    object_offset,
                } => {
                    assert_eq!(part_offset, object_offset);
                    assert_eq!(part_offset as usize, out.len());
                    out.extend_from_slice(chunk);
                }
                FrameDisposition::IgnoreEmpty => {
                    assert!(chunk.is_empty());
                }
                FrameDisposition::AbortBody => {
                    aborted = true;
                    break;
                }
            }
        }
        if !aborted {
            m.on_body_eof(MonoTime::ZERO);
        }
        let action = m.poll_action();
        assert!(
            m.poll_action().is_none(),
            "full_body emitted trailing action after Finish"
        );
        assert!(
            matches!(
                action,
                Some(PartAction::Finish(
                    PartFinish::SingleBodyCompleted { .. } | PartFinish::BodyError(_)
                ))
            ),
            "unexpected full_body terminal action: {action:?}"
        );
        match action {
            Some(PartAction::Finish(PartFinish::SingleBodyCompleted { written })) => {
                assert_eq!(written as usize, out.len());
                Ok(out)
            }
            Some(PartAction::Finish(PartFinish::BodyError(err))) => Err(err),
            _ => Ok(out),
        }
    };

    let whole = run_full(&[payload]);
    let custom = run_full(&custom_slices);
    let bytewise = run_full(&one_byte_slices);
    assert_eq!(
        whole, custom,
        "PartStreamMachine::full_body must be chunk-split invariant"
    );
    assert_eq!(
        whole, bytewise,
        "PartStreamMachine::full_body must be bytewise invariant"
    );

    // 2. Exact-length frame-split invariance: exact, truncated, and oversized.
    let run_exact_len = |expected_len: u64, chunks: &[&[u8]]| -> Result<Vec<u8>, AioductError> {
        let mut m = PartStreamMachine::exact_body(expected_len, url.clone());
        let mut out = Vec::new();
        let mut aborted = false;
        for chunk in chunks {
            match m.on_frame(chunk.len()) {
                FrameDisposition::Write {
                    part_offset,
                    object_offset,
                } => {
                    assert_eq!(part_offset, object_offset);
                    assert_eq!(part_offset as usize, out.len());
                    assert!(
                        part_offset
                            .checked_add(chunk.len() as u64)
                            .is_some_and(|e| e <= expected_len)
                    );
                    out.extend_from_slice(chunk);
                }
                FrameDisposition::IgnoreEmpty => {
                    assert!(chunk.is_empty());
                }
                FrameDisposition::AbortBody => {
                    aborted = true;
                    break;
                }
            }
        }
        if !aborted {
            m.on_body_eof(MonoTime::ZERO);
        }
        let action = m.poll_action();
        assert!(
            m.poll_action().is_none(),
            "exact_body emitted trailing action after Finish"
        );
        assert!(
            matches!(
                action,
                Some(PartAction::Finish(
                    PartFinish::SingleBodyCompleted { .. } | PartFinish::BodyError(_)
                ))
            ),
            "unexpected exact_body terminal action: {action:?}"
        );
        match action {
            Some(PartAction::Finish(PartFinish::SingleBodyCompleted { written })) => {
                assert_eq!(written as usize, out.len());
                Ok(out)
            }
            Some(PartAction::Finish(PartFinish::BodyError(err))) => Err(err),
            _ => Ok(out),
        }
    };

    let exact_len = payload.len() as u64;
    assert_eq!(run_exact_len(exact_len, &[payload]), Ok(payload.to_vec()));
    assert_eq!(
        run_exact_len(exact_len, &custom_slices),
        Ok(payload.to_vec())
    );
    assert_eq!(
        run_exact_len(exact_len, &one_byte_slices),
        Ok(payload.to_vec())
    );

    // Truncated exact_body: expected_len = payload.len() + 1.
    let trunc_whole = run_exact_len(exact_len + 1, &[payload]);
    let trunc_custom = run_exact_len(exact_len + 1, &custom_slices);
    let trunc_bytewise = run_exact_len(exact_len + 1, &one_byte_slices);
    assert!(matches!(
        &trunc_whole,
        Err(err) if matches!(
            err.chunk_download(),
            Some(ChunkDownloadError::BodyLengthMismatch { expected, actual: Some(actual) })
                if *expected == exact_len + 1 && *actual == exact_len
        )
    ));
    assert_eq!(trunc_whole, trunc_custom);
    assert_eq!(trunc_whole, trunc_bytewise);

    // Oversized exact_body: expected_len = payload.len() - 1.
    if exact_len > 0 {
        let over_whole = run_exact_len(exact_len - 1, &[payload]);
        let over_custom = run_exact_len(exact_len - 1, &custom_slices);
        let over_bytewise = run_exact_len(exact_len - 1, &one_byte_slices);
        assert!(matches!(
            &over_whole,
            Err(err) if matches!(
                err.chunk_download(),
                Some(ChunkDownloadError::BodyLengthMismatch { expected, actual: None })
                    if *expected == exact_len - 1
            )
        ));
        assert_eq!(over_whole, over_custom);
        assert_eq!(over_whole, over_bytewise);
    }

    // 3. Ranged PartStreamMachine frame-split invariance including short-prefix
    //    continuation and mid-body retry with ResetSubrange rollback.
    if payload.len() >= 2 {
        let total = payload.len() as u64;
        let mid = (payload.len() / 2).max(1);
        let part1 = &payload[..mid];
        let part2 = &payload[mid..];
        let part1_custom = slice_payload_by_splits(part1, splits);
        let part2_custom = slice_payload_by_splits(part2, splits);
        let part1_bytes: Vec<&[u8]> = part1.chunks(1).collect();
        let part2_bytes: Vec<&[u8]> = part2.chunks(1).collect();

        let shared = Arc::new(RangedPhaseConfig {
            url: PRIMARY_URL.to_owned(),
            probe_url: url.clone(),
            validator: SelectedValidator::StrongEtag(HeaderValue::from_static("\"inv-v1\"")),
            probe_encodings: None,
            omitted_encoding: OmittedEncodingPolicy::RequireExplicit,
            encoded_part: EncodedPartPolicy::StreamRaw,
            no_decompression: false,
            max_bytes: None,
            retry_override: Some(
                RetryConfig::default()
                    .max_retries(2)
                    .initial_backoff(Duration::from_millis(5))
                    .budget(RetryBudget::new(4, 1)),
            ),
            policy: PolicySnapshot::default(),
        });

        let run_ranged = |sub1: &[&[u8]], sub2: &[&[u8]]| -> Vec<u8> {
            let Ok(range) = ExpectedChunkRange::new(0, total - 1, total) else {
                return payload.to_vec();
            };
            let mut m = PartStreamMachine::ranged(RangedPartSpec {
                shared: Arc::clone(&shared),
                range,
                initial_part0: None,
            });
            let mut buf = Vec::new();
            let mut now = MonoTime::ZERO;
            let mut req_idx = 0usize;
            let mut failed_sub2_once = false;

            loop {
                let action = m.poll_action();
                assert!(
                    action.is_some(),
                    "ranged invariance machine stalled without action"
                );
                match action {
                    Some(PartAction::SendGet {
                        opts,
                        initial_attempt,
                    }) => {
                        assert!(opts.range.is_some());
                        assert!(opts.if_range.is_some());
                        let (start, end, len) = if req_idx == 0 {
                            (0usize, mid - 1, mid)
                        } else {
                            (mid, payload.len() - 1, payload.len() - mid)
                        };
                        let mut headers = HeaderMap::new();
                        if let Ok(hv) =
                            HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                        {
                            headers.insert(CONTENT_RANGE, hv);
                        }
                        if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
                            headers.insert(CONTENT_LENGTH, hv);
                        }
                        headers.insert(ETAG, HeaderValue::from_static("\"inv-v1\""));
                        m.on_response_headers(
                            StatusCode::PARTIAL_CONTENT,
                            &headers,
                            url.clone(),
                            initial_attempt,
                            FUZZ_WALL_TIME,
                        );
                        req_idx += 1;
                    }
                    Some(PartAction::ResetSubrange { part_written }) => {
                        assert!(part_written as usize <= buf.len());
                        buf.truncate(part_written as usize);
                    }
                    Some(PartAction::ReadBody) => {
                        if req_idx == 1 {
                            for chunk in sub1 {
                                match m.on_frame(chunk.len()) {
                                    FrameDisposition::Write {
                                        part_offset,
                                        object_offset,
                                    } => {
                                        assert_eq!(part_offset, object_offset);
                                        assert_eq!(part_offset as usize, buf.len());
                                        buf.extend_from_slice(chunk);
                                    }
                                    FrameDisposition::IgnoreEmpty => assert!(chunk.is_empty()),
                                    disp @ FrameDisposition::AbortBody => {
                                        assert_ne!(disp, FrameDisposition::AbortBody);
                                    }
                                }
                            }
                            m.on_body_eof(now);
                        } else if !failed_sub2_once {
                            // Inject transient mid-body error after writing first non-empty frame
                            // to verify ResetSubrange rollback + retry invariance.
                            failed_sub2_once = true;
                            if let Some(first) = sub2.iter().find(|c| !c.is_empty()) {
                                match m.on_frame(first.len()) {
                                    FrameDisposition::Write {
                                        part_offset,
                                        object_offset,
                                    } => {
                                        assert_eq!(part_offset, object_offset);
                                        assert_eq!(part_offset as usize, buf.len());
                                        buf.extend_from_slice(first);
                                    }
                                    FrameDisposition::IgnoreEmpty => {}
                                    disp @ FrameDisposition::AbortBody => {
                                        assert_ne!(disp, FrameDisposition::AbortBody);
                                    }
                                }
                            }
                            m.on_body_error(AioductError::Timeout, now);
                        } else {
                            for chunk in sub2 {
                                match m.on_frame(chunk.len()) {
                                    FrameDisposition::Write {
                                        part_offset,
                                        object_offset,
                                    } => {
                                        assert_eq!(part_offset, object_offset);
                                        assert_eq!(part_offset as usize, buf.len());
                                        buf.extend_from_slice(chunk);
                                    }
                                    FrameDisposition::IgnoreEmpty => assert!(chunk.is_empty()),
                                    disp @ FrameDisposition::AbortBody => {
                                        assert_ne!(disp, FrameDisposition::AbortBody);
                                    }
                                }
                            }
                            m.on_body_eof(now);
                        }
                    }
                    Some(PartAction::RetryBudget(RetryBudgetEffect::Withdraw)) => {
                        m.on_retry_budget_withdrawn(true, now);
                    }
                    Some(PartAction::RetryBudget(RetryBudgetEffect::Deposit)) => {}
                    Some(PartAction::ScheduleTimer { id, deadline }) => {
                        now = now.max(deadline);
                        m.on_timer_fired(id, now);
                    }
                    Some(PartAction::Finish(PartFinish::Completed { .. })) => {
                        assert!(
                            m.poll_action().is_none(),
                            "ranged machine emitted trailing action after Completed"
                        );
                        return buf;
                    }
                    other => {
                        assert!(
                            matches!(
                                other,
                                Some(PartAction::Finish(PartFinish::Completed { .. }))
                            ),
                            "unexpected ranged invariance action: {other:?}"
                        );
                        return buf;
                    }
                }
            }
        };

        assert_eq!(run_ranged(&[part1], &[part2]), payload);
        assert_eq!(run_ranged(&part1_custom, &part2_custom), payload);
        assert_eq!(run_ranged(&part1_bytes, &part2_bytes), payload);
    }
}

/// Deterministic ground-truth payload mode verifying byte-for-byte reassembled
/// equality across `SingleBuffer`, `Chunks`, and `Sink` delivery modes.
fn run_ground_truth_machine_fuzz(scenario: &FuzzMachineScenario) {
    let payload = &scenario.chunk_invariance_payload;
    let replacement_payload: Vec<u8> = payload.iter().rev().copied().collect();
    let url: Uri = PRIMARY_URL
        .parse()
        .unwrap_or_else(|_| Uri::from_static("/"));
    let total = payload.len() as u64;
    let prefix_cap = ((scenario.order_seed % 5) + 1).max(1);
    let gt_mode = scenario.order_seed % 4;

    let sanitized_sizing = match scenario.sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 6)),
        FuzzPartSizing::ChunkBytes(b) => PartSizing::ChunkBytes(b.clamp(1, 32)),
    };
    let sanitized_conc = scenario.concurrency.map(|c| c.clamp(1, 4));
    let retry_cfg = RetryConfig::default()
        .max_retries(2)
        .initial_backoff(Duration::from_millis(2))
        .max_backoff(Duration::from_millis(8))
        .budget(RetryBudget::new(4, 1));

    for delivery in [
        DeliveryMode::SingleBuffer,
        DeliveryMode::Chunks,
        DeliveryMode::Sink,
    ] {
        let config = DownloadConfig {
            probe: scenario.probe.into(),
            sizing: sanitized_sizing,
            concurrency: sanitized_conc,
            max_bytes: scenario.max_bytes,
            validator: Validator::Strong,
            retry: Some(retry_cfg.clone()),
            no_decompression: false,
        };
        let policy = PolicySnapshot {
            decode: DecodeCapabilities {
                gzip: true,
                deflate: false,
                brotli: false,
                zstd: false,
                max_decoded_size: None,
            },
            default_retry: None,
        };

        let mut sync_budget = FuzzSyncBudget::new(4);
        let mut coord_reserved = false;
        let mut coord = ChunkDownloadCoordinator::new(config, PRIMARY_URL.to_owned(), delivery);
        coord.handle_event(CoordinatorEvent::Start);

        let mut now_mono = MonoTime::ZERO;
        let mut seed = scenario.order_seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut get_count = 0usize;
        let mut transient_injected = false;
        let mut replacement_triggered = false;

        let mut held_resp: Option<(super::machine::RequestId, Vec<u8>, bool)> = None;
        let mut held_replacement: Option<(StatusCode, HeaderMap, Vec<u8>)> = None;

        struct GtWorker {
            part_id: PartId,
            range: ExpectedChunkRange,
            machine: PartStreamMachine,
            initial_body: Option<Vec<u8>>,
            active_body: Option<(Vec<u8>, bool)>,
            active_repl: Option<(StatusCode, HeaderMap, Vec<u8>)>,
            part_buf: Vec<u8>,
            reserved_budget: bool,
        }
        let mut workers: Vec<GtWorker> = Vec::new();
        let mut single_buf = Vec::new();
        let mut chunks_map: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut sink_buf: Vec<u8> = Vec::new();

        let write_delivery = |deliv: DeliveryMode,
                              single: &mut Vec<u8>,
                              sink: &mut Vec<u8>,
                              offset: u64,
                              data: &[u8]| {
            match deliv {
                DeliveryMode::SingleBuffer | DeliveryMode::Chunks => {
                    assert_eq!(offset as usize, single.len());
                    single.extend_from_slice(data);
                }
                DeliveryMode::Sink => {
                    let start = offset as usize;
                    let end = start + data.len();
                    if sink.len() < end {
                        sink.resize(end, 0);
                    }
                    sink[start..end].copy_from_slice(data);
                }
            }
        };

        let parse_req_range = |opts: &GetOptions| -> Option<(usize, usize)> {
            let hv = opts.range.as_ref()?.to_str().ok()?;
            let spec = hv.strip_prefix("bytes=")?;
            let (s, e) = spec.split_once('-')?;
            let start: usize = s.parse().ok()?;
            let end: usize = e.parse().ok()?;
            Some((start, end))
        };

        let mut outcome: Option<Result<DownloadCompletion, AioductError>> = None;
        for _ in 0..512 {
            if let Some(action) = coord.poll_action() {
                match action {
                    CoordinatorAction::SendHead { req_id } => {
                        let mut headers = HeaderMap::new();
                        headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                        if let Ok(hv) = HeaderValue::from_str(&total.to_string()) {
                            headers.insert(CONTENT_LENGTH, hv);
                        }
                        headers.insert(ETAG, HeaderValue::from_static("\"gt-v1\""));
                        coord.handle_event(CoordinatorEvent::HeadResponse {
                            req_id,
                            status: StatusCode::OK,
                            headers: &headers,
                            url: url.clone(),
                            now_wall: FUZZ_WALL_TIME,
                            policy: policy.clone(),
                        });
                    }
                    CoordinatorAction::SendGet {
                        req_id,
                        opts,
                        initial_attempt,
                    } => {
                        assert!(opts.if_range.is_none() || opts.range.is_some());
                        get_count += 1;
                        if let Some((start, req_end)) = parse_req_range(&opts) {
                            if payload.is_empty() || start >= payload.len() {
                                let mut headers = HeaderMap::new();
                                if let Ok(hv) = HeaderValue::from_str(&format!("bytes */{total}")) {
                                    headers.insert(CONTENT_RANGE, hv);
                                }
                                coord.handle_event(CoordinatorEvent::GetResponse {
                                    req_id,
                                    status: StatusCode::RANGE_NOT_SATISFIABLE,
                                    headers: &headers,
                                    url: url.clone(),
                                    attempt_after_send: initial_attempt,
                                    now_wall: FUZZ_WALL_TIME,
                                    now_mono,
                                    policy: Some(policy.clone()),
                                });
                                held_resp = Some((req_id, Vec::new(), false));
                            } else {
                                let max_end =
                                    start.saturating_add(prefix_cap as usize - 1).min(req_end);
                                let end = max_end.min(payload.len() - 1);
                                let slice = payload[start..=end].to_vec();
                                let mut headers = HeaderMap::new();
                                if let Ok(hv) =
                                    HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                                {
                                    headers.insert(CONTENT_RANGE, hv);
                                }
                                if let Ok(hv) = HeaderValue::from_str(&slice.len().to_string()) {
                                    headers.insert(CONTENT_LENGTH, hv);
                                }
                                headers.insert(ETAG, HeaderValue::from_static("\"gt-v1\""));
                                coord.handle_event(CoordinatorEvent::GetResponse {
                                    req_id,
                                    status: StatusCode::PARTIAL_CONTENT,
                                    headers: &headers,
                                    url: url.clone(),
                                    attempt_after_send: initial_attempt,
                                    now_wall: FUZZ_WALL_TIME,
                                    now_mono,
                                    policy: Some(policy.clone()),
                                });
                                held_resp = Some((req_id, slice, false));
                            }
                        } else {
                            let body = if replacement_triggered {
                                replacement_payload.clone()
                            } else {
                                payload.clone()
                            };
                            let mut headers = HeaderMap::new();
                            if let Ok(hv) = HeaderValue::from_str(&body.len().to_string()) {
                                headers.insert(CONTENT_LENGTH, hv);
                            }
                            let inject_fail = gt_mode == 3 && !transient_injected;
                            if inject_fail {
                                transient_injected = true;
                            }
                            coord.handle_event(CoordinatorEvent::GetResponse {
                                req_id,
                                status: StatusCode::OK,
                                headers: &headers,
                                url: url.clone(),
                                attempt_after_send: initial_attempt,
                                now_wall: FUZZ_WALL_TIME,
                                now_mono,
                                policy: Some(policy.clone()),
                            });
                            held_resp = Some((req_id, body, inject_fail));
                        }
                    }
                    CoordinatorAction::DropResponse { req_id } => {
                        if held_resp.as_ref().is_some_and(|(id, _, _)| *id == req_id) {
                            held_resp = None;
                        }
                    }
                    CoordinatorAction::ResetFullOutput => {
                        assert!(workers.is_empty());
                        single_buf.clear();
                        chunks_map.clear();
                        sink_buf.clear();
                    }
                    CoordinatorAction::PrepareEmptySink
                    | CoordinatorAction::PrepareSinglePart206 { .. }
                    | CoordinatorAction::PrepareFullOutput { .. }
                    | CoordinatorAction::PrepareRanged { .. } => {
                        assert!(workers.is_empty());
                        coord.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
                    }
                    CoordinatorAction::StreamSinglePart206 {
                        req_id,
                        total_size,
                        probe_url,
                    } => {
                        let (_, body, fail) = held_resp
                            .take()
                            .filter(|(id, _, _)| *id == req_id)
                            .unwrap_or((req_id, Vec::new(), false));
                        let mut m = PartStreamMachine::exact_body(total_size, probe_url);
                        let slices =
                            slice_payload_by_splits(&body, &scenario.chunk_invariance_splits);
                        for s in slices {
                            match m.on_frame(s.len()) {
                                FrameDisposition::Write { object_offset, .. } => {
                                    write_delivery(
                                        delivery,
                                        &mut single_buf,
                                        &mut sink_buf,
                                        object_offset,
                                        s,
                                    );
                                }
                                FrameDisposition::IgnoreEmpty => {}
                                disp @ FrameDisposition::AbortBody => {
                                    assert_ne!(disp, FrameDisposition::AbortBody);
                                }
                            }
                        }
                        if fail {
                            m.on_body_error(AioductError::Timeout, now_mono);
                        } else {
                            m.on_body_eof(now_mono);
                        }
                        let act = m.poll_action();
                        assert!(m.poll_action().is_none());
                        let body_outcome = match act {
                            Some(PartAction::Finish(PartFinish::SingleBodyCompleted {
                                written,
                            })) => BodyStreamOutcome::Completed { written },
                            Some(PartAction::Finish(PartFinish::BodyError(err))) => {
                                BodyStreamOutcome::BodyError(err)
                            }
                            other => {
                                assert!(
                                    matches!(
                                        other,
                                        Some(PartAction::Finish(
                                            PartFinish::SingleBodyCompleted { .. }
                                        ))
                                    ),
                                    "unexpected gt single-part finish: {other:?}"
                                );
                                BodyStreamOutcome::Completed { written: 0 }
                            }
                        };
                        coord.handle_event(CoordinatorEvent::BodyStreamFinished {
                            req_id,
                            outcome: body_outcome,
                            now_mono,
                        });
                    }
                    CoordinatorAction::StreamFullBody {
                        req_id,
                        url: resp_url,
                        max_bytes,
                        client_max_decoded_size,
                    } => {
                        let (_, body, fail) = held_resp
                            .take()
                            .filter(|(id, _, _)| *id == req_id)
                            .unwrap_or((req_id, Vec::new(), false));
                        let mut m = PartStreamMachine::full_body(
                            max_bytes,
                            client_max_decoded_size,
                            PRIMARY_URL.to_owned(),
                            resp_url,
                        );
                        let slices =
                            slice_payload_by_splits(&body, &scenario.chunk_invariance_splits);
                        let mut aborted = false;
                        for s in slices {
                            match m.on_frame(s.len()) {
                                FrameDisposition::Write { object_offset, .. } => {
                                    write_delivery(
                                        delivery,
                                        &mut single_buf,
                                        &mut sink_buf,
                                        object_offset,
                                        s,
                                    );
                                }
                                FrameDisposition::IgnoreEmpty => {}
                                FrameDisposition::AbortBody => {
                                    aborted = true;
                                    break;
                                }
                            }
                        }
                        if !aborted {
                            if fail {
                                m.on_body_error(AioductError::Timeout, now_mono);
                            } else {
                                m.on_body_eof(now_mono);
                            }
                        }
                        let act = m.poll_action();
                        assert!(m.poll_action().is_none());
                        let body_outcome = match act {
                            Some(PartAction::Finish(PartFinish::SingleBodyCompleted {
                                written,
                            })) => BodyStreamOutcome::Completed { written },
                            Some(PartAction::Finish(PartFinish::BodyError(err))) => {
                                BodyStreamOutcome::BodyError(err)
                            }
                            other => {
                                assert!(
                                    matches!(
                                        other,
                                        Some(PartAction::Finish(
                                            PartFinish::SingleBodyCompleted { .. }
                                        ))
                                    ),
                                    "unexpected gt full finish: {other:?}"
                                );
                                BodyStreamOutcome::Completed { written: 0 }
                            }
                        };
                        coord.handle_event(CoordinatorEvent::BodyStreamFinished {
                            req_id,
                            outcome: body_outcome,
                            now_mono,
                        });
                    }
                    CoordinatorAction::SpawnPart { part_id, spec } => {
                        let range = spec.range;
                        let initial_body = if spec.initial_part0.is_some() {
                            held_resp.take().map(|(_, b, _)| b)
                        } else {
                            None
                        };
                        workers.push(GtWorker {
                            part_id,
                            range,
                            machine: PartStreamMachine::ranged(*spec),
                            initial_body,
                            active_body: None,
                            active_repl: None,
                            part_buf: Vec::new(),
                            reserved_budget: false,
                        });
                    }
                    CoordinatorAction::CancelWorkers => {
                        held_resp = None;
                        chunks_map.clear();
                        sink_buf.clear();
                        for mut w in workers.drain(..) {
                            w.machine.cancel();
                            while let Some(act) = w.machine.poll_action() {
                                if let PartAction::RetryBudget(RetryBudgetEffect::Refund) = act {
                                    assert!(w.reserved_budget);
                                    w.reserved_budget = false;
                                    sync_budget.refund();
                                }
                            }
                        }
                        coord.handle_event(CoordinatorEvent::WorkersDrained);
                    }
                    CoordinatorAction::InspectHeldReplacement { req_id, attempt } => {
                        assert!(workers.is_empty());
                        let Some((status, headers, body)) = held_replacement.take() else {
                            assert!(
                                held_replacement.is_some(),
                                "gt InspectHeldReplacement missing held replacement"
                            );
                            return;
                        };
                        coord.handle_event(CoordinatorEvent::GetResponse {
                            req_id,
                            status,
                            headers: &headers,
                            url: url.clone(),
                            attempt_after_send: attempt,
                            now_wall: FUZZ_WALL_TIME,
                            now_mono,
                            policy: None,
                        });
                        held_resp = Some((req_id, body, false));
                    }
                    CoordinatorAction::RetryBudget(effect) => match effect {
                        RetryBudgetEffect::Withdraw => {
                            let granted = sync_budget.withdraw();
                            if granted {
                                coord_reserved = true;
                            }
                            coord.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
                                granted,
                                now_mono,
                            });
                        }
                        RetryBudgetEffect::Refund => {
                            assert!(coord_reserved);
                            coord_reserved = false;
                            sync_budget.refund();
                        }
                        RetryBudgetEffect::Deposit => sync_budget.deposit(),
                    },
                    CoordinatorAction::ScheduleTimer { timer_id, deadline } => {
                        now_mono = now_mono.max(deadline);
                        if coord_reserved {
                            coord_reserved = false;
                            sync_budget.consume_on_timer();
                        }
                        coord.handle_event(CoordinatorEvent::TimerFired { timer_id, now_mono });
                    }
                    other @ CoordinatorAction::Decompress { .. } => {
                        assert!(
                            matches!(other, CoordinatorAction::Finish(_)),
                            "ground-truth plain/Sink scenario unexpectedly emitted Decompress"
                        );
                    }
                    CoordinatorAction::Finish(res) => {
                        assert!(coord.poll_action().is_none());
                        outcome = Some(res);
                        break;
                    }
                }
                continue;
            }

            assert!(
                !workers.is_empty(),
                "ground-truth coordinator stalled without active workers"
            );
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let idx = (seed as usize) % workers.len();
            let action = workers[idx].machine.poll_action();
            assert!(
                action.is_some(),
                "ground-truth worker stalled without action"
            );
            match action {
                Some(PartAction::ResetSubrange { part_written }) => {
                    assert!(part_written as usize <= workers[idx].part_buf.len());
                    workers[idx].part_buf.truncate(part_written as usize);
                }
                Some(PartAction::ReadInitialBody) => {
                    let body = workers[idx].initial_body.take().unwrap_or_default();
                    let slices = slice_payload_by_splits(&body, &scenario.chunk_invariance_splits);
                    for s in slices {
                        match workers[idx].machine.on_frame(s.len()) {
                            FrameDisposition::Write {
                                part_offset,
                                object_offset,
                            } => {
                                assert_eq!(part_offset as usize, workers[idx].part_buf.len());
                                assert_eq!(object_offset, workers[idx].range.start() + part_offset);
                                workers[idx].part_buf.extend_from_slice(s);
                                if delivery == DeliveryMode::Sink {
                                    write_delivery(
                                        delivery,
                                        &mut single_buf,
                                        &mut sink_buf,
                                        object_offset,
                                        s,
                                    );
                                }
                            }
                            FrameDisposition::IgnoreEmpty => {}
                            disp @ FrameDisposition::AbortBody => {
                                assert_ne!(disp, FrameDisposition::AbortBody);
                            }
                        }
                    }
                    workers[idx].machine.on_body_eof(now_mono);
                }
                Some(PartAction::SendGet {
                    opts,
                    initial_attempt,
                }) => {
                    assert!(opts.range.is_some());
                    assert!(opts.if_range.is_some());
                    get_count += 1;
                    let (start, req_end) = parse_req_range(&opts).unwrap_or((0, 0));

                    if gt_mode == 1 && !replacement_triggered && get_count >= 2 {
                        replacement_triggered = true;
                        let status = if scenario.order_seed & 1 == 0 {
                            StatusCode::OK
                        } else {
                            StatusCode::NON_AUTHORITATIVE_INFORMATION
                        };
                        let mut headers = HeaderMap::new();
                        if let Ok(hv) =
                            HeaderValue::from_str(&replacement_payload.len().to_string())
                        {
                            headers.insert(CONTENT_LENGTH, hv);
                        }
                        workers[idx].machine.on_response_headers(
                            status,
                            &headers,
                            url.clone(),
                            initial_attempt,
                            FUZZ_WALL_TIME,
                        );
                        workers[idx].active_repl =
                            Some((status, headers, replacement_payload.clone()));
                    } else if gt_mode == 2
                        && delivery == DeliveryMode::Sink
                        && scenario.probe == FuzzProbe::Head
                    {
                        let end = req_end.min(payload.len().saturating_sub(1));
                        let len = end.saturating_sub(start) + 1;
                        let mut headers = HeaderMap::new();
                        if let Ok(hv) =
                            HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                        {
                            headers.insert(CONTENT_RANGE, hv);
                        }
                        if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
                            headers.insert(CONTENT_LENGTH, hv);
                        }
                        headers.insert(ETAG, HeaderValue::from_static("\"gt-v1\""));
                        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                        workers[idx].machine.on_response_headers(
                            StatusCode::PARTIAL_CONTENT,
                            &headers,
                            url.clone(),
                            initial_attempt,
                            FUZZ_WALL_TIME,
                        );
                    } else {
                        let max_end = start.saturating_add(prefix_cap as usize - 1).min(req_end);
                        let end = max_end.min(payload.len().saturating_sub(1));
                        let slice = payload[start..=end].to_vec();
                        let mut headers = HeaderMap::new();
                        if let Ok(hv) =
                            HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                        {
                            headers.insert(CONTENT_RANGE, hv);
                        }
                        if let Ok(hv) = HeaderValue::from_str(&slice.len().to_string()) {
                            headers.insert(CONTENT_LENGTH, hv);
                        }
                        headers.insert(ETAG, HeaderValue::from_static("\"gt-v1\""));
                        let inject_fail = gt_mode == 3 && !transient_injected;
                        if inject_fail {
                            transient_injected = true;
                        }
                        workers[idx].machine.on_response_headers(
                            StatusCode::PARTIAL_CONTENT,
                            &headers,
                            url.clone(),
                            initial_attempt,
                            FUZZ_WALL_TIME,
                        );
                        workers[idx].active_body = Some((slice, inject_fail));
                    }
                }
                Some(PartAction::ReadBody) => {
                    let (body, fail) = workers[idx]
                        .active_body
                        .take()
                        .unwrap_or_else(|| (Vec::new(), false));
                    let slices = slice_payload_by_splits(&body, &scenario.chunk_invariance_splits);
                    for s in slices {
                        match workers[idx].machine.on_frame(s.len()) {
                            FrameDisposition::Write {
                                part_offset,
                                object_offset,
                            } => {
                                assert_eq!(part_offset as usize, workers[idx].part_buf.len());
                                assert_eq!(object_offset, workers[idx].range.start() + part_offset);
                                workers[idx].part_buf.extend_from_slice(s);
                                if delivery == DeliveryMode::Sink {
                                    write_delivery(
                                        delivery,
                                        &mut single_buf,
                                        &mut sink_buf,
                                        object_offset,
                                        s,
                                    );
                                }
                            }
                            FrameDisposition::IgnoreEmpty => {}
                            disp @ FrameDisposition::AbortBody => {
                                assert_ne!(disp, FrameDisposition::AbortBody);
                            }
                        }
                    }
                    if fail {
                        workers[idx]
                            .machine
                            .on_body_error(AioductError::Timeout, now_mono);
                    } else {
                        workers[idx].machine.on_body_eof(now_mono);
                    }
                }
                Some(PartAction::DropBody) => {
                    workers[idx].active_body = None;
                    workers[idx].active_repl = None;
                }
                Some(PartAction::RetryBudget(effect)) => match effect {
                    RetryBudgetEffect::Withdraw => {
                        let granted = sync_budget.withdraw();
                        if granted {
                            workers[idx].reserved_budget = true;
                        }
                        workers[idx]
                            .machine
                            .on_retry_budget_withdrawn(granted, now_mono);
                    }
                    RetryBudgetEffect::Refund => {
                        assert!(workers[idx].reserved_budget);
                        workers[idx].reserved_budget = false;
                        sync_budget.refund();
                    }
                    RetryBudgetEffect::Deposit => sync_budget.deposit(),
                },
                Some(PartAction::ScheduleTimer { id, deadline }) => {
                    now_mono = now_mono.max(deadline);
                    if workers[idx].reserved_budget {
                        workers[idx].reserved_budget = false;
                        sync_budget.consume_on_timer();
                    }
                    workers[idx].machine.on_timer_fired(id, now_mono);
                }
                Some(PartAction::Finish(finish)) => {
                    let mut slot = workers.swap_remove(idx);
                    assert!(slot.machine.poll_action().is_none());
                    assert!(!slot.machine.has_active_budget_reservation());
                    match finish {
                        PartFinish::Completed { encodings } => {
                            assert_eq!(slot.part_buf.len() as u64, slot.range.len());
                            chunks_map.insert(slot.range.start(), slot.part_buf);
                            coord.handle_event(CoordinatorEvent::PartCompleted {
                                part_id: slot.part_id,
                                encodings,
                            });
                        }
                        PartFinish::FullReplacement { attempt } => {
                            if held_replacement.is_none() {
                                held_replacement = slot.active_repl.take();
                            }
                            coord.handle_event(CoordinatorEvent::PartFullReplacement {
                                part_id: slot.part_id,
                                attempt,
                            });
                        }
                        PartFinish::FallbackCompressed { encodings } => {
                            coord.handle_event(CoordinatorEvent::PartFallbackCompressed {
                                part_id: slot.part_id,
                                encodings,
                            });
                        }
                        other => {
                            assert!(
                                matches!(other, PartFinish::Completed { .. }),
                                "unexpected ground-truth worker finish: {other:?}"
                            );
                        }
                    }
                }
                None => {}
            }
        }

        let res = outcome;
        assert!(res.is_some(), "ground-truth download did not reach Finish");
        assert!(workers.is_empty());
        assert!(!coord.has_active_budget_reservation());
        assert_eq!(sync_budget.active_reservations, 0);

        let expected = if replacement_triggered {
            &replacement_payload
        } else {
            payload
        };
        if let Some(limit) = scenario.max_bytes
            && (expected.len() as u64) > limit
        {
            assert!(
                matches!(&res, Some(Err(err)) if err.is_download_too_large()),
                "expected DownloadTooLarge for {} > {limit}, got {res:?}",
                expected.len()
            );
            continue;
        }

        let completion = match res {
            Some(Ok(c)) => c,
            other => {
                assert!(
                    matches!(other, Some(Ok(_))),
                    "ground-truth download failed unexpectedly: {other:?}"
                );
                continue;
            }
        };

        let assembled = match completion {
            DownloadCompletion::Empty => {
                assert_eq!(expected.len(), 0);
                Vec::new()
            }
            DownloadCompletion::Full { total_size } => {
                assert_eq!(total_size as usize, expected.len());
                if delivery == DeliveryMode::Sink {
                    sink_buf
                } else {
                    single_buf
                }
            }
            DownloadCompletion::Assembled { total_size } => {
                assert_eq!(total_size as usize, expected.len());
                if delivery == DeliveryMode::Sink {
                    sink_buf
                } else if !chunks_map.is_empty() {
                    let mut out = Vec::with_capacity(expected.len());
                    for (off, chunk) in chunks_map {
                        assert_eq!(off as usize, out.len());
                        out.extend_from_slice(&chunk);
                    }
                    out
                } else {
                    single_buf
                }
            }
        };
        assert_eq!(
            assembled.as_slice(),
            expected.as_slice(),
            "ground-truth reassembly mismatch for delivery={delivery:?} gt_mode={gt_mode}"
        );
    }
}

struct FuzzSyncBudget {
    tokens: u32,
    max_tokens: u32,
    active_reservations: usize,
}

impl FuzzSyncBudget {
    fn new(tokens: u32) -> Self {
        Self {
            tokens,
            max_tokens: tokens.max(1),
            active_reservations: 0,
        }
    }

    fn withdraw(&mut self) -> bool {
        if self.tokens > 0 {
            self.tokens -= 1;
            self.active_reservations += 1;
            true
        } else {
            false
        }
    }

    fn consume_on_timer(&mut self) {
        assert!(
            self.active_reservations > 0,
            "timer fired consuming non-existent retry budget reservation"
        );
        self.active_reservations -= 1;
    }

    fn refund(&mut self) {
        assert!(
            self.active_reservations > 0,
            "refund emitted without an active retry budget reservation"
        );
        self.active_reservations -= 1;
        self.tokens = self.tokens.saturating_add(1).min(self.max_tokens);
    }

    fn deposit(&mut self) {
        self.tokens = self.tokens.saturating_add(1).min(self.max_tokens);
    }
}

struct FuzzWorkerSlot {
    part_id: PartId,
    range: ExpectedChunkRange,
    machine: PartStreamMachine,
    initial_resp: Option<FuzzScriptedResponse>,
    active_resp: Option<FuzzScriptedResponse>,
    part_buf: Vec<u8>,
    reserved_budget: bool,
}

pub fn run_machine_state_fuzz(scenario: FuzzMachineScenario) {
    check_part_stream_chunk_invariance(
        &scenario.chunk_invariance_payload,
        &scenario.chunk_invariance_splits,
        scenario.max_bytes,
    );
    run_ground_truth_machine_fuzz(&scenario);

    let budget_cfg = scenario
        .budget_tokens
        .map(|t| RetryBudget::new(t.min(8), 1));
    let retry = if scenario.max_retries > 0 || budget_cfg.is_some() {
        let mut cfg = RetryConfig::default()
            .max_retries(scenario.max_retries.min(3))
            .initial_backoff(Duration::from_millis(5))
            .max_backoff(Duration::from_millis(20));
        if let Some(b) = budget_cfg {
            cfg = cfg.budget(b);
        }
        Some(cfg)
    } else {
        None
    };

    let config = DownloadConfig {
        probe: scenario.probe.into(),
        sizing: scenario.sizing.into(),
        concurrency: scenario.concurrency.map(|c| c.min(6)),
        max_bytes: scenario.max_bytes,
        validator: scenario.validator_policy.into(),
        retry,
        no_decompression: scenario.no_decompression,
    };
    let effective_conc = config.effective_concurrency();
    let policy = PolicySnapshot {
        decode: DecodeCapabilities {
            gzip: scenario.gzip_supported,
            deflate: false,
            brotli: false,
            zstd: false,
            max_decoded_size: scenario.client_max_decoded_size,
        },
        default_retry: None,
    };

    let mut sync_budget = scenario
        .budget_tokens
        .map(|t| FuzzSyncBudget::new(t.min(8)));
    let mut coord_reserved = false;

    let mut coord =
        ChunkDownloadCoordinator::new(config, PRIMARY_URL.to_owned(), scenario.delivery.into());
    coord.handle_event(CoordinatorEvent::Start);

    let mut now_mono = MonoTime::ZERO;
    let mut get_cursor = 0usize;
    let mut held_resp: Option<(super::machine::RequestId, FuzzScriptedResponse)> = None;
    let mut held_replacement: Option<FuzzScriptedResponse> = None;
    let mut workers: Vec<FuzzWorkerSlot> = Vec::new();
    let mut seed = scenario.order_seed;
    let mut sink_frames = 0usize;

    let mut full_buf: Vec<u8> = Vec::new();
    let mut single_part_buf: Vec<u8> = Vec::new();
    let mut completed_parts: BTreeMap<u64, (ExpectedChunkRange, Vec<u8>)> = BTreeMap::new();
    let mut ranged_total_size: Option<u64> = None;
    let mut decompressed_len: Option<u64> = None;

    let next_get_resp = |cursor: &mut usize| -> Option<FuzzScriptedResponse> {
        if *cursor >= MAX_FUZZ_REQUESTS || scenario.get_responses.is_empty() {
            return None;
        }
        let idx = (*cursor).min(scenario.get_responses.len() - 1);
        *cursor += 1;
        Some(scenario.get_responses[idx].clone())
    };

    let make_uri = |alt: bool| -> Uri {
        let s = if alt { ALT_URL } else { PRIMARY_URL };
        s.parse().unwrap_or_else(|_| Uri::from_static("/"))
    };

    let mut finished = false;
    for step in 0..256 {
        if scenario.cancel_at_step == Some(step) {
            // Cancel coordinator + all workers and verify exact Refund accounting.
            coord.handle_event(CoordinatorEvent::Cancel);
            while let Some(action) = coord.poll_action() {
                if let CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund) = action {
                    assert!(coord_reserved, "coordinator emitted unexpected Refund");
                    coord_reserved = false;
                    if let Some(ref mut b) = sync_budget {
                        b.refund();
                    }
                } else {
                    assert!(
                        matches!(
                            action,
                            CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund)
                        ),
                        "coordinator emitted non-Refund action after Cancel: {action:?}"
                    );
                }
            }
            assert!(
                !coord.has_active_budget_reservation(),
                "coordinator leaked active budget reservation after Cancel"
            );
            for mut w in workers.drain(..) {
                w.machine.cancel();
                while let Some(act) = w.machine.poll_action() {
                    if let PartAction::RetryBudget(RetryBudgetEffect::Refund) = act {
                        assert!(w.reserved_budget, "worker emitted unexpected Refund");
                        w.reserved_budget = false;
                        if let Some(ref mut b) = sync_budget {
                            b.refund();
                        }
                    } else {
                        assert!(
                            matches!(act, PartAction::RetryBudget(RetryBudgetEffect::Refund)),
                            "worker emitted non-Refund action after cancel: {act:?}"
                        );
                    }
                }
                assert!(!w.machine.has_active_budget_reservation());
            }
            if let Some(ref b) = sync_budget {
                assert_eq!(
                    b.active_reservations, 0,
                    "unrefunded retry budget reservation after Cancel"
                );
            }
            return;
        }

        if let Some(action) = coord.poll_action() {
            match action {
                CoordinatorAction::SendHead { req_id } => {
                    if let Some(err) = fault_to_error(scenario.head_response.send_fault) {
                        coord.handle_event(CoordinatorEvent::RequestFailed {
                            req_id,
                            error: err,
                            policy: Some(policy.clone()),
                        });
                    } else {
                        let status = StatusCode::from_u16(scenario.head_response.status)
                            .unwrap_or(StatusCode::OK);
                        coord.handle_event(CoordinatorEvent::HeadResponse {
                            req_id,
                            status,
                            headers: &scenario.head_response.headers,
                            url: make_uri(scenario.head_response.use_alt_url),
                            now_wall: FUZZ_WALL_TIME,
                            policy: policy.clone(),
                        });
                    }
                }
                CoordinatorAction::SendGet {
                    req_id,
                    opts,
                    initial_attempt,
                } => {
                    // RFC 9110 §13.1.5 invariant: never send If-Range without Range.
                    assert!(
                        opts.if_range.is_none() || opts.range.is_some(),
                        "coordinator emitted If-Range without Range"
                    );
                    let Some(resp) = next_get_resp(&mut get_cursor) else {
                        coord.handle_event(CoordinatorEvent::RequestFailed {
                            req_id,
                            error: AioductError::BodyStream {
                                message: "scripted GET budget exhausted".into(),
                            },
                            policy: Some(policy.clone()),
                        });
                        continue;
                    };
                    if let Some(err) = fault_to_error(resp.send_fault) {
                        coord.handle_event(CoordinatorEvent::RequestFailed {
                            req_id,
                            error: err,
                            policy: Some(policy.clone()),
                        });
                    } else {
                        let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
                        let url = make_uri(resp.use_alt_url);
                        coord.handle_event(CoordinatorEvent::GetResponse {
                            req_id,
                            status,
                            headers: &resp.headers,
                            url,
                            attempt_after_send: initial_attempt,
                            now_wall: FUZZ_WALL_TIME,
                            now_mono,
                            policy: Some(policy.clone()),
                        });
                        held_resp = Some((req_id, resp));
                    }
                }
                CoordinatorAction::DropResponse { req_id } => {
                    if held_resp.as_ref().is_some_and(|(id, _)| *id == req_id) {
                        held_resp = None;
                    }
                }
                CoordinatorAction::ResetFullOutput => {
                    assert!(
                        workers.is_empty(),
                        "ResetFullOutput emitted while ranged workers still active"
                    );
                    full_buf.clear();
                    single_part_buf.clear();
                    completed_parts.clear();
                    ranged_total_size = None;
                    decompressed_len = None;
                }
                CoordinatorAction::PrepareEmptySink
                | CoordinatorAction::PrepareSinglePart206 { .. }
                | CoordinatorAction::PrepareFullOutput { .. } => {
                    assert!(
                        workers.is_empty(),
                        "Prepare* emitted while ranged workers still active"
                    );
                    let result = if scenario.inject_prepare_error {
                        Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                            "injected prepare failure".into(),
                        )))
                    } else {
                        Ok(())
                    };
                    coord.handle_event(CoordinatorEvent::Prepared { result });
                }
                CoordinatorAction::PrepareRanged { total_size, .. } => {
                    assert!(
                        workers.is_empty(),
                        "PrepareRanged emitted while ranged workers still active"
                    );
                    ranged_total_size = Some(total_size);
                    let result = if scenario.inject_prepare_error {
                        Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                            "injected prepare failure".into(),
                        )))
                    } else {
                        Ok(())
                    };
                    coord.handle_event(CoordinatorEvent::Prepared { result });
                }
                CoordinatorAction::StreamSinglePart206 {
                    req_id,
                    total_size,
                    probe_url,
                } => {
                    let resp = held_resp
                        .take()
                        .filter(|(id, _)| *id == req_id)
                        .map(|(_, r)| r);
                    single_part_buf.clear();
                    let mut m = PartStreamMachine::exact_body(total_size, probe_url);
                    let outcome = drive_single_body_sync(
                        &mut m,
                        resp.as_ref(),
                        Some(total_size),
                        &mut single_part_buf,
                        scenario.inject_sink_error_frame_idx,
                        &mut sink_frames,
                    );
                    coord.handle_event(CoordinatorEvent::BodyStreamFinished {
                        req_id,
                        outcome,
                        now_mono,
                    });
                }
                CoordinatorAction::StreamFullBody {
                    req_id,
                    url,
                    max_bytes,
                    client_max_decoded_size,
                } => {
                    let resp = held_resp
                        .take()
                        .filter(|(id, _)| *id == req_id)
                        .map(|(_, r)| r);
                    full_buf.clear();
                    let mut m = PartStreamMachine::full_body(
                        max_bytes,
                        client_max_decoded_size,
                        PRIMARY_URL.to_owned(),
                        url,
                    );
                    let outcome = drive_single_body_sync(
                        &mut m,
                        resp.as_ref(),
                        max_bytes,
                        &mut full_buf,
                        scenario.inject_sink_error_frame_idx,
                        &mut sink_frames,
                    );
                    coord.handle_event(CoordinatorEvent::BodyStreamFinished {
                        req_id,
                        outcome,
                        now_mono,
                    });
                }
                CoordinatorAction::SpawnPart { part_id, spec } => {
                    let range = spec.range;
                    let initial_resp = if spec.initial_part0.is_some() {
                        held_resp.take().map(|(_, r)| r)
                    } else {
                        None
                    };
                    workers.push(FuzzWorkerSlot {
                        part_id,
                        range,
                        machine: PartStreamMachine::ranged(*spec),
                        initial_resp,
                        active_resp: None,
                        part_buf: Vec::new(),
                        reserved_budget: false,
                    });
                    assert!(
                        workers.len() <= effective_conc,
                        "concurrency cap violated: {} > {}",
                        workers.len(),
                        effective_conc
                    );
                }
                CoordinatorAction::CancelWorkers => {
                    held_resp = None;
                    completed_parts.clear();
                    // Drain workers and refund any worker-local reservations, also
                    // delivering trailing PartFailed, PartCompleted, and
                    // PartFallbackCompressed during DrainingWorkers to verify none
                    // clobber the active drain phase.
                    for mut w in workers.drain(..) {
                        w.machine.cancel();
                        while let Some(act) = w.machine.poll_action() {
                            if let PartAction::RetryBudget(RetryBudgetEffect::Refund) = act {
                                assert!(w.reserved_budget);
                                w.reserved_budget = false;
                                if let Some(ref mut b) = sync_budget {
                                    b.refund();
                                }
                            } else {
                                assert!(
                                    matches!(
                                        act,
                                        PartAction::RetryBudget(RetryBudgetEffect::Refund)
                                    ),
                                    "worker emitted non-Refund after cancel: {act:?}"
                                );
                            }
                        }
                        coord.handle_event(CoordinatorEvent::PartFailed {
                            part_id: w.part_id,
                            error: AioductError::Timeout,
                        });
                        assert!(
                            coord.poll_action().is_none(),
                            "trailing PartFailed during drain must not emit actions"
                        );
                        coord.handle_event(CoordinatorEvent::PartCompleted {
                            part_id: w.part_id,
                            encodings: Vec::new(),
                        });
                        assert!(
                            coord.poll_action().is_none(),
                            "trailing PartCompleted during drain must not emit actions"
                        );
                        coord.handle_event(CoordinatorEvent::PartFallbackCompressed {
                            part_id: w.part_id,
                            encodings: vec!["gzip".to_owned()],
                        });
                        assert!(
                            coord.poll_action().is_none(),
                            "trailing PartFallbackCompressed during drain must not emit actions"
                        );
                    }
                    coord.handle_event(CoordinatorEvent::WorkersDrained);
                }
                CoordinatorAction::InspectHeldReplacement { req_id, attempt } => {
                    assert!(
                        workers.is_empty(),
                        "InspectHeldReplacement emitted before workers drained"
                    );
                    let Some(resp) = held_replacement.take() else {
                        assert!(
                            held_replacement.is_some(),
                            "InspectHeldReplacement emitted without a held replacement response"
                        );
                        return;
                    };
                    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
                    let url = make_uri(resp.use_alt_url);
                    coord.handle_event(CoordinatorEvent::GetResponse {
                        req_id,
                        status,
                        headers: &resp.headers,
                        url,
                        attempt_after_send: attempt,
                        now_wall: FUZZ_WALL_TIME,
                        now_mono,
                        policy: None,
                    });
                    held_resp = Some((req_id, resp));
                }
                CoordinatorAction::RetryBudget(effect) => match effect {
                    RetryBudgetEffect::Withdraw => {
                        let granted = sync_budget.as_mut().is_none_or(FuzzSyncBudget::withdraw);
                        if granted && sync_budget.is_some() {
                            coord_reserved = true;
                        }
                        coord.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
                            granted,
                            now_mono,
                        });
                    }
                    RetryBudgetEffect::Refund => {
                        assert!(coord_reserved);
                        coord_reserved = false;
                        if let Some(ref mut b) = sync_budget {
                            b.refund();
                        }
                    }
                    RetryBudgetEffect::Deposit => {
                        if let Some(ref mut b) = sync_budget {
                            b.deposit();
                        }
                    }
                },
                CoordinatorAction::ScheduleTimer { timer_id, deadline } => {
                    assert_eq!(coord.next_timeout(), Some(deadline));
                    // Out-of-phase events during WaitingFullBackoff must preserve
                    // timer deadline and active retry-budget reservation.
                    coord.handle_event(CoordinatorEvent::PartCompleted {
                        part_id: PartId::from_raw(0),
                        encodings: Vec::new(),
                    });
                    coord.handle_event(CoordinatorEvent::PartFallbackCompressed {
                        part_id: PartId::from_raw(0),
                        encodings: vec!["gzip".to_owned()],
                    });
                    coord.handle_event(CoordinatorEvent::WorkersDrained);
                    coord.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
                        granted: false,
                        now_mono,
                    });
                    coord.handle_event(CoordinatorEvent::DecompressFinished { result: Ok(0) });
                    assert!(
                        coord.poll_action().is_none(),
                        "out-of-phase events during WaitingFullBackoff emitted actions"
                    );
                    assert_eq!(coord.next_timeout(), Some(deadline));
                    assert_eq!(coord.has_active_budget_reservation(), coord_reserved);

                    if scenario.early_timer_wake && deadline > now_mono {
                        coord.handle_event(CoordinatorEvent::TimerFired { timer_id, now_mono });
                        assert!(
                            coord.poll_action().is_none(),
                            "early TimerFired must be ignored"
                        );
                    }
                    now_mono = now_mono.max(deadline);
                    if coord_reserved {
                        coord_reserved = false;
                        if let Some(ref mut b) = sync_budget {
                            b.consume_on_timer();
                        }
                    }
                    coord.handle_event(CoordinatorEvent::TimerFired { timer_id, now_mono });
                }
                CoordinatorAction::Decompress { max_bytes, .. } => {
                    let result = if scenario.inject_decompress_error {
                        Err(AioductError::DecodedSizeExceeded {
                            limit_bytes: max_bytes.unwrap_or(64),
                        })
                    } else {
                        let raw_len = if !completed_parts.is_empty() {
                            completed_parts
                                .values()
                                .map(|(_, b)| b.len() as u64)
                                .sum::<u64>()
                        } else {
                            single_part_buf.len() as u64
                        };
                        let decoded = raw_len.min(max_bytes.unwrap_or(u64::MAX));
                        decompressed_len = Some(decoded);
                        Ok(decoded)
                    };
                    coord.handle_event(CoordinatorEvent::DecompressFinished { result });
                }
                CoordinatorAction::Finish(res) => {
                    assert!(
                        coord.poll_action().is_none(),
                        "coordinator emitted actions after Finish"
                    );
                    assert!(
                        !matches!(&res, Err(AioductError::Internal { .. })),
                        "coordinator returned unexpected Internal error: {res:?}"
                    );
                    if let Ok(completion) = res {
                        match completion {
                            DownloadCompletion::Empty => {
                                assert!(full_buf.is_empty());
                                assert!(single_part_buf.is_empty());
                                assert!(completed_parts.is_empty());
                            }
                            DownloadCompletion::Full { total_size } => {
                                assert_eq!(total_size, full_buf.len() as u64);
                                if let Some(limit) = scenario.max_bytes {
                                    assert!(total_size <= limit);
                                }
                            }
                            DownloadCompletion::Assembled { total_size } => {
                                if let Some(limit) = scenario.max_bytes {
                                    assert!(total_size <= limit);
                                }
                                if let Some(dec_len) = decompressed_len {
                                    assert_eq!(total_size, dec_len);
                                } else if ranged_total_size.is_some() {
                                    let mut cursor = 0u64;
                                    for (range, buf) in completed_parts.values() {
                                        assert_eq!(range.start(), cursor);
                                        assert_eq!(buf.len() as u64, range.len());
                                        cursor = cursor.saturating_add(range.len());
                                    }
                                    assert_eq!(cursor, total_size);
                                } else {
                                    assert_eq!(total_size, single_part_buf.len() as u64);
                                }
                            }
                        }
                    }
                    finished = true;
                    break;
                }
            }
            continue;
        }

        // Advance one worker selected deterministically from `order_seed`.
        assert!(
            !workers.is_empty(),
            "coordinator stalled with no pending actions and no active workers"
        );
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let idx = (seed as usize) % workers.len();
        let action = workers[idx].machine.poll_action();
        assert!(
            action.is_some(),
            "worker {} stalled with no pending actions",
            workers[idx].part_id.index()
        );
        match action {
            Some(PartAction::ResetSubrange { part_written }) => {
                assert!(
                    part_written as usize <= workers[idx].part_buf.len(),
                    "ResetSubrange exceeded part_buf length"
                );
                workers[idx].part_buf.truncate(part_written as usize);
            }
            Some(PartAction::ReadInitialBody) => {
                let resp = workers[idx].initial_resp.take();
                let range = workers[idx].range;
                let w = &mut workers[idx];
                pump_worker_frames_sync(
                    &mut w.machine,
                    range,
                    &mut w.part_buf,
                    resp.as_ref(),
                    now_mono,
                    scenario.inject_sink_error_frame_idx,
                    &mut sink_frames,
                );
            }
            Some(PartAction::SendGet {
                opts,
                initial_attempt,
            }) => {
                assert!(
                    opts.if_range.is_none() || opts.range.is_some(),
                    "worker emitted If-Range without Range"
                );
                let Some(resp) = next_get_resp(&mut get_cursor) else {
                    workers[idx]
                        .machine
                        .on_send_error(AioductError::BodyStream {
                            message: "scripted worker GET budget exhausted".into(),
                        });
                    continue;
                };
                if let Some(err) = fault_to_error(resp.send_fault) {
                    workers[idx].machine.on_send_error(err);
                } else {
                    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
                    let url = make_uri(resp.use_alt_url);
                    workers[idx].machine.on_response_headers(
                        status,
                        &resp.headers,
                        url,
                        initial_attempt,
                        FUZZ_WALL_TIME,
                    );
                    workers[idx].active_resp = Some(resp);
                }
            }
            Some(PartAction::ReadBody) => {
                let resp = workers[idx].active_resp.take();
                let range = workers[idx].range;
                let w = &mut workers[idx];
                pump_worker_frames_sync(
                    &mut w.machine,
                    range,
                    &mut w.part_buf,
                    resp.as_ref(),
                    now_mono,
                    scenario.inject_sink_error_frame_idx,
                    &mut sink_frames,
                );
            }
            Some(PartAction::DropBody) => {
                workers[idx].active_resp = None;
            }
            Some(PartAction::RetryBudget(effect)) => match effect {
                RetryBudgetEffect::Withdraw => {
                    let granted = sync_budget.as_mut().is_none_or(FuzzSyncBudget::withdraw);
                    if granted && sync_budget.is_some() {
                        workers[idx].reserved_budget = true;
                    }
                    workers[idx]
                        .machine
                        .on_retry_budget_withdrawn(granted, now_mono);
                }
                RetryBudgetEffect::Refund => {
                    assert!(workers[idx].reserved_budget);
                    workers[idx].reserved_budget = false;
                    if let Some(ref mut b) = sync_budget {
                        b.refund();
                    }
                }
                RetryBudgetEffect::Deposit => {
                    if let Some(ref mut b) = sync_budget {
                        b.deposit();
                    }
                }
            },
            Some(PartAction::ScheduleTimer { id, deadline }) => {
                assert_eq!(workers[idx].machine.next_timeout(), Some(deadline));
                // Out-of-phase events during WaitingBackoff must preserve phase & budget.
                workers[idx].machine.on_body_eof(now_mono);
                workers[idx].machine.on_frame_aborted(now_mono);
                workers[idx]
                    .machine
                    .on_retry_budget_withdrawn(false, now_mono);
                workers[idx]
                    .machine
                    .on_sink_error(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                        "out-of-phase sink err".into(),
                    )));
                assert!(
                    workers[idx].machine.poll_action().is_none(),
                    "out-of-phase worker events during WaitingBackoff emitted actions"
                );
                assert_eq!(workers[idx].machine.next_timeout(), Some(deadline));
                assert_eq!(
                    workers[idx].machine.has_active_budget_reservation(),
                    workers[idx].reserved_budget
                );

                if scenario.early_timer_wake && deadline > now_mono {
                    workers[idx].machine.on_timer_fired(id, now_mono);
                    assert!(workers[idx].machine.poll_action().is_none());
                }
                now_mono = now_mono.max(deadline);
                if workers[idx].reserved_budget {
                    workers[idx].reserved_budget = false;
                    if let Some(ref mut b) = sync_budget {
                        b.consume_on_timer();
                    }
                }
                workers[idx].machine.on_timer_fired(id, now_mono);
            }
            Some(PartAction::Finish(finish)) => {
                let mut slot = workers.swap_remove(idx);
                assert!(
                    slot.machine.poll_action().is_none(),
                    "worker emitted trailing action after Finish"
                );
                assert!(!slot.machine.has_active_budget_reservation());
                match finish {
                    PartFinish::Completed { encodings } => {
                        assert_eq!(slot.part_buf.len() as u64, slot.range.len());
                        completed_parts.insert(slot.range.start(), (slot.range, slot.part_buf));
                        coord.handle_event(CoordinatorEvent::PartCompleted {
                            part_id: slot.part_id,
                            encodings,
                        });
                    }
                    PartFinish::FullReplacement { attempt } => {
                        if held_replacement.is_none() {
                            held_replacement = slot.active_resp.take();
                        }
                        coord.handle_event(CoordinatorEvent::PartFullReplacement {
                            part_id: slot.part_id,
                            attempt,
                        });
                    }
                    PartFinish::FallbackCompressed { encodings } => {
                        coord.handle_event(CoordinatorEvent::PartFallbackCompressed {
                            part_id: slot.part_id,
                            encodings,
                        });
                    }
                    PartFinish::Error(error) => {
                        assert!(
                            !matches!(error, AioductError::Internal { .. }),
                            "worker returned unexpected Internal error: {error:?}"
                        );
                        coord.handle_event(CoordinatorEvent::PartFailed {
                            part_id: slot.part_id,
                            error,
                        });
                    }
                    other @ (PartFinish::SingleBodyCompleted { .. } | PartFinish::BodyError(_)) => {
                        assert!(
                            matches!(other, PartFinish::Completed { .. }),
                            "unexpected single-body finish on ranged worker: {other:?}"
                        );
                    }
                }
            }
            None => {}
        }
    }

    if finished {
        assert!(workers.is_empty(), "finished with active ranged workers");
        assert!(!coord.has_active_budget_reservation());
        if let Some(ref b) = sync_budget {
            assert_eq!(b.active_reservations, 0);
        }
    } else {
        // Bounded step budget exhausted: ensure cancel cleanly refunds everything.
        coord.handle_event(CoordinatorEvent::Cancel);
        while let Some(action) = coord.poll_action() {
            if let CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund) = action {
                assert!(coord_reserved);
                coord_reserved = false;
                if let Some(ref mut b) = sync_budget {
                    b.refund();
                }
            }
        }
        assert!(!coord_reserved);
        for mut w in workers.drain(..) {
            w.machine.cancel();
            while let Some(act) = w.machine.poll_action() {
                if let PartAction::RetryBudget(RetryBudgetEffect::Refund) = act {
                    assert!(w.reserved_budget);
                    w.reserved_budget = false;
                    if let Some(ref mut b) = sync_budget {
                        b.refund();
                    }
                }
            }
            assert!(!w.reserved_budget);
        }
        if let Some(ref b) = sync_budget {
            assert_eq!(b.active_reservations, 0);
        }
    }
}

fn drive_single_body_sync(
    machine: &mut PartStreamMachine,
    resp: Option<&FuzzScriptedResponse>,
    max_len: Option<u64>,
    out_buf: &mut Vec<u8>,
    inject_sink_idx: Option<usize>,
    sink_frames: &mut usize,
) -> BodyStreamOutcome {
    let mut terminated = false;
    if let Some(r) = resp {
        for frame in &r.body_frames {
            match machine.on_frame(frame.len()) {
                FrameDisposition::Write {
                    part_offset,
                    object_offset,
                } => {
                    assert_eq!(part_offset, object_offset);
                    assert_eq!(part_offset as usize, out_buf.len());
                    if let Some(limit) = max_len {
                        assert!(
                            part_offset
                                .checked_add(frame.len() as u64)
                                .is_some_and(|e| e <= limit),
                            "single-body write exceeded limit"
                        );
                    }
                    let idx = *sink_frames;
                    *sink_frames += 1;
                    if inject_sink_idx == Some(idx) {
                        machine.on_sink_error(AioductError::ChunkDownload(
                            ChunkDownloadError::Sink("injected sink error".into()),
                        ));
                        terminated = true;
                        break;
                    }
                    out_buf.extend_from_slice(frame);
                }
                FrameDisposition::IgnoreEmpty => {
                    assert!(frame.is_empty());
                }
                FrameDisposition::AbortBody => {
                    terminated = true;
                    break;
                }
            }
        }
        if !terminated && let Some(err) = fault_to_error(r.trailing_body_fault) {
            machine.on_body_error(err, MonoTime::ZERO);
            terminated = true;
        }
    }
    if !terminated {
        machine.on_body_eof(MonoTime::ZERO);
    }
    let action = machine.poll_action();
    assert!(
        machine.poll_action().is_none(),
        "single-body machine emitted trailing action after Finish"
    );
    assert!(
        matches!(
            action,
            Some(PartAction::Finish(
                PartFinish::SingleBodyCompleted { .. }
                    | PartFinish::BodyError(_)
                    | PartFinish::Error(_)
            ))
        ),
        "unexpected single-body terminal action: {action:?}"
    );
    match action {
        Some(PartAction::Finish(PartFinish::SingleBodyCompleted { written })) => {
            assert_eq!(written as usize, out_buf.len());
            BodyStreamOutcome::Completed { written }
        }
        Some(PartAction::Finish(PartFinish::BodyError(err))) => BodyStreamOutcome::BodyError(err),
        Some(PartAction::Finish(PartFinish::Error(err))) => BodyStreamOutcome::SinkError(err),
        _ => BodyStreamOutcome::Completed { written: 0 },
    }
}

fn pump_worker_frames_sync(
    machine: &mut PartStreamMachine,
    range: ExpectedChunkRange,
    part_buf: &mut Vec<u8>,
    resp: Option<&FuzzScriptedResponse>,
    now_mono: MonoTime,
    inject_sink_idx: Option<usize>,
    sink_frames: &mut usize,
) {
    let mut terminated = false;
    if let Some(r) = resp {
        for frame in &r.body_frames {
            match machine.on_frame(frame.len()) {
                FrameDisposition::Write {
                    part_offset,
                    object_offset,
                } => {
                    assert_eq!(part_offset as usize, part_buf.len());
                    assert_eq!(object_offset, range.start() + part_offset);
                    assert!(
                        part_offset
                            .checked_add(frame.len() as u64)
                            .is_some_and(|e| e <= range.len()),
                        "worker frame exceeded part length"
                    );
                    assert!(
                        object_offset
                            .checked_add(frame.len() as u64)
                            .is_some_and(|e| e <= range.total()),
                        "worker frame exceeded representation total length"
                    );
                    let idx = *sink_frames;
                    *sink_frames += 1;
                    if inject_sink_idx == Some(idx) {
                        machine.on_sink_error(AioductError::ChunkDownload(
                            ChunkDownloadError::Sink("injected worker sink error".into()),
                        ));
                        terminated = true;
                        break;
                    }
                    part_buf.extend_from_slice(frame);
                }
                FrameDisposition::IgnoreEmpty => {
                    assert!(frame.is_empty());
                }
                FrameDisposition::AbortBody => {
                    machine.on_frame_aborted(now_mono);
                    terminated = true;
                    break;
                }
            }
        }
        if !terminated && let Some(err) = fault_to_error(r.trailing_body_fault) {
            machine.on_body_error(err, now_mono);
            terminated = true;
        }
    }
    if !terminated {
        machine.on_body_eof(now_mono);
    }
}
