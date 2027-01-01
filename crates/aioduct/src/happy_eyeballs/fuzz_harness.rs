use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::{Future, pending};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::ops::ControlFlow;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use futures_channel::oneshot;
use parking_lot::Mutex;

use super::machine::{
    AdmissionOutcome, AttemptOutcome, HappyEyeballsAction, HappyEyeballsEvent,
    HappyEyeballsMachine, RaceOutcome, interleave, is_canonical_ipv6,
};
use super::{
    Admission, Attempt, AttemptStart, HAPPY_EYEBALLS_DELAY, MIN_ATTEMPT_DELAY, PendingTcp, race,
    race_candidates, race_while,
};
use crate::core::time::{MonoTime, Timeline};
use crate::error::{AioductError, IoError};
use crate::mode::SendMode;
use crate::observer::{ConnectAttempt, ConnectAttemptObserver, TransportKind};
use crate::runtime::time::MonoClock;
use crate::runtime::transport::{DialTicket, DisposalReceipt, connect_send};
use crate::runtime::{
    ConnectorSend, RuntimeCompletion, RuntimePoll, SocketConfig, TransportLifetime,
};
use crate::timeout::race_deadline;

const MAX_STALLED_POLLS: usize = 4_096;
const MAX_DRIVE_STEPS: usize = 4_096;

// ── Deterministic virtual-clock runtime (no real sleeps or sockets) ──────

fn fuzz_timeline() -> Timeline {
    static ORIGIN: OnceLock<Timeline> = OnceLock::new();
    *ORIGIN.get_or_init(|| Timeline::new(Instant::now()))
}

struct FuzzClockState {
    timeline: Timeline,
    now: MonoTime,
    next_id: u64,
    timers: BTreeMap<(MonoTime, u64), Waker>,
}

#[derive(Clone)]
struct FuzzClock {
    state: Arc<Mutex<FuzzClockState>>,
}

impl FuzzClock {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(FuzzClockState {
                timeline: fuzz_timeline(),
                now: MonoTime::ZERO,
                next_id: 0,
                timers: BTreeMap::new(),
            })),
        }
    }

    fn timeline(&self) -> Timeline {
        self.state.lock().timeline
    }

    fn now_mono(&self) -> MonoTime {
        self.state.lock().now
    }

    fn now_instant(&self) -> Instant {
        let state = self.state.lock();
        let exact = state.timeline.to_instant(state.now);
        assert!(
            exact.is_some(),
            "FuzzClock virtual time {:?} exceeded host Instant range",
            state.now
        );
        exact.unwrap_or_else(|| state.timeline.origin())
    }

    fn advance_to(&self, target: MonoTime) {
        let mut wakers = Vec::new();
        {
            let mut state = self.state.lock();
            if target > state.now {
                state.now = target;
            }
            let now = state.now;
            while let Some((&(deadline, id), _)) = state.timers.first_key_value() {
                if deadline > now {
                    break;
                }
                if let Some(waker) = state.timers.remove(&(deadline, id)) {
                    wakers.push(waker);
                }
            }
        }
        for waker in wakers {
            waker.wake();
        }
    }

    fn next_deadline(&self) -> Option<MonoTime> {
        self.state
            .lock()
            .timers
            .first_key_value()
            .map(|(&(deadline, _), _)| deadline)
    }

    fn pending_timers(&self) -> usize {
        self.state.lock().timers.len()
    }

    fn sleep(&self, duration: Duration) -> FuzzSleep {
        let target = self.now_mono().saturating_add(duration);
        self.sleep_until_mono(target)
    }

    fn sleep_until(&self, deadline: Instant) -> FuzzSleep {
        let target = self.timeline().at(deadline);
        self.sleep_until_mono(target)
    }

    fn sleep_until_mono(&self, target: MonoTime) -> FuzzSleep {
        FuzzSleep {
            clock: self.clone(),
            target,
            registered_id: None,
        }
    }
}

struct FuzzSleep {
    clock: FuzzClock,
    target: MonoTime,
    registered_id: Option<u64>,
}

impl Future for FuzzSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        let deadline = this.target;
        let mut state = this.clock.state.lock();
        if state.now >= deadline {
            if let Some(id) = this.registered_id.take() {
                state.timers.remove(&(deadline, id));
            }
            return Poll::Ready(());
        }
        let id = match this.registered_id {
            Some(id) => id,
            None => {
                let id = state.next_id;
                state.next_id = state.next_id.wrapping_add(1);
                this.registered_id = Some(id);
                id
            }
        };
        state.timers.insert((deadline, id), cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for FuzzSleep {
    fn drop(&mut self) {
        if let Some(id) = self.registered_id.take() {
            self.clock.state.lock().timers.remove(&(self.target, id));
        }
    }
}

#[derive(Default)]
struct ReadyQueue {
    order: VecDeque<u64>,
    queued: HashSet<u64>,
}

impl ReadyQueue {
    fn push(&mut self, id: u64) {
        if self.queued.insert(id) {
            self.order.push_back(id);
        }
    }

    fn pop(&mut self) -> Option<u64> {
        let id = self.order.pop_front()?;
        self.queued.remove(&id);
        Some(id)
    }

    fn clear(&mut self) {
        self.order.clear();
        self.queued.clear();
    }
}

struct TaskWaker {
    task_id: u64,
    ready: Arc<Mutex<ReadyQueue>>,
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.ready.lock().push(self.task_id);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.ready.lock().push(self.task_id);
    }
}

struct RootWaker(AtomicBool);

impl Wake for RootWaker {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

type BoxedTask = Pin<Box<dyn Future<Output = ()> + 'static>>;

struct FuzzContext {
    clock: FuzzClock,
    next_task_id: Cell<u64>,
    tasks: RefCell<HashMap<u64, BoxedTask>>,
    ready: Arc<Mutex<ReadyQueue>>,
}

impl FuzzContext {
    fn new() -> Self {
        Self {
            clock: FuzzClock::new(),
            next_task_id: Cell::new(0),
            tasks: RefCell::new(HashMap::new()),
            ready: Arc::new(Mutex::new(ReadyQueue::default())),
        }
    }

    fn spawn(&self, future: BoxedTask) {
        let id = self.next_task_id.get();
        self.next_task_id.set(id.wrapping_add(1));
        self.tasks.borrow_mut().insert(id, future);
        self.ready.lock().push(id);
    }

    fn pending_tasks(&self) -> usize {
        self.tasks.borrow().len()
    }

    fn run_until_stalled(&self) {
        for _ in 0..MAX_STALLED_POLLS {
            let Some(task_id) = self.ready.lock().pop() else {
                return;
            };
            let Some(mut task) = self.tasks.borrow_mut().remove(&task_id) else {
                continue;
            };
            let waker = Waker::from(Arc::new(TaskWaker {
                task_id,
                ready: Arc::clone(&self.ready),
            }));
            let mut cx = Context::from_waker(&waker);
            let outcome = task.as_mut().poll(&mut cx);
            if outcome.is_pending() {
                self.tasks.borrow_mut().insert(task_id, task);
            } else {
                drop(task);
            }
        }
        assert!(
            self.ready.lock().order.is_empty(),
            "happy_eyeballs fuzz runtime exceeded {MAX_STALLED_POLLS} spawned-task polls"
        );
    }

    fn drain_tasks(&self) {
        loop {
            let batch: Vec<BoxedTask> = {
                let mut tasks = self.tasks.borrow_mut();
                if tasks.is_empty() {
                    break;
                }
                tasks.drain().map(|(_, task)| task).collect()
            };
            self.ready.lock().clear();
            drop(batch);
        }
    }
}

thread_local! {
    static FUZZ_CTX: RefCell<Option<Rc<FuzzContext>>> = const { RefCell::new(None) };
}

fn current_ctx() -> Option<Rc<FuzzContext>> {
    FUZZ_CTX
        .try_with(|slot| slot.borrow().clone())
        .ok()
        .flatten()
}

struct FuzzRuntime;

impl FuzzRuntime {
    fn enter<T>(f: impl FnOnce(&Rc<FuzzContext>) -> T) -> T {
        struct RestoreGuard(Option<Rc<FuzzContext>>);
        impl Drop for RestoreGuard {
            fn drop(&mut self) {
                let _ = FUZZ_CTX.try_with(|slot| {
                    *slot.borrow_mut() = self.0.take();
                });
            }
        }

        struct DrainGuard(Rc<FuzzContext>);
        impl Drop for DrainGuard {
            fn drop(&mut self) {
                self.0.drain_tasks();
            }
        }

        let ctx = Rc::new(FuzzContext::new());
        let prev = FUZZ_CTX.with(|slot| slot.borrow_mut().replace(Rc::clone(&ctx)));
        let _restore = RestoreGuard(prev);
        let _drain = DrainGuard(Rc::clone(&ctx));
        f(&ctx)
    }

    fn now_mono() -> MonoTime {
        let ctx = current_ctx();
        assert!(
            ctx.is_some(),
            "FuzzRuntime::now_mono called outside FuzzRuntime::enter"
        );
        ctx.map_or(MonoTime::ZERO, |ctx| ctx.clock.now_mono())
    }
}

impl RuntimeCompletion for FuzzRuntime {
    type Mode = SendMode;
    type Sleep = FuzzSleep;

    fn now() -> Instant {
        let ctx = current_ctx();
        assert!(
            ctx.is_some(),
            "FuzzRuntime::now called outside FuzzRuntime::enter"
        );
        ctx.map_or_else(|| fuzz_timeline().origin(), |ctx| ctx.clock.now_instant())
    }

    fn system_time() -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        let ctx = current_ctx();
        assert!(
            ctx.is_some(),
            "FuzzRuntime::sleep called outside FuzzRuntime::enter"
        );
        ctx.map_or_else(FuzzClock::new, |ctx| ctx.clock.clone())
            .sleep(duration)
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        let ctx = current_ctx();
        assert!(
            ctx.is_some(),
            "FuzzRuntime::sleep_until called outside FuzzRuntime::enter"
        );
        ctx.map_or_else(FuzzClock::new, |ctx| ctx.clock.clone())
            .sleep_until(deadline)
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        let run = |ctx: &Rc<FuzzContext>| match drive_until_done_or_cancel(ctx, future, None) {
            DriveOutcome::Finished(output) => Ok(output),
            DriveOutcome::Cancelled | DriveOutcome::Stalled => Err(AioductError::Timeout),
        };
        if let Some(ctx) = current_ctx() {
            run(&ctx)
        } else {
            FuzzRuntime::enter(run)
        }
    }
}

impl RuntimePoll for FuzzRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        if let Some(ctx) = current_ctx() {
            ctx.spawn(Box::pin(future));
        }
    }
}

enum DriveOutcome<T> {
    Finished(T),
    Cancelled,
    Stalled,
}

fn drive_until_done_or_cancel<F: Future>(
    ctx: &Rc<FuzzContext>,
    future: F,
    cancel_after_ms: Option<u64>,
) -> DriveOutcome<F::Output> {
    let start = ctx.clock.now_mono();
    let cancel_at = cancel_after_ms.map(|ms| start.saturating_add(Duration::from_millis(ms)));
    let mut future = std::pin::pin!(future);
    let root_ready = Arc::new(RootWaker(AtomicBool::new(true)));
    let root_waker = Waker::from(Arc::clone(&root_ready));
    let mut cx = Context::from_waker(&root_waker);

    for _ in 0..MAX_DRIVE_STEPS {
        if root_ready.0.swap(false, Ordering::AcqRel)
            && let Poll::Ready(output) = future.as_mut().poll(&mut cx)
        {
            return DriveOutcome::Finished(output);
        }

        ctx.run_until_stalled();

        if root_ready.0.load(Ordering::Acquire) {
            continue;
        }

        if let Some(cancel_at) = cancel_at {
            match ctx.clock.next_deadline() {
                Some(deadline) if deadline < cancel_at => {
                    ctx.clock.advance_to(deadline);
                    continue;
                }
                _ => {
                    ctx.clock.advance_to(cancel_at);
                    return DriveOutcome::Cancelled;
                }
            }
        }

        if let Some(deadline) = ctx.clock.next_deadline() {
            ctx.clock.advance_to(deadline);
            continue;
        }

        return DriveOutcome::Stalled;
    }

    assert!(
        ctx.pending_tasks() == 0 && ctx.clock.pending_timers() == 0,
        "happy_eyeballs fuzz driver exceeded {MAX_DRIVE_STEPS} steps (possible busy-spin loop)"
    );
    DriveOutcome::Stalled
}

fn drain_spawned_tasks_to_completion(ctx: &Rc<FuzzContext>) {
    for _ in 0..MAX_DRIVE_STEPS {
        ctx.run_until_stalled();
        if ctx.pending_tasks() == 0 {
            return;
        }
        let Some(deadline) = ctx.clock.next_deadline() else {
            return;
        };
        ctx.clock.advance_to(deadline);
    }
}

// ── Public fuzz input specs ──────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
pub enum FuzzAddrSpec {
    V4 { octet: u8, port: u16 },
    V6 { host: u8, port: u16, flowinfo: u32 },
    V4MappedV6 { octet: u8, port: u16, flowinfo: u32 },
}

impl FuzzAddrSpec {
    fn into_socket_addr(self) -> SocketAddr {
        match self {
            Self::V4 { octet, port } => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet)), port)
            }
            Self::V6 {
                host,
                port,
                flowinfo,
            } => SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, u16::from(host)),
                port,
                flowinfo,
                0,
            )),
            Self::V4MappedV6 {
                octet,
                port,
                flowinfo,
            } => SocketAddr::V6(SocketAddrV6::new(
                Ipv4Addr::new(192, 0, 2, octet).to_ipv6_mapped(),
                port,
                flowinfo,
                0,
            )),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum FuzzAdmissionSpec {
    Ready { delay_ms: u16 },
    SkipMember { delay_ms: u16 },
    Reroute { delay_ms: u16 },
    IoError { delay_ms: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzAttemptOutcome {
    Connected,
    RetryableFailure,
    Fatal,
    SkipMember,
    Reroute,
    Hang,
}

#[derive(Clone, Copy, Debug)]
pub enum FuzzDialMode {
    Async {
        delay_ms: u16,
        outcome: FuzzAttemptOutcome,
        track_tcp: bool,
        use_fallback_clock: bool,
    },
    BreakImmediate,
    DropStartWithoutObserving {
        outcome: FuzzAttemptOutcome,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct FuzzCandidateSpec {
    pub addr: FuzzAddrSpec,
    pub generation: u64,
    pub admission: FuzzAdmissionSpec,
    pub dial: FuzzDialMode,
}

#[derive(Clone, Copy, Debug)]
pub enum FuzzParallelGate {
    Immediate,
    DelayMs(u16),
    Never,
}

#[derive(Clone, Copy, Debug)]
pub struct FuzzSupervisedCandidateSpec {
    pub addr: FuzzAddrSpec,
    pub reserve_delay_ms: u16,
    pub reserve_error: bool,
    pub connect_delay_ms: u16,
    pub connect_succeeds: bool,
    pub connect_hangs: bool,
    pub cleanup_delay_ms: u8,
}

// ── Part 1: RFC 8305 §4 interleaving oracle ──────────────────────────────

pub fn check_interleave(specs: &[FuzzAddrSpec]) {
    let addrs: Vec<SocketAddr> = specs
        .iter()
        .take(32)
        .map(|spec| spec.into_socket_addr())
        .collect();
    let out = interleave(&addrs);

    assert_eq!(out.len(), addrs.len(), "interleave must preserve length");

    let mut in_counts: HashMap<SocketAddr, usize> = HashMap::new();
    for &addr in &addrs {
        *in_counts.entry(addr).or_default() += 1;
    }
    let mut out_counts: HashMap<SocketAddr, usize> = HashMap::new();
    for &addr in &out {
        *out_counts.entry(addr).or_default() += 1;
    }
    assert_eq!(
        out_counts, in_counts,
        "interleave must be an exact permutation of its input"
    );

    for (spec, &addr) in specs.iter().take(32).zip(&addrs) {
        if matches!(spec, FuzzAddrSpec::V4MappedV6 { .. }) {
            assert!(
                !is_canonical_ipv6(addr),
                "IPv4-mapped IPv6 {addr} must be classified as canonical IPv4"
            );
        }
    }

    if let Some(&first) = addrs.first() {
        let lead_is_v6 = is_canonical_ipv6(first);
        assert_eq!(
            is_canonical_ipv6(out[0]),
            lead_is_v6,
            "interleave must preserve the leading canonical address family"
        );

        let in_v6: Vec<SocketAddr> = addrs
            .iter()
            .copied()
            .filter(|&a| is_canonical_ipv6(a))
            .collect();
        let out_v6: Vec<SocketAddr> = out
            .iter()
            .copied()
            .filter(|&a| is_canonical_ipv6(a))
            .collect();
        assert_eq!(
            out_v6, in_v6,
            "interleave must preserve relative order within canonical IPv6"
        );

        let in_v4: Vec<SocketAddr> = addrs
            .iter()
            .copied()
            .filter(|&a| !is_canonical_ipv6(a))
            .collect();
        let out_v4: Vec<SocketAddr> = out
            .iter()
            .copied()
            .filter(|&a| !is_canonical_ipv6(a))
            .collect();
        assert_eq!(
            out_v4, in_v4,
            "interleave must preserve relative order within canonical IPv4"
        );

        let pairs = in_v6.len().min(in_v4.len());
        for (idx, &addr) in out.iter().take(2 * pairs).enumerate() {
            let expected_v6 = if idx % 2 == 0 {
                lead_is_v6
            } else {
                !lead_is_v6
            };
            assert_eq!(
                is_canonical_ipv6(addr),
                expected_v6,
                "interleave must alternate canonical families while both remain (index {idx})"
            );
        }
        let surplus_is_v6 = in_v6.len() > in_v4.len();
        for (offset, &addr) in out.iter().skip(2 * pairs).enumerate() {
            assert_eq!(
                is_canonical_ipv6(addr),
                surplus_is_v6,
                "surplus tail must contain only the remaining family (index {})",
                2 * pairs + offset
            );
        }
    }

    assert_eq!(
        interleave(&out),
        out,
        "interleave must be idempotent on already-interleaved output"
    );
}

// ── Part 2: PendingTcp & AttemptStart unit-level invariants ──────────────

pub fn check_pending_tcp_and_attempt_start(
    delay_ms: u16,
    probe_offset_ms: u16,
    drop_before_ready: bool,
    use_unobserved: bool,
) {
    let delay = Duration::from_millis(u64::from(delay_ms.min(1_000)));
    let probe_offset = Duration::from_millis(u64::from(probe_offset_ms.min(1_500)));

    FuzzRuntime::enter(|ctx| {
        let clock = MonoClock::for_runtime::<FuzzRuntime>();
        let start_t0 = ctx.clock.now_mono();

        if use_unobserved {
            let mut start = AttemptStart::unobserved();
            assert!(!start.is_observed());
            assert!(start.track_tcp().is_none());
            assert!(start.fallback_clock().is_none());
            assert!(!start.is_observed());
            let fut = AttemptStart::observe_with(move || start, async move {
                if !delay.is_zero() {
                    FuzzRuntime::sleep(delay).await;
                }
                42u8
            });
            let outcome = drive_until_done_or_cancel(ctx, fut, None);
            assert!(
                matches!(outcome, DriveOutcome::Finished(42)),
                "unobserved observe_with must complete cleanly"
            );
            assert_eq!(ctx.clock.pending_timers(), 0);
            return;
        }

        let (mut start, mut next_rx) = AttemptStart::channel_for(clock);
        let pending_tcp = start.track_tcp();
        let fallback_rx = start.fallback_clock();
        assert!(pending_tcp.is_some());
        assert!(fallback_rx.is_some());
        let (Some(pending_tcp), Some(mut fallback_rx)) = (pending_tcp, fallback_rx) else {
            return;
        };
        assert!(start.is_observed());
        assert!(!pending_tcp.pending_at(start_t0));
        assert!(!pending_tcp.stalled_at(start_t0.saturating_add(HAPPY_EYEBALLS_DELAY)));

        let fut = AttemptStart::observe_with(move || start, async move {
            if !delay.is_zero() {
                FuzzRuntime::sleep(delay).await;
            }
            42u8
        });

        let cancel = if drop_before_ready && !delay.is_zero() {
            Some(u64::from(delay_ms.min(1_000)) / 2)
        } else {
            None
        };

        let outcome = drive_until_done_or_cancel(ctx, fut, cancel);
        let next_ts = next_rx.try_recv().ok().flatten();
        let fallback_ts = fallback_rx.try_recv().ok().flatten();

        assert_eq!(next_ts, Some(start_t0));
        assert_eq!(fallback_ts, Some(start_t0));

        if let Some(before_start) = start_t0.checked_sub(Duration::from_nanos(1)) {
            assert!(!pending_tcp.pending_at(before_start));
            assert!(!pending_tcp.stalled_at(before_start));
        }

        if delay.is_zero() {
            assert!(matches!(outcome, DriveOutcome::Finished(42)));
            assert!(
                !pending_tcp.pending_at(start_t0),
                "synchronously-ready attempt must not mark PendingTcp as pending"
            );
            assert!(!pending_tcp.stalled_at(start_t0.saturating_add(HAPPY_EYEBALLS_DELAY)));
        } else {
            let probe_at = start_t0.saturating_add(probe_offset);
            match outcome {
                DriveOutcome::Finished(42) => {
                    let end_at = start_t0.saturating_add(delay);
                    assert_eq!(ctx.clock.now_mono(), end_at);
                    assert!(pending_tcp.pending_at(start_t0));
                    assert!(!pending_tcp.pending_at(end_at));
                    assert!(!pending_tcp.stalled_at(end_at));
                    let expected_pending = probe_at >= start_t0 && probe_at < end_at;
                    assert_eq!(pending_tcp.pending_at(probe_at), expected_pending);
                    let expected_stalled = expected_pending
                        && probe_at.saturating_duration_since(start_t0) >= HAPPY_EYEBALLS_DELAY;
                    assert_eq!(pending_tcp.stalled_at(probe_at), expected_stalled);
                }
                DriveOutcome::Cancelled => {
                    assert!(pending_tcp.pending_at(start_t0));
                    assert!(pending_tcp.pending_at(probe_at));
                    assert_eq!(
                        pending_tcp.stalled_at(probe_at),
                        probe_at.saturating_duration_since(start_t0) >= HAPPY_EYEBALLS_DELAY
                    );
                }
                DriveOutcome::Finished(other) => {
                    assert_eq!(other, 42, "unexpected observe_with return value");
                }
                DriveOutcome::Stalled => {
                    assert!(
                        !matches!(outcome, DriveOutcome::Stalled),
                        "observe_with stalled unexpectedly"
                    );
                }
            }
        }

        assert_eq!(ctx.clock.pending_timers(), 0);
    });
}

// ── Part 3: Direct `race_candidates` virtual-clock harness ───────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FuzzMember {
    addr: SocketAddr,
    spec_idx: usize,
    generation: u64,
}

impl From<FuzzMember> for SocketAddr {
    fn from(value: FuzzMember) -> Self {
        value.addr
    }
}

struct SlotToken {
    live_slots: Rc<Cell<usize>>,
}

impl SlotToken {
    fn new(live_slots: Rc<Cell<usize>>) -> Self {
        live_slots.set(live_slots.get() + 1);
        Self { live_slots }
    }
}

impl Drop for SlotToken {
    fn drop(&mut self) {
        self.live_slots.set(self.live_slots.get().saturating_sub(1));
    }
}

struct AttemptRecord {
    race_index: usize,
    member: FuzzMember,
    admitted_at: MonoTime,
    observed_start_at: Option<MonoTime>,
    completed_at: Option<MonoTime>,
    returned_pending_first_poll: bool,
    disposed: bool,
    pending_tcp: Option<PendingTcp>,
    fallback_rx: Option<oneshot::Receiver<MonoTime>>,
}

#[derive(Default)]
struct RaceTrace {
    admissions: Vec<(FuzzMember, MonoTime)>,
    attempts: Vec<AttemptRecord>,
    active_handles: usize,
    last_retryable: Option<AioductError>,
    fatal_or_admit_error: Option<AioductError>,
    saw_reroute: bool,
}

struct TrackedHandle {
    trace: Rc<RefCell<RaceTrace>>,
    record_idx: usize,
    member: FuzzMember,
    race_index: usize,
    _slot: SlotToken,
    armed: bool,
}

impl TrackedHandle {
    fn new(
        trace: Rc<RefCell<RaceTrace>>,
        record_idx: usize,
        member: FuzzMember,
        race_index: usize,
        slot: SlotToken,
    ) -> Self {
        trace.borrow_mut().active_handles += 1;
        Self {
            trace,
            record_idx,
            member,
            race_index,
            _slot: slot,
            armed: true,
        }
    }
}

impl Drop for TrackedHandle {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            let mut trace = self.trace.borrow_mut();
            trace.active_handles = trace.active_handles.saturating_sub(1);
            if let Some(rec) = trace.attempts.get_mut(self.record_idx) {
                rec.disposed = true;
            }
        }
    }
}

pub fn run_race_candidates_scenario(
    specs: &[FuzzCandidateSpec],
    parallel_gate: FuzzParallelGate,
    cancel_after_ms: Option<u16>,
) {
    let specs: Vec<FuzzCandidateSpec> = specs.iter().copied().take(8).collect();
    let members: Vec<FuzzMember> = specs
        .iter()
        .enumerate()
        .map(|(spec_idx, spec)| FuzzMember {
            addr: spec.addr.into_socket_addr(),
            spec_idx,
            generation: spec.generation,
        })
        .collect();
    let expected_order = interleave(&members);

    FuzzRuntime::enter(|ctx| {
        let clock = MonoClock::for_runtime::<FuzzRuntime>();
        let t0 = ctx.clock.now_mono();
        let live_slots = Rc::new(Cell::new(0usize));
        let trace = Rc::new(RefCell::new(RaceTrace::default()));

        let allow_parallel_first_poll = Rc::new(Cell::new(None::<MonoTime>));
        let allow_parallel_first_poll_inner = Rc::clone(&allow_parallel_first_poll);
        let allow_clock = ctx.clock.clone();
        let allow_parallel = async move {
            if allow_parallel_first_poll_inner.get().is_none() {
                allow_parallel_first_poll_inner.set(Some(FuzzRuntime::now_mono()));
            }
            match parallel_gate {
                FuzzParallelGate::Immediate => {}
                FuzzParallelGate::DelayMs(ms) => {
                    let d = Duration::from_millis(u64::from(ms.min(800)));
                    if !d.is_zero() {
                        allow_clock.sleep_until_mono(t0.saturating_add(d)).await;
                    }
                }
                FuzzParallelGate::Never => pending::<()>().await,
            }
        };

        // Seed with a stale sentinel to verify entry clearing on every run.
        let mut last_failure = Some(AioductError::Io(IoError::new(
            io::ErrorKind::ConnectionReset,
            "stale sentinel",
        )));
        let specs_ref = &specs;
        let live_slots_reserve = Rc::clone(&live_slots);
        let trace_reserve = Rc::clone(&trace);
        let trace_dial = Rc::clone(&trace);

        let race_fut = race_candidates::<FuzzRuntime, FuzzMember, SlotToken, TrackedHandle, _, _>(
            clock,
            &members,
            &mut last_failure,
            allow_parallel,
            move |member| {
                let admission_spec = specs_ref[member.spec_idx].admission;
                let live_slots = Rc::clone(&live_slots_reserve);
                let trace = Rc::clone(&trace_reserve);
                async move {
                    let delay_ms = match admission_spec {
                        FuzzAdmissionSpec::Ready { delay_ms }
                        | FuzzAdmissionSpec::SkipMember { delay_ms }
                        | FuzzAdmissionSpec::Reroute { delay_ms }
                        | FuzzAdmissionSpec::IoError { delay_ms } => delay_ms.min(600),
                    };
                    trace
                        .borrow_mut()
                        .admissions
                        .push((member, FuzzRuntime::now_mono()));
                    if delay_ms > 0 {
                        FuzzRuntime::sleep(Duration::from_millis(u64::from(delay_ms))).await;
                    }
                    match admission_spec {
                        FuzzAdmissionSpec::Ready { .. } => {
                            Ok(Admission::Ready(SlotToken::new(live_slots)))
                        }
                        FuzzAdmissionSpec::SkipMember { .. } => Ok(Admission::SkipMember),
                        FuzzAdmissionSpec::Reroute { .. } => {
                            trace.borrow_mut().saw_reroute = true;
                            Ok(Admission::Reroute)
                        }
                        FuzzAdmissionSpec::IoError { .. } => {
                            let err = io::Error::new(
                                io::ErrorKind::WouldBlock,
                                format!("fuzz admission io error {}", member.spec_idx),
                            );
                            trace.borrow_mut().fatal_or_admit_error =
                                Some(AioductError::Io(IoError::from(&err)));
                            Err(err)
                        }
                    }
                }
            },
            move |slot, member, race_index, mut started| {
                let dial_mode = specs_ref[member.spec_idx].dial;
                let admitted_at = FuzzRuntime::now_mono();
                let record_idx = {
                    let mut guard = trace_dial.borrow_mut();
                    let idx = guard.attempts.len();
                    guard.attempts.push(AttemptRecord {
                        race_index,
                        member,
                        admitted_at,
                        observed_start_at: None,
                        completed_at: None,
                        returned_pending_first_poll: false,
                        disposed: false,
                        pending_tcp: None,
                        fallback_rx: None,
                    });
                    idx
                };
                let handle = TrackedHandle::new(
                    Rc::clone(&trace_dial),
                    record_idx,
                    member,
                    race_index,
                    slot,
                );
                let trace_inner = Rc::clone(&trace_dial);

                match dial_mode {
                    FuzzDialMode::BreakImmediate => {
                        trace_inner.borrow_mut().attempts[record_idx].completed_at =
                            Some(admitted_at);
                        ControlFlow::Break(handle)
                    }
                    FuzzDialMode::DropStartWithoutObserving { outcome } => {
                        drop(started);
                        ControlFlow::Continue(Box::pin(async move {
                            let now = FuzzRuntime::now_mono();
                            trace_inner.borrow_mut().attempts[record_idx].completed_at = Some(now);
                            outcome_to_attempt(outcome, handle, race_index, &trace_inner)
                        })
                            as Pin<Box<dyn Future<Output = Attempt<TrackedHandle>>>>)
                    }
                    FuzzDialMode::Async {
                        delay_ms,
                        outcome,
                        track_tcp,
                        use_fallback_clock,
                    } => {
                        if track_tcp {
                            let pending_tcp = started.track_tcp();
                            assert!(pending_tcp.is_some());
                            trace_inner.borrow_mut().attempts[record_idx].pending_tcp = pending_tcp;
                        }
                        if use_fallback_clock {
                            let rx = started.fallback_clock();
                            assert!(rx.is_some());
                            trace_inner.borrow_mut().attempts[record_idx].fallback_rx = rx;
                        }
                        let delay_ms = delay_ms.min(800);
                        let will_be_pending =
                            matches!(outcome, FuzzAttemptOutcome::Hang) || delay_ms > 0;
                        ControlFlow::Continue(Box::pin(async move {
                            AttemptStart::observe_with(move || started, async move {
                                {
                                    let mut guard = trace_inner.borrow_mut();
                                    let rec = &mut guard.attempts[record_idx];
                                    rec.observed_start_at = Some(FuzzRuntime::now_mono());
                                    rec.returned_pending_first_poll = will_be_pending;
                                }
                                if matches!(outcome, FuzzAttemptOutcome::Hang) {
                                    let _keep = handle;
                                    pending::<Attempt<TrackedHandle>>().await
                                } else {
                                    if delay_ms > 0 {
                                        FuzzRuntime::sleep(Duration::from_millis(u64::from(
                                            delay_ms,
                                        )))
                                        .await;
                                    }
                                    trace_inner.borrow_mut().attempts[record_idx].completed_at =
                                        Some(FuzzRuntime::now_mono());
                                    outcome_to_attempt(outcome, handle, race_index, &trace_inner)
                                }
                            })
                            .await
                        })
                            as Pin<Box<dyn Future<Output = Attempt<TrackedHandle>>>>)
                    }
                }
            },
        );

        let cancel = cancel_after_ms.map(|ms| u64::from(ms.min(1_200)));
        let drive = drive_until_done_or_cancel(ctx, race_fut, cancel);

        // Check winner before dropping it so we can assert live-winner vs disposed-losers.
        let mut winner_record_idx = None;
        let mut finished_ok_none = false;
        let mut finished_err: Option<AioductError> = None;
        match drive {
            DriveOutcome::Finished(Ok(Some((winner, winner_member, winner_index)))) => {
                assert_eq!(winner.member, winner_member);
                assert_eq!(winner.race_index, winner_index);
                assert_eq!(
                    expected_order.get(winner_index).copied(),
                    Some(winner_member),
                    "winner identity and race_index must match interleaved candidate list"
                );
                winner_record_idx = Some(winner.record_idx);
                {
                    let guard = trace.borrow();
                    assert_eq!(
                        guard.active_handles, 1,
                        "only the winning handle may remain live once race_candidates returns"
                    );
                    for (idx, rec) in guard.attempts.iter().enumerate() {
                        if idx != winner.record_idx {
                            assert!(
                                rec.disposed,
                                "losing attempt {idx} must be disposed before returning winner"
                            );
                        }
                    }
                }
                drop(winner);
            }
            DriveOutcome::Finished(Ok(None)) => {
                assert!(
                    !members.is_empty(),
                    "empty address list must return Err(AddrNotAvailable), not Ok(None)"
                );
                finished_ok_none = true;
            }
            DriveOutcome::Finished(Err(error)) => {
                if members.is_empty() {
                    assert!(
                        matches!(
                            error,
                            AioductError::Io(ref io_err)
                                if io_err.kind() == io::ErrorKind::AddrNotAvailable
                        ),
                        "empty address list must return AddrNotAvailable, got {error:?}"
                    );
                }
                finished_err = Some(error);
            }
            DriveOutcome::Cancelled => {}
            DriveOutcome::Stalled => {
                let any_can_hang = specs.iter().any(|s| {
                    matches!(
                        s.dial,
                        FuzzDialMode::Async {
                            outcome: FuzzAttemptOutcome::Hang,
                            ..
                        }
                    )
                });
                assert!(
                    any_can_hang,
                    "race_candidates stalled even though all candidates had finite outcomes"
                );
            }
        }

        // Drop-cleanup invariants (zero leaks on finish, error, stall, or cancellation).
        let guard = trace.borrow();
        assert_eq!(
            guard.active_handles, 0,
            "all attempt and winner handles must be disposed after drop"
        );
        assert_eq!(
            live_slots.get(),
            0,
            "all admission slots must be released after drop"
        );
        assert_eq!(
            ctx.clock.pending_timers(),
            0,
            "all virtual timers must be deregistered after drop"
        );
        for (idx, rec) in guard.attempts.iter().enumerate() {
            assert!(rec.disposed, "attempt {idx} handle was leaked");
            assert_eq!(
                expected_order.get(rec.race_index).copied(),
                Some(rec.member),
                "attempt {idx} member identity must match interleaved order"
            );
        }

        // Admission order must be an exact prefix of `interleave(&members)`.
        assert!(guard.admissions.len() <= expected_order.len());
        for (pos, &(admitted_member, _)) in guard.admissions.iter().enumerate() {
            assert_eq!(
                admitted_member, expected_order[pos],
                "admission order deviated from RFC 8305 interleave at index {pos}"
            );
        }

        // First attempt starts immediately at t = 0 when admission is Ready with 0ms delay.
        if let Some(first_member) = expected_order.first()
            && matches!(
                specs[first_member.spec_idx].admission,
                FuzzAdmissionSpec::Ready { delay_ms: 0 }
            )
            && let Some(first_rec) = guard.attempts.first()
            && first_rec.race_index == 0
        {
            assert_eq!(
                first_rec.admitted_at, t0,
                "first attempt with immediate admission must be admitted at t = 0"
            );
            if let Some(obs_start) = first_rec.observed_start_at {
                assert_eq!(
                    obs_start, t0,
                    "first attempt must start immediately at t = 0"
                );
            }
        }

        // Verify `Ok(None)` only occurs on an explicit reroute or all-skipped exhaustion.
        if finished_ok_none {
            assert!(
                guard.saw_reroute
                    || (guard.last_retryable.is_none()
                        && guard.admissions.len() == expected_order.len()),
                "Ok(None) returned without Reroute or all-skipped exhaustion"
            );
        }

        // Verify `allow_parallel` laziness invariant.
        if members.len() <= 1 {
            assert!(
                allow_parallel_first_poll.get().is_none(),
                "allow_parallel must never be polled when addrs.len() <= 1"
            );
        } else if let Some(polled_at) = allow_parallel_first_poll.get() {
            let first = guard.attempts.iter().find(|r| r.race_index == 0);
            assert!(
                first.is_some(),
                "allow_parallel polled before candidate 0 started"
            );
            if let Some(first) = first {
                assert!(
                    first.completed_at.is_none_or(|done| done > polled_at),
                    "allow_parallel polled after candidate 0 already completed"
                );
                if let Some(start0) = first.observed_start_at {
                    assert!(
                        polled_at.saturating_duration_since(start0) >= HAPPY_EYEBALLS_DELAY,
                        "allow_parallel polled {:?} (< 250ms) after candidate 0 start",
                        polled_at.saturating_duration_since(start0)
                    );
                }
            }
        }

        // RFC 8305 §5 timing invariants across all admissions following any observed start.
        if members.len() >= 2 {
            for (adm_idx, &(_, reserve_started_at)) in guard.admissions.iter().enumerate() {
                let Some(prev) = guard
                    .attempts
                    .iter()
                    .rev()
                    .find(|r| r.race_index < adm_idx && r.observed_start_at.is_some())
                else {
                    continue;
                };
                if let Some(prev_start) = prev.observed_start_at {
                    let reserve_gap = reserve_started_at.saturating_duration_since(prev_start);
                    assert!(
                        reserve_gap >= MIN_ATTEMPT_DELAY,
                        "RFC 8305 §5 violation: candidate {} reserve started {:?} (< 10ms) after attempt {}",
                        adm_idx,
                        reserve_gap,
                        prev.race_index
                    );
                    if let Some(curr) = guard.attempts.iter().find(|r| r.race_index == adm_idx)
                        && let Some(curr_start) = curr.observed_start_at
                    {
                        let gap = curr_start.saturating_duration_since(prev_start);
                        assert!(
                            gap >= MIN_ATTEMPT_DELAY,
                            "RFC 8305 §5 violation: attempt {} started {:?} (< 10ms) after attempt {}",
                            curr.race_index,
                            gap,
                            prev.race_index
                        );
                    }

                    // If no unobserved attempt intervened between `prev` and `adm_idx`, and
                    // `prev` was still pending when `adm_idx`'s reserve started, `adm_idx`
                    // MUST have respected the 250ms HAPPY_EYEBALLS_DELAY.
                    let no_intervening_attempt = !guard
                        .attempts
                        .iter()
                        .any(|mid| mid.race_index > prev.race_index && mid.race_index < adm_idx);
                    let prev_still_pending = prev.returned_pending_first_poll
                        && prev
                            .completed_at
                            .is_none_or(|done| done > reserve_started_at);
                    if no_intervening_attempt && prev_still_pending {
                        assert!(
                            reserve_gap >= HAPPY_EYEBALLS_DELAY,
                            "RFC 8305 §5 violation: candidate {} reserve started {:?} (< 250ms) while prior attempt {} was pending",
                            adm_idx,
                            reserve_gap,
                            prev.race_index
                        );
                    }
                }
            }

            // Parallel-gate invariant for candidate 1's reserve while attempt 0 is still pending.
            if let (Some(first), Some(&(_, second_reserve_at))) = (
                guard.attempts.iter().find(|r| r.race_index == 0),
                guard.admissions.get(1),
            ) && first.returned_pending_first_poll
                && first
                    .completed_at
                    .is_none_or(|done| done > second_reserve_at)
            {
                match parallel_gate {
                    FuzzParallelGate::Immediate => {}
                    FuzzParallelGate::DelayMs(ms) => {
                        let min_time =
                            t0.saturating_add(Duration::from_millis(u64::from(ms.min(800))));
                        assert!(
                            second_reserve_at >= min_time,
                            "candidate 1 reserve started before allow_parallel gate opened"
                        );
                    }
                    FuzzParallelGate::Never => {
                        assert!(
                            !first.returned_pending_first_poll,
                            "candidate 1 reserve must not start while attempt 0 is pending and allow_parallel never resolves"
                        );
                    }
                }
            }
        }

        // Verify the `failure` out-slot contract across all exit paths.
        match finished_err {
            Some(error) if members.is_empty() => {
                assert!(
                    last_failure.is_none(),
                    "empty-address failure must clear out-slot failure, got {last_failure:?}"
                );
                let _ = error;
            }
            Some(error) => {
                if let Some(expected_abort) = &guard.fatal_or_admit_error {
                    assert_eq!(
                        &error, expected_abort,
                        "fatal or admission failure must be returned directly"
                    );
                    assert_eq!(
                        last_failure, guard.last_retryable,
                        "fatal or admission failure must preserve prior retryable failure in out-slot"
                    );
                } else {
                    assert_eq!(
                        Some(error),
                        guard.last_retryable,
                        "exhaustion must return the last retryable failure directly"
                    );
                    assert!(
                        last_failure.is_none(),
                        "exhaustion must consume out-slot failure, got {last_failure:?}"
                    );
                }
            }
            None => {
                assert_eq!(
                    last_failure, guard.last_retryable,
                    "win, reroute, stall, or mid-flight cancellation must preserve last retryable failure"
                );
            }
        }

        drop(guard);

        // PendingTcp and fallback_clock consistency on recorded attempts.
        let mut guard = trace.borrow_mut();
        for (idx, rec) in guard.attempts.iter_mut().enumerate() {
            if let Some(obs_start) = rec.observed_start_at {
                if let Some(rx) = rec.fallback_rx.as_mut() {
                    assert_eq!(
                        rx.try_recv().ok().flatten(),
                        Some(obs_start),
                        "fallback_clock for attempt {idx} must record observed start time"
                    );
                }
                if let Some(pending_tcp) = &rec.pending_tcp {
                    if rec.returned_pending_first_poll {
                        assert!(
                            pending_tcp.pending_at(obs_start),
                            "pending attempt {idx} must report PendingTcp::pending_at(start) == true"
                        );
                        if let Some(done) = rec.completed_at {
                            assert!(
                                !pending_tcp.pending_at(done),
                                "completed attempt {idx} must not be pending at completion"
                            );
                            assert!(!pending_tcp.stalled_at(done));
                            if done.saturating_duration_since(obs_start) > HAPPY_EYEBALLS_DELAY {
                                assert!(!pending_tcp.stalled_at(obs_start.saturating_add(
                                    HAPPY_EYEBALLS_DELAY.saturating_sub(Duration::from_nanos(1))
                                )));
                                assert!(
                                    pending_tcp
                                        .stalled_at(obs_start.saturating_add(HAPPY_EYEBALLS_DELAY))
                                );
                            }
                        }
                    } else {
                        assert!(
                            !pending_tcp.pending_at(obs_start),
                            "synchronously-completed attempt {idx} must not set PendingTcp"
                        );
                    }
                }
            }
            if winner_record_idx == Some(idx) {
                assert!(rec.completed_at.is_some());
            }
        }

        // Drop trace borrow before leaving closure.
        drop(guard);
    });
}

fn outcome_to_attempt(
    outcome: FuzzAttemptOutcome,
    handle: TrackedHandle,
    race_index: usize,
    trace: &RefCell<RaceTrace>,
) -> Attempt<TrackedHandle> {
    match outcome {
        FuzzAttemptOutcome::Connected => Attempt::Connected(handle),
        FuzzAttemptOutcome::RetryableFailure => {
            drop(handle);
            let err = AioductError::Io(IoError::new(
                io::ErrorKind::ConnectionRefused,
                format!("fuzz retryable {race_index}"),
            ));
            trace.borrow_mut().last_retryable = Some(err.clone());
            Attempt::RetryableFailure(err)
        }
        FuzzAttemptOutcome::Fatal => {
            drop(handle);
            let err = AioductError::Io(IoError::new(
                io::ErrorKind::PermissionDenied,
                format!("fuzz fatal {race_index}"),
            ));
            trace.borrow_mut().fatal_or_admit_error = Some(err.clone());
            Attempt::Fatal(err)
        }
        FuzzAttemptOutcome::SkipMember => Attempt::SkipMember,
        FuzzAttemptOutcome::Reroute => {
            drop(handle);
            trace.borrow_mut().saw_reroute = true;
            Attempt::Reroute
        }
        FuzzAttemptOutcome::Hang => {
            drop(handle);
            let err = AioductError::Timeout;
            trace.borrow_mut().last_retryable = Some(err.clone());
            Attempt::RetryableFailure(err)
        }
    }
}

// ── Part 4: Supervised `race` / `race_while` + `DialTicket` disposal ─────

struct SupervisedStream {
    addr: SocketAddr,
    live_streams: Arc<AtomicUsize>,
    lifetime: Option<TransportLifetime>,
}

impl SupervisedStream {
    fn new(addr: SocketAddr, live_streams: Arc<AtomicUsize>, lifetime: TransportLifetime) -> Self {
        live_streams.fetch_add(1, Ordering::AcqRel);
        Self {
            addr,
            live_streams,
            lifetime: Some(lifetime),
        }
    }
}

impl Drop for SupervisedStream {
    fn drop(&mut self) {
        self.live_streams.fetch_sub(1, Ordering::AcqRel);
        if let Some(lifetime) = self.lifetime.take() {
            lifetime.finish(Ok(()));
        }
    }
}

impl hyper::rt::Read for SupervisedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl hyper::rt::Write for SupervisedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl SocketConfig for SupervisedStream {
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
struct FuzzSupervisedConnector {
    specs: Arc<[FuzzSupervisedCandidateSpec]>,
    next_dial_idx: Arc<AtomicUsize>,
    live_streams: Arc<AtomicUsize>,
}

impl ConnectorSend for FuzzSupervisedConnector {
    type Stream = SupervisedStream;

    fn connect(
        &self,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let specs = Arc::clone(&self.specs);
        let idx = self.next_dial_idx.fetch_add(1, Ordering::AcqRel);
        let live_streams = Arc::clone(&self.live_streams);
        async move {
            let spec = specs.get(idx).copied().or_else(|| specs.last().copied());
            let Some(spec) = spec else {
                lifetime.finish(Ok(()));
                return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
            };
            let delay = Duration::from_millis(u64::from(spec.connect_delay_ms.min(600)));
            let cleanup = Duration::from_millis(u64::from(spec.cleanup_delay_ms.min(5)));

            let dial_outcome = if spec.connect_hangs {
                race_deadline(pending::<()>(), lifetime.close_requested()).await
            } else if delay.is_zero() {
                Some(())
            } else {
                race_deadline(FuzzRuntime::sleep(delay), lifetime.close_requested()).await
            };

            match dial_outcome {
                Some(()) if spec.connect_succeeds => {
                    Ok(SupervisedStream::new(addr, live_streams, lifetime))
                }
                Some(()) => {
                    lifetime.finish(Ok(()));
                    Err(io::Error::from(io::ErrorKind::ConnectionRefused))
                }
                None => {
                    if !cleanup.is_zero() {
                        FuzzRuntime::sleep(cleanup).await;
                    }
                    lifetime.finish(Ok(()));
                    Err(io::Error::from(io::ErrorKind::Interrupted))
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObsEvent {
    Started(u32, SocketAddr),
    Succeeded(u32),
    Failed(u32),
    Cancelled(u32),
    Selected(u32, SocketAddr),
}

#[derive(Default)]
struct FuzzObserver {
    events: Mutex<Vec<ObsEvent>>,
}

impl ConnectAttemptObserver for FuzzObserver {
    fn connect_attempt_started(&self, attempt: ConnectAttempt) {
        self.events
            .lock()
            .push(ObsEvent::Started(attempt.sequence, attempt.remote_addr));
    }

    fn connect_attempt_succeeded(&self, attempt: ConnectAttempt) {
        self.events
            .lock()
            .push(ObsEvent::Succeeded(attempt.sequence));
    }

    fn connect_attempt_selected(&self, attempt: ConnectAttempt) {
        self.events
            .lock()
            .push(ObsEvent::Selected(attempt.sequence, attempt.remote_addr));
    }

    fn connect_attempt_failed(&self, attempt: ConnectAttempt, _error: &AioductError) {
        self.events.lock().push(ObsEvent::Failed(attempt.sequence));
    }

    fn connect_attempt_cancelled(&self, attempt: ConnectAttempt) {
        self.events
            .lock()
            .push(ObsEvent::Cancelled(attempt.sequence));
    }
}

pub fn run_race_supervised_scenario(
    specs: &[FuzzSupervisedCandidateSpec],
    withdraw_after_checks: Option<u8>,
    cancel_after_ms: Option<u16>,
) {
    let specs: Vec<FuzzSupervisedCandidateSpec> = specs.iter().copied().take(6).collect();
    let addrs: Vec<SocketAddr> = specs
        .iter()
        .map(|spec| spec.addr.into_socket_addr())
        .collect();
    let expected_order = interleave(&addrs);

    // Align per-dial specs with interleaved order so each candidate carries its own spec.
    let mut by_addr: Vec<(SocketAddr, FuzzSupervisedCandidateSpec)> = specs
        .iter()
        .map(|&spec| (spec.addr.into_socket_addr(), spec))
        .collect();
    let mut ordered_specs = Vec::with_capacity(expected_order.len());
    for &addr in &expected_order {
        if let Some(pos) = by_addr.iter().position(|(a, _)| *a == addr) {
            ordered_specs.push(by_addr.remove(pos).1);
        }
    }
    let ordered_specs: Arc<[FuzzSupervisedCandidateSpec]> = Arc::from(ordered_specs);

    FuzzRuntime::enter(|ctx| {
        let live_streams = Arc::new(AtomicUsize::new(0));
        let connector = FuzzSupervisedConnector {
            specs: Arc::clone(&ordered_specs),
            next_dial_idx: Arc::new(AtomicUsize::new(0)),
            live_streams: Arc::clone(&live_streams),
        };
        let observer = FuzzObserver::default();
        let reserve_idx = Cell::new(0usize);
        let receipts: RefCell<Vec<DisposalReceipt>> = RefCell::new(Vec::new());
        let route_checks = Cell::new(0u8);

        let reserve_specs = Arc::clone(&ordered_specs);
        let reserve_fn = || {
            let idx = reserve_idx.get();
            reserve_idx.set(idx + 1);
            let spec = reserve_specs.get(idx).copied();
            let receipts_ref = &receipts;
            async move {
                let Some(spec) = spec else {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                };
                let delay_ms = spec.reserve_delay_ms.min(400);
                if delay_ms > 0 {
                    FuzzRuntime::sleep(Duration::from_millis(u64::from(delay_ms))).await;
                }
                if spec.reserve_error {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let (ticket, receipt) = DialTicket::new();
                receipts_ref.borrow_mut().push(receipt);
                Ok(ticket)
            }
        };

        let connector_ref = &connector;
        let connect_fn = move |ticket: DialTicket, addr: SocketAddr, started: AttemptStart| {
            let ticket = ticket.with_start(started);
            async move {
                connect_send::<FuzzRuntime, FuzzSupervisedConnector>(
                    connector_ref,
                    addr,
                    None,
                    ticket,
                )
                .await
                .map_err(AioductError::from)
            }
        };

        let cancel = cancel_after_ms.map(|ms| u64::from(ms.min(1_200)));

        let outcome: DriveOutcome<Result<Option<(SupervisedStream, SocketAddr)>, AioductError>> =
            if let Some(limit) = withdraw_after_checks {
                let fut = race_while::<FuzzRuntime, _, _, _, _>(
                    &addrs,
                    TransportKind::Tcp,
                    Some(&observer),
                    reserve_fn,
                    || {
                        let count = route_checks.get();
                        route_checks.set(count.saturating_add(1));
                        count < limit
                    },
                    connect_fn,
                );
                drive_until_done_or_cancel(ctx, fut, cancel)
            } else {
                let fut = race::<FuzzRuntime, _, _, _, _>(
                    &addrs,
                    TransportKind::Tcp,
                    Some(&observer),
                    reserve_fn,
                    connect_fn,
                );
                match drive_until_done_or_cancel(ctx, fut, cancel) {
                    DriveOutcome::Finished(res) => DriveOutcome::Finished(res.map(Some)),
                    DriveOutcome::Cancelled => DriveOutcome::Cancelled,
                    DriveOutcome::Stalled => DriveOutcome::Stalled,
                }
            };

        let mut winner_addr = None;
        match outcome {
            DriveOutcome::Finished(Ok(Some((winner, addr)))) => {
                assert_eq!(winner.addr, addr);
                winner_addr = Some(addr);
                // Drain losing tasks while winner is still held.
                drain_spawned_tasks_to_completion(ctx);
                assert_eq!(
                    ctx.pending_tasks(),
                    0,
                    "all supervised dial tasks must exit after race completes"
                );
                assert_eq!(
                    live_streams.load(Ordering::Acquire),
                    1,
                    "only the winning stream may remain alive after losing tasks drain"
                );
                drop(winner);
            }
            DriveOutcome::Finished(Ok(None))
            | DriveOutcome::Finished(Err(_))
            | DriveOutcome::Cancelled => {
                drain_spawned_tasks_to_completion(ctx);
            }
            DriveOutcome::Stalled => {
                let any_hangs = ordered_specs.iter().any(|s| s.connect_hangs);
                assert!(
                    any_hangs,
                    "supervised race stalled even though no candidate hung"
                );
                drain_spawned_tasks_to_completion(ctx);
            }
        }

        assert_eq!(
            ctx.pending_tasks(),
            0,
            "leaked supervised dial tasks after race teardown"
        );
        assert_eq!(
            ctx.clock.pending_timers(),
            0,
            "leaked virtual timers after supervised race teardown"
        );
        assert_eq!(
            live_streams.load(Ordering::Acquire),
            0,
            "leaked supervised streams after teardown"
        );

        // Every issued DialTicket must have confirmed disposal (`Ok(())`).
        let mut cx = Context::from_waker(Waker::noop());
        for (idx, receipt) in receipts.into_inner().into_iter().enumerate() {
            let mut disposed = std::pin::pin!(receipt.disposed());
            let poll = disposed.as_mut().poll(&mut cx);
            assert!(
                matches!(poll, Poll::Ready(Ok(()))),
                "DialTicket #{idx} did not complete clean disposal: {poll:?}"
            );
        }

        // Observer lifecycle invariants.
        let events = observer.events.lock().clone();
        let mut started_seqs: HashMap<u32, SocketAddr> = HashMap::new();
        let mut terminal_counts: HashMap<u32, usize> = HashMap::new();
        let mut succeeded_seqs: HashSet<u32> = HashSet::new();
        let mut selected_events: Vec<(u32, SocketAddr)> = Vec::new();

        for event in &events {
            match *event {
                ObsEvent::Started(seq, addr) => {
                    let prev = started_seqs.insert(seq, addr);
                    assert!(prev.is_none(), "duplicate started event for seq {seq}");
                    assert_eq!(
                        expected_order.get(seq as usize).copied(),
                        Some(addr),
                        "observer started addr mismatch for seq {seq}"
                    );
                }
                ObsEvent::Succeeded(seq) => {
                    assert!(started_seqs.contains_key(&seq));
                    succeeded_seqs.insert(seq);
                    *terminal_counts.entry(seq).or_default() += 1;
                }
                ObsEvent::Failed(seq) | ObsEvent::Cancelled(seq) => {
                    assert!(started_seqs.contains_key(&seq));
                    *terminal_counts.entry(seq).or_default() += 1;
                }
                ObsEvent::Selected(seq, addr) => {
                    selected_events.push((seq, addr));
                }
            }
        }

        for &seq in started_seqs.keys() {
            assert_eq!(
                terminal_counts.get(&seq).copied().unwrap_or(0),
                1,
                "started attempt seq {seq} must have exactly one terminal event"
            );
        }

        if let Some(win_addr) = winner_addr {
            assert_eq!(
                selected_events.len(),
                1,
                "winning race must emit exactly one selected event"
            );
            let (sel_seq, sel_addr) = selected_events[0];
            assert_eq!(sel_addr, win_addr);
            assert!(succeeded_seqs.contains(&sel_seq));
            assert_eq!(
                events.last().copied(),
                Some(ObsEvent::Selected(sel_seq, sel_addr)),
                "selected event must be emitted last after releasing losers"
            );
        } else {
            assert!(
                selected_events.is_empty(),
                "non-winning race must not emit any selected event"
            );
        }
    });
}

// ── Part 5: Direct synchronous `HappyEyeballsMachine` oracle ─────────────────

#[derive(Clone, Copy, Debug)]
pub enum FuzzMachineAdmission {
    Ready,
    SkipMember,
    Reroute,
    IoError,
}

#[derive(Clone, Copy, Debug)]
pub enum FuzzMachineOp {
    Start,
    AdvanceAndTimeout {
        delta_ms: u16,
    },
    FireNextTimeout,
    Admit {
        use_arbitrary_id: bool,
        arbitrary_id: u8,
        outcome: FuzzMachineAdmission,
    },
    ImmediateWin {
        use_arbitrary_id: bool,
        arbitrary_id: u8,
    },
    AttemptStarted {
        use_arbitrary_id: bool,
        arbitrary_id: u8,
        skew_ms: i16,
    },
    AttemptStartRevoked {
        use_arbitrary_id: bool,
        arbitrary_id: u8,
    },
    AttemptCompleted {
        use_arbitrary_id: bool,
        index: u8,
        outcome: FuzzAttemptOutcome,
    },
    ParallelAllowed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExpectedFinish {
    Winner(usize),
    Reroute,
    Fatal(AioductError),
    AdmissionFailed(AioductError),
    EmptyAddrs,
}

struct MachineOracleState {
    expected_order: Vec<FuzzMember>,
    next_admit_expected: usize,
    in_flight_admission: Option<usize>,
    expected_start_attempt: Option<usize>,
    active_attempts: BTreeSet<usize>,
    started_ever: BTreeSet<usize>,
    awaiting_start: Option<usize>,
    latest_active: Option<usize>,
    last_observed_start: Option<(usize, MonoTime)>,
    unobserved_since_last_observed: bool,
    parallel_allowed: bool,
    last_retryable: Option<AioductError>,
    expected_finish: Option<ExpectedFinish>,
    saw_finish: bool,
    checked_last_failure: bool,
    started_machine: bool,
}

impl MachineOracleState {
    fn new(expected_order: Vec<FuzzMember>) -> Self {
        Self {
            expected_order,
            next_admit_expected: 0,
            in_flight_admission: None,
            expected_start_attempt: None,
            active_attempts: BTreeSet::new(),
            started_ever: BTreeSet::new(),
            awaiting_start: None,
            latest_active: None,
            last_observed_start: None,
            unobserved_since_last_observed: false,
            parallel_allowed: false,
            last_retryable: None,
            expected_finish: None,
            saw_finish: false,
            checked_last_failure: false,
            started_machine: false,
        }
    }

    fn assert_last_failure_matches(&mut self, machine: &mut HappyEyeballsMachine<FuzzMember>) {
        self.checked_last_failure = true;
        let actual = machine.take_last_failure();
        assert_eq!(
            actual, self.last_retryable,
            "preserved last retryable failure diverged from expected"
        );
    }

    fn drain_and_verify(&mut self, machine: &mut HappyEyeballsMachine<FuzzMember>, now: MonoTime) {
        if !self.started_machine {
            assert!(
                !machine.is_finished(),
                "machine finished before Start event"
            );
            assert_eq!(
                machine.next_timeout(),
                None,
                "machine armed timeout before Start event"
            );
            assert!(
                !machine.awaiting_parallel_gate(),
                "machine awaited parallel gate before Start event"
            );
            assert!(
                machine.poll_action().is_none(),
                "machine emitted action before Start event"
            );
            return;
        }

        while let Some(action) = machine.poll_action() {
            assert!(
                !self.saw_finish,
                "machine emitted action {action:?} after Finish"
            );
            match action {
                HappyEyeballsAction::Admit { id, member } => {
                    assert!(
                        self.in_flight_admission.is_none(),
                        "overlapping Admit({id}) while admission {:?} is in flight",
                        self.in_flight_admission
                    );
                    assert!(
                        self.awaiting_start.is_none(),
                        "Admit({id}) emitted while awaiting start receipt for {:?}",
                        self.awaiting_start
                    );
                    assert_eq!(
                        id, self.next_admit_expected,
                        "Admit id must advance monotonically along interleaved order"
                    );
                    assert_eq!(
                        self.expected_order.get(id).copied(),
                        Some(member),
                        "Admit member mismatch at id {id}"
                    );
                    if id == 1 && !self.active_attempts.is_empty() {
                        assert!(
                            self.parallel_allowed,
                            "candidate 1 admitted while candidate 0 active without ParallelAllowed"
                        );
                    }
                    if let Some((prev_id, prev_at)) = self.last_observed_start {
                        let min_at = prev_at.saturating_add(MIN_ATTEMPT_DELAY);
                        assert!(
                            now >= min_at,
                            "RFC 8305 §5 violation: Admit({id}) at {now:?} < min spacing {min_at:?} after {prev_id}"
                        );
                        if !self.unobserved_since_last_observed
                            && self.active_attempts.contains(&prev_id)
                            && self.latest_active == Some(prev_id)
                        {
                            let stagger_at = prev_at.saturating_add(HAPPY_EYEBALLS_DELAY);
                            assert!(
                                now >= stagger_at,
                                "RFC 8305 §5 violation: Admit({id}) at {now:?} < 250ms stagger {stagger_at:?} while {prev_id} is latest active"
                            );
                        }
                    }
                    self.in_flight_admission = Some(id);
                    self.next_admit_expected += 1;
                }
                HappyEyeballsAction::CancelAdmission { id } => {
                    assert!(
                        self.expected_finish.is_some(),
                        "spurious CancelAdmission({id}) without terminal transition"
                    );
                    assert_eq!(
                        self.in_flight_admission,
                        Some(id),
                        "CancelAdmission({id}) did not match in-flight {:?}",
                        self.in_flight_admission
                    );
                    self.in_flight_admission = None;
                }
                HappyEyeballsAction::StartAttempt {
                    id,
                    member,
                    observe_start,
                } => {
                    assert_eq!(
                        self.expected_start_attempt.take(),
                        Some(id),
                        "unexpected or mismatched StartAttempt({id})"
                    );
                    assert_eq!(self.expected_order.get(id).copied(), Some(member));
                    assert_eq!(
                        observe_start,
                        id + 1 < self.expected_order.len(),
                        "observe_start must be true iff a successor candidate exists"
                    );
                    assert!(
                        self.started_ever.insert(id),
                        "duplicate StartAttempt for id {id}"
                    );
                    assert!(self.active_attempts.insert(id));
                    self.latest_active = Some(id);
                    if observe_start {
                        assert!(self.awaiting_start.is_none());
                        self.awaiting_start = Some(id);
                    }
                }
                HappyEyeballsAction::CancelAttempt { id } => {
                    assert!(
                        self.expected_finish.is_some(),
                        "spurious CancelAttempt({id}) without terminal transition"
                    );
                    assert!(
                        self.in_flight_admission.is_none(),
                        "CancelAttempt({id}) emitted before CancelAdmission({:?})",
                        self.in_flight_admission
                    );
                    assert!(
                        self.active_attempts.remove(&id),
                        "CancelAttempt({id}) for non-active attempt"
                    );
                    if self.latest_active == Some(id) {
                        self.latest_active = None;
                    }
                    if self.awaiting_start == Some(id) {
                        self.awaiting_start = None;
                    }
                }
                HappyEyeballsAction::Finish(outcome) => {
                    self.saw_finish = true;
                    self.awaiting_start = None;
                    self.latest_active = None;
                    assert!(
                        self.active_attempts.is_empty(),
                        "Finish emitted with leaked active attempts: {:?}",
                        self.active_attempts
                    );
                    assert!(
                        self.in_flight_admission.is_none(),
                        "Finish emitted with leaked in-flight admission: {:?}",
                        self.in_flight_admission
                    );
                    assert!(machine.is_finished());
                    assert_eq!(machine.next_timeout(), None);
                    assert!(!machine.awaiting_parallel_gate());

                    match self.expected_finish.take() {
                        Some(ExpectedFinish::Winner(expected_id)) => {
                            assert_eq!(
                                outcome,
                                RaceOutcome::Winner {
                                    id: expected_id,
                                    member: self.expected_order[expected_id],
                                }
                            );
                            assert!(self.started_ever.contains(&expected_id));
                            self.assert_last_failure_matches(machine);
                        }
                        Some(ExpectedFinish::Reroute) => {
                            assert_eq!(outcome, RaceOutcome::Reroute);
                            self.assert_last_failure_matches(machine);
                        }
                        Some(ExpectedFinish::Fatal(expected_err))
                        | Some(ExpectedFinish::AdmissionFailed(expected_err)) => {
                            assert_eq!(
                                outcome,
                                RaceOutcome::Failed(expected_err),
                                "Finish error did not match expected fatal or admission failure"
                            );
                            self.assert_last_failure_matches(machine);
                        }
                        Some(ExpectedFinish::EmptyAddrs) => {
                            assert!(matches!(
                                outcome,
                                RaceOutcome::Failed(AioductError::Io(ref io_err))
                                    if io_err.kind() == io::ErrorKind::AddrNotAvailable
                            ));
                            self.checked_last_failure = true;
                            assert!(machine.take_last_failure().is_none());
                        }
                        None => {
                            assert_eq!(
                                self.next_admit_expected,
                                self.expected_order.len(),
                                "unexpected exhaustion Finish before all candidates were tried"
                            );
                            match &self.last_retryable {
                                Some(expected_err) => {
                                    assert_eq!(
                                        outcome,
                                        RaceOutcome::Failed(expected_err.clone()),
                                        "exhaustion error did not match last retryable failure"
                                    );
                                }
                                None => {
                                    assert_eq!(
                                        outcome,
                                        RaceOutcome::Reroute,
                                        "all-skipped exhaustion must emit RaceOutcome::Reroute"
                                    );
                                }
                            }
                            // Exhaustion consumes last_failure into RaceOutcome::Failed.
                            self.checked_last_failure = true;
                            assert!(
                                machine.take_last_failure().is_none(),
                                "exhaustion must consume last_failure"
                            );
                        }
                    }
                }
            }
        }

        assert!(
            self.expected_start_attempt.is_none(),
            "Admitted(Ready) did not emit StartAttempt({:?})",
            self.expected_start_attempt
        );

        if let Some(pending_finish) = &self.expected_finish {
            assert!(
                self.saw_finish,
                "expected terminal Finish({pending_finish:?}) was not emitted"
            );
        }

        if self.saw_finish {
            assert!(machine.is_finished());
            assert_eq!(machine.next_timeout(), None);
            assert!(!machine.awaiting_parallel_gate());
            return;
        }

        assert!(
            !machine.is_finished(),
            "machine marked finished without emitting Finish action"
        );

        if self.in_flight_admission.is_some() || self.awaiting_start.is_some() {
            assert_eq!(
                machine.next_timeout(),
                None,
                "next_timeout must be None when admitting or awaiting start receipt"
            );
            assert!(
                !machine.awaiting_parallel_gate(),
                "awaiting_parallel_gate must be false while admitting or awaiting start receipt"
            );
        } else if machine.awaiting_parallel_gate() {
            assert!(
                self.expected_order.len() > 1,
                "awaiting_parallel_gate must be false when no second candidate exists"
            );
            assert_eq!(self.next_admit_expected, 1);
            assert!(!self.active_attempts.is_empty());
            assert!(!self.parallel_allowed);
            assert_eq!(machine.next_timeout(), None);
            if let Some((prev_id, prev_at)) = self.last_observed_start {
                let expected_spacing = if !self.unobserved_since_last_observed
                    && self.active_attempts.contains(&prev_id)
                    && self.latest_active == Some(prev_id)
                {
                    HAPPY_EYEBALLS_DELAY
                } else {
                    MIN_ATTEMPT_DELAY
                };
                let required_at = prev_at.saturating_add(expected_spacing);
                assert!(
                    now >= required_at,
                    "awaiting_parallel_gate set at {now:?} before required delay {required_at:?}"
                );
            }
        } else if self.next_admit_expected < self.expected_order.len() {
            let next_timeout = machine.next_timeout();
            assert!(
                next_timeout.is_some(),
                "non-terminal machine stalled with remaining candidates ({}/{})",
                self.next_admit_expected,
                self.expected_order.len()
            );
            assert!(
                self.last_observed_start.is_some(),
                "stagger timeout armed without a prior observed start"
            );
            if let (Some(deadline), Some((prev_id, prev_at))) =
                (next_timeout, self.last_observed_start)
            {
                assert!(
                    deadline > now,
                    "armed next_timeout {deadline:?} must be strictly after now {now:?}"
                );
                let expected_spacing = if !self.unobserved_since_last_observed
                    && self.active_attempts.contains(&prev_id)
                    && self.latest_active == Some(prev_id)
                {
                    HAPPY_EYEBALLS_DELAY
                } else {
                    MIN_ATTEMPT_DELAY
                };
                let expected_deadline = prev_at.saturating_add(expected_spacing);
                assert_eq!(
                    deadline, expected_deadline,
                    "next_timeout {deadline:?} diverged from expected RFC 8305 deadline {expected_deadline:?}"
                );
            }
        } else {
            assert!(
                !self.active_attempts.is_empty(),
                "machine failed to emit exhaustion Finish with no active attempts or remaining candidates"
            );
            assert_eq!(
                machine.next_timeout(),
                None,
                "next_timeout must be None when no candidates remain"
            );
        }
    }
}

pub fn run_machine_sequence(specs: &[FuzzAddrSpec], ops: &[FuzzMachineOp], near_mono_max: bool) {
    let members: Vec<FuzzMember> = specs
        .iter()
        .take(12)
        .enumerate()
        .map(|(spec_idx, spec)| FuzzMember {
            addr: spec.into_socket_addr(),
            spec_idx,
            generation: (spec_idx as u64) + 1,
        })
        .collect();
    let expected_order = interleave(&members);

    let mut machine = HappyEyeballsMachine::new(&members);
    assert_eq!(
        machine.candidates(),
        expected_order.as_slice(),
        "machine candidates must match RFC 8305 interleave"
    );

    let mut now = if near_mono_max {
        MonoTime::MAX
            .checked_sub(Duration::from_millis(500))
            .unwrap_or(MonoTime::ZERO)
    } else {
        MonoTime::ZERO
    };

    let mut oracle = MachineOracleState::new(expected_order);
    oracle.drain_and_verify(&mut machine, now);

    for (step, &op) in ops.iter().take(64).enumerate() {
        match op {
            FuzzMachineOp::Start => {
                if !oracle.started_machine {
                    oracle.started_machine = true;
                    if oracle.expected_order.is_empty() {
                        oracle.expected_finish = Some(ExpectedFinish::EmptyAddrs);
                    }
                }
                machine.handle_event(HappyEyeballsEvent::Start { now });
            }
            FuzzMachineOp::AdvanceAndTimeout { delta_ms } => {
                let delta = Duration::from_millis(u64::from(delta_ms.min(1_000)));
                now = now.saturating_add(delta);
                machine.handle_event(HappyEyeballsEvent::Timeout { now });
            }
            FuzzMachineOp::FireNextTimeout => {
                if let Some(target) = machine.next_timeout() {
                    now = now.max(target);
                }
                machine.handle_event(HappyEyeballsEvent::Timeout { now });
            }
            FuzzMachineOp::Admit {
                use_arbitrary_id,
                arbitrary_id,
                outcome,
            } => {
                let id = if use_arbitrary_id {
                    usize::from(arbitrary_id)
                } else if let Some(id) = oracle.in_flight_admission {
                    id
                } else {
                    usize::from(arbitrary_id)
                };
                let valid = oracle.started_machine
                    && !oracle.saw_finish
                    && oracle.in_flight_admission == Some(id);
                let admit_err = AioductError::Io(IoError::new(
                    io::ErrorKind::WouldBlock,
                    format!("fuzz admit {id}#{step}"),
                ));
                let adm = match outcome {
                    FuzzMachineAdmission::Ready => AdmissionOutcome::Ready,
                    FuzzMachineAdmission::SkipMember => AdmissionOutcome::SkipMember,
                    FuzzMachineAdmission::Reroute => AdmissionOutcome::Reroute,
                    FuzzMachineAdmission::IoError => AdmissionOutcome::Failed(admit_err.clone()),
                };
                if valid {
                    oracle.in_flight_admission = None;
                    match outcome {
                        FuzzMachineAdmission::Reroute => {
                            oracle.expected_finish = Some(ExpectedFinish::Reroute);
                        }
                        FuzzMachineAdmission::IoError => {
                            oracle.expected_finish =
                                Some(ExpectedFinish::AdmissionFailed(admit_err));
                        }
                        FuzzMachineAdmission::Ready => {
                            oracle.expected_start_attempt = Some(id);
                        }
                        FuzzMachineAdmission::SkipMember => {}
                    }
                }
                machine.handle_event(HappyEyeballsEvent::Admitted {
                    id,
                    outcome: adm,
                    now,
                });
            }
            FuzzMachineOp::ImmediateWin {
                use_arbitrary_id,
                arbitrary_id,
            } => {
                let id = if use_arbitrary_id {
                    usize::from(arbitrary_id)
                } else {
                    oracle
                        .latest_active
                        .or_else(|| oracle.active_attempts.iter().next_back().copied())
                        .unwrap_or_else(|| usize::from(arbitrary_id))
                };
                if oracle.started_machine
                    && !oracle.saw_finish
                    && oracle.active_attempts.remove(&id)
                {
                    if oracle.latest_active == Some(id) {
                        oracle.latest_active = None;
                    }
                    if oracle.awaiting_start == Some(id) {
                        oracle.awaiting_start = None;
                    }
                    oracle.expected_finish = Some(ExpectedFinish::Winner(id));
                }
                machine.handle_event(HappyEyeballsEvent::ImmediateWin { id });
            }
            FuzzMachineOp::AttemptStarted {
                use_arbitrary_id,
                arbitrary_id,
                skew_ms,
            } => {
                let id = if use_arbitrary_id {
                    usize::from(arbitrary_id)
                } else {
                    oracle
                        .awaiting_start
                        .unwrap_or_else(|| usize::from(arbitrary_id))
                };
                let at = if skew_ms >= 0 {
                    let ahead = Duration::from_millis(u64::from(skew_ms.unsigned_abs().min(50)));
                    now.saturating_add(ahead)
                } else {
                    let behind = Duration::from_millis(u64::from(skew_ms.unsigned_abs().min(500)));
                    now.checked_sub(behind).unwrap_or(MonoTime::MIN)
                };
                if oracle.started_machine && !oracle.saw_finish && oracle.awaiting_start == Some(id)
                {
                    oracle.awaiting_start = None;
                    let effective_at = oracle
                        .last_observed_start
                        .map_or(at, |(_, prev)| prev.max(at));
                    oracle.last_observed_start = Some((id, effective_at));
                    oracle.unobserved_since_last_observed = false;
                }
                machine.handle_event(HappyEyeballsEvent::AttemptStarted { id, at, now });
            }
            FuzzMachineOp::AttemptStartRevoked {
                use_arbitrary_id,
                arbitrary_id,
            } => {
                let id = if use_arbitrary_id {
                    usize::from(arbitrary_id)
                } else {
                    oracle
                        .awaiting_start
                        .unwrap_or_else(|| usize::from(arbitrary_id))
                };
                if oracle.started_machine && !oracle.saw_finish && oracle.awaiting_start == Some(id)
                {
                    oracle.awaiting_start = None;
                    oracle.unobserved_since_last_observed = true;
                }
                machine.handle_event(HappyEyeballsEvent::AttemptStartRevoked { id, now });
            }
            FuzzMachineOp::AttemptCompleted {
                use_arbitrary_id,
                index,
                outcome,
            } => {
                let id = if use_arbitrary_id || oracle.active_attempts.is_empty() {
                    usize::from(index)
                } else {
                    let pos = usize::from(index) % oracle.active_attempts.len();
                    *oracle.active_attempts.iter().nth(pos).unwrap_or(&0)
                };
                let retryable_err = AioductError::Io(IoError::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("fuzz retryable {id}#{step}"),
                ));
                let fatal_err = AioductError::Io(IoError::new(
                    io::ErrorKind::PermissionDenied,
                    format!("fuzz fatal {id}#{step}"),
                ));
                let mapped = match outcome {
                    FuzzAttemptOutcome::Connected => AttemptOutcome::Connected,
                    FuzzAttemptOutcome::RetryableFailure | FuzzAttemptOutcome::Hang => {
                        AttemptOutcome::RetryableFailure(retryable_err.clone())
                    }
                    FuzzAttemptOutcome::Fatal => AttemptOutcome::Fatal(fatal_err.clone()),
                    FuzzAttemptOutcome::SkipMember => AttemptOutcome::SkipMember,
                    FuzzAttemptOutcome::Reroute => AttemptOutcome::Reroute,
                };
                if oracle.started_machine
                    && !oracle.saw_finish
                    && oracle.active_attempts.remove(&id)
                {
                    if oracle.latest_active == Some(id) {
                        oracle.latest_active = None;
                    }
                    match outcome {
                        FuzzAttemptOutcome::Connected => {
                            oracle.expected_finish = Some(ExpectedFinish::Winner(id));
                        }
                        FuzzAttemptOutcome::Reroute => {
                            oracle.expected_finish = Some(ExpectedFinish::Reroute);
                        }
                        FuzzAttemptOutcome::Fatal => {
                            oracle.expected_finish = Some(ExpectedFinish::Fatal(fatal_err));
                        }
                        FuzzAttemptOutcome::RetryableFailure | FuzzAttemptOutcome::Hang => {
                            oracle.last_retryable = Some(retryable_err);
                        }
                        FuzzAttemptOutcome::SkipMember => {}
                    }
                }
                machine.handle_event(HappyEyeballsEvent::AttemptCompleted {
                    id,
                    outcome: mapped,
                    now,
                });
            }
            FuzzMachineOp::ParallelAllowed => {
                if oracle.started_machine && !oracle.saw_finish {
                    oracle.parallel_allowed = true;
                }
                machine.handle_event(HappyEyeballsEvent::ParallelAllowed { now });
            }
        }

        oracle.drain_and_verify(&mut machine, now);
    }

    if !oracle.checked_last_failure {
        oracle.assert_last_failure_matches(&mut machine);
    } else {
        assert!(
            machine.take_last_failure().is_none(),
            "post-terminal event mutated last_failure"
        );
    }
}
