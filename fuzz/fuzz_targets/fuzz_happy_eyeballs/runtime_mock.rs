use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, OnceLock};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use aioduct::__fuzz::clock::{MonoTime, Timeline};
use aioduct::error::AioductError;
use aioduct::mode::SendMode;
use aioduct::runtime::{RuntimeCompletion, RuntimePoll};

pub(crate) const MAX_STALLED_POLLS: usize = 4_096;
pub(crate) const MAX_DRIVE_STEPS: usize = 4_096;

/// Non-poisoning mutex wrapper matching `parking_lot::Mutex`'s `.lock()` API
/// without adding `parking_lot` to `fuzz/Cargo.toml`.
#[derive(Debug, Default)]
pub(crate) struct FastMutex<T>(StdMutex<T>);

impl<T> FastMutex<T> {
    pub(crate) const fn new(val: T) -> Self {
        Self(StdMutex::new(val))
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(crate) type Mutex<T> = FastMutex<T>;

// ── Deterministic virtual-clock runtime (no real sleeps or sockets) ──────

pub(crate) fn fuzz_timeline() -> Timeline {
    static ORIGIN: OnceLock<Timeline> = OnceLock::new();
    *ORIGIN.get_or_init(|| Timeline::new(Instant::now()))
}

pub(crate) struct FuzzClockState {
    timeline: Timeline,
    now: MonoTime,
    next_id: u64,
    timers: BTreeMap<(MonoTime, u64), Waker>,
}

#[derive(Clone)]
pub(crate) struct FuzzClock {
    state: Arc<Mutex<FuzzClockState>>,
}

impl FuzzClock {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(FuzzClockState {
                timeline: fuzz_timeline(),
                now: MonoTime::ZERO,
                next_id: 0,
                timers: BTreeMap::new(),
            })),
        }
    }

    pub(crate) fn timeline(&self) -> Timeline {
        self.state.lock().timeline
    }

    pub(crate) fn now_mono(&self) -> MonoTime {
        self.state.lock().now
    }

    pub(crate) fn now_instant(&self) -> Instant {
        let state = self.state.lock();
        let exact = state.timeline.to_instant(state.now);
        assert!(
            exact.is_some(),
            "FuzzClock virtual time {:?} exceeded host Instant range",
            state.now
        );
        exact.unwrap_or_else(|| state.timeline.origin())
    }

    pub(crate) fn advance_to(&self, target: MonoTime) {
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

    pub(crate) fn next_deadline(&self) -> Option<MonoTime> {
        self.state
            .lock()
            .timers
            .first_key_value()
            .map(|(&(deadline, _), _)| deadline)
    }

    pub(crate) fn pending_timers(&self) -> usize {
        self.state.lock().timers.len()
    }

    pub(crate) fn sleep(&self, duration: Duration) -> FuzzSleep {
        let target = self.now_mono().saturating_add(duration);
        self.sleep_until_mono(target)
    }

    pub(crate) fn sleep_until(&self, deadline: Instant) -> FuzzSleep {
        let target = self.timeline().at(deadline);
        self.sleep_until_mono(target)
    }

    pub(crate) fn sleep_until_mono(&self, target: MonoTime) -> FuzzSleep {
        FuzzSleep {
            clock: self.clone(),
            target,
            registered_id: None,
        }
    }
}

pub(crate) struct FuzzSleep {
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
pub(crate) struct ReadyQueue {
    order: VecDeque<u64>,
    queued: HashSet<u64>,
}

impl ReadyQueue {
    pub(crate) fn push(&mut self, id: u64) {
        if self.queued.insert(id) {
            self.order.push_back(id);
        }
    }

    pub(crate) fn pop(&mut self) -> Option<u64> {
        let id = self.order.pop_front()?;
        self.queued.remove(&id);
        Some(id)
    }

    pub(crate) fn clear(&mut self) {
        self.order.clear();
        self.queued.clear();
    }
}

pub(crate) struct TaskWaker {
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

pub(crate) struct RootWaker(AtomicBool);

impl Wake for RootWaker {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

type BoxedTask = Pin<Box<dyn Future<Output = ()> + 'static>>;

pub(crate) struct FuzzContext {
    pub(crate) clock: FuzzClock,
    next_task_id: Cell<u64>,
    tasks: RefCell<HashMap<u64, BoxedTask>>,
    ready: Arc<Mutex<ReadyQueue>>,
}

impl FuzzContext {
    pub(crate) fn new() -> Self {
        Self {
            clock: FuzzClock::new(),
            next_task_id: Cell::new(0),
            tasks: RefCell::new(HashMap::new()),
            ready: Arc::new(Mutex::new(ReadyQueue::default())),
        }
    }

    pub(crate) fn spawn(&self, future: BoxedTask) {
        let id = self.next_task_id.get();
        self.next_task_id.set(id.wrapping_add(1));
        self.tasks.borrow_mut().insert(id, future);
        self.ready.lock().push(id);
    }

    pub(crate) fn pending_tasks(&self) -> usize {
        self.tasks.borrow().len()
    }

    pub(crate) fn run_until_stalled(&self) {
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

    pub(crate) fn drain_tasks(&self) {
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

pub(crate) fn current_ctx() -> Option<Rc<FuzzContext>> {
    FUZZ_CTX
        .try_with(|slot| slot.borrow().clone())
        .ok()
        .flatten()
}

pub(crate) struct FuzzRuntime;

impl FuzzRuntime {
    pub(crate) fn enter<T>(f: impl FnOnce(&Rc<FuzzContext>) -> T) -> T {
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

    pub(crate) fn now_mono() -> MonoTime {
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

pub(crate) enum DriveOutcome<T> {
    Finished(T),
    Cancelled,
    Stalled,
}

pub(crate) fn drive_until_done_or_cancel<F: Future>(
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

pub(crate) fn drain_spawned_tasks_to_completion(ctx: &Rc<FuzzContext>) {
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
pub(crate) enum FuzzAddrSpec {
    V4 { octet: u8, port: u16 },
    V6 { host: u8, port: u16, flowinfo: u32 },
    V4MappedV6 { octet: u8, port: u16, flowinfo: u32 },
}

impl FuzzAddrSpec {
    pub(crate) fn into_socket_addr(self) -> SocketAddr {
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
pub(crate) enum FuzzAdmissionSpec {
    Ready { delay_ms: u16 },
    SkipMember { delay_ms: u16 },
    Reroute { delay_ms: u16 },
    IoError { delay_ms: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzAttemptOutcome {
    Connected,
    RetryableFailure,
    Fatal,
    SkipMember,
    Reroute,
    Hang,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzDialMode {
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
pub(crate) struct FuzzCandidateSpec {
    pub addr: FuzzAddrSpec,
    pub generation: u64,
    pub admission: FuzzAdmissionSpec,
    pub dial: FuzzDialMode,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzParallelGate {
    Immediate,
    DelayMs(u16),
    Never,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FuzzSupervisedCandidateSpec {
    pub addr: FuzzAddrSpec,
    pub reserve_delay_ms: u16,
    pub reserve_error: bool,
    pub connect_delay_ms: u16,
    pub connect_succeeds: bool,
    pub connect_hangs: bool,
    pub cleanup_delay_ms: u8,
}
