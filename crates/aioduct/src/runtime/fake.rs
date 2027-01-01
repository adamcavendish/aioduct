//! Deterministic virtual clock and single-threaded test runtime (`SendMode` +
//! `LocalMode`).
//!
//! Compiled strictly under `#[cfg(test)]` so production builds incur zero code,
//! zero fields, and zero runtime branches. All state is thread-scoped via
//! [`FakeRuntime::enter`] / [`FakeLocalRuntime::enter`] with RAII restoration
//! guards, making parallel `cargo test` runs, panic unwinds, and Miri execution
//! completely isolated and deterministic.

#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant, SystemTime};

use parking_lot::Mutex;

use super::{RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::core::entropy::SplitMix64;
use crate::core::time::UnixTime;
use crate::error::AioductError;
use crate::mode::{LocalMode, SendMode};

/// Upper bound on polls inside [`FakeHandle::run_until_stalled`] to catch
/// accidental infinite self-wake loops deterministically instead of hanging.
#[cfg(not(miri))]
const MAX_STALLED_POLLS: usize = 10_000;
#[cfg(miri)]
const MAX_STALLED_POLLS: usize = 256;

/// Upper bound on root/timer advancement iterations inside
/// [`FakeHandle::block_on`] and [`FakeHandle::poll_until_stalled`].
#[cfg(not(miri))]
const MAX_BLOCK_ON_STEPS: usize = 10_000;
#[cfg(miri)]
const MAX_BLOCK_ON_STEPS: usize = 256;

// ── FakeClock & FakeSleep ────────────────────────────────────────────────────

/// Deterministic initial wall-clock anchor (`2023-11-14T22:13:20Z`) used under
/// Miri where ambient [`SystemTime::now`] is disallowed by isolation.
#[cfg(miri)]
const MIRI_INITIAL_WALL_SECS: u64 = 1_700_000_000;

fn initial_wall_time() -> SystemTime {
    #[cfg(not(miri))]
    {
        SystemTime::now()
    }
    #[cfg(miri)]
    {
        SystemTime::UNIX_EPOCH + Duration::from_secs(MIRI_INITIAL_WALL_SECS)
    }
}

/// Add `delta` to `base`, saturating at the host platform's maximum
/// representable [`SystemTime`] without panicking.
fn add_wall_time_saturating(base: SystemTime, delta: Duration) -> SystemTime {
    if let Some(next) = base.checked_add(delta) {
        return next;
    }
    let mut lo_secs = 0u64;
    let mut hi_secs = delta.as_secs();
    while lo_secs < hi_secs {
        let mid = lo_secs + (hi_secs - lo_secs).div_ceil(2);
        if base.checked_add(Duration::from_secs(mid)).is_some() {
            lo_secs = mid;
        } else {
            hi_secs = mid - 1;
        }
    }
    let mut lo_nanos = 0u32;
    let mut hi_nanos = if lo_secs == delta.as_secs() {
        delta.subsec_nanos()
    } else {
        999_999_999u32
    };
    while lo_nanos < hi_nanos {
        let mid = lo_nanos + (hi_nanos - lo_nanos).div_ceil(2);
        if base.checked_add(Duration::new(lo_secs, mid)).is_some() {
            lo_nanos = mid;
        } else {
            hi_nanos = mid - 1;
        }
    }
    base.checked_add(Duration::new(lo_secs, lo_nanos))
        .unwrap_or(base)
}

/// Subtract `delta` from `base`, saturating at the host platform's minimum
/// representable [`SystemTime`] without panicking.
fn sub_wall_time_saturating(base: SystemTime, delta: Duration) -> SystemTime {
    if let Some(prev) = base.checked_sub(delta) {
        return prev;
    }
    let mut lo_secs = 0u64;
    let mut hi_secs = delta.as_secs();
    while lo_secs < hi_secs {
        let mid = lo_secs + (hi_secs - lo_secs).div_ceil(2);
        if base.checked_sub(Duration::from_secs(mid)).is_some() {
            lo_secs = mid;
        } else {
            hi_secs = mid - 1;
        }
    }
    let mut lo_nanos = 0u32;
    let mut hi_nanos = if lo_secs == delta.as_secs() {
        delta.subsec_nanos()
    } else {
        999_999_999u32
    };
    while lo_nanos < hi_nanos {
        let mid = lo_nanos + (hi_nanos - lo_nanos).div_ceil(2);
        if base.checked_sub(Duration::new(lo_secs, mid)).is_some() {
            lo_nanos = mid;
        } else {
            hi_nanos = mid - 1;
        }
    }
    base.checked_sub(Duration::new(lo_secs, lo_nanos))
        .unwrap_or(base)
}

/// Default deterministic seed for virtual entropy inside [`FakeClock`].
const DEFAULT_FAKE_ENTROPY_SEED: u64 = 0xA10D_0C70_5EED_0001;

struct FakeClockState {
    elapsed: Duration,
    wall_time: SystemTime,
    mono_reads: u64,
    wall_reads: u64,
    next_id: u64,
    timers: BTreeMap<(Instant, u64), Waker>,
    never_timers: usize,
}

struct FakeEntropyState {
    rng: SplitMix64,
    error: Option<AioductError>,
    reads: u64,
}

struct FakeClockInner {
    origin: Instant,
    state: Mutex<FakeClockState>,
    entropy: Mutex<FakeEntropyState>,
}

/// Computes `origin + elapsed` without panicking; `advance_elapsed` maintains
/// the invariant that `origin.checked_add(elapsed)` is always `Some`.
fn current_instant(origin: Instant, elapsed: Duration) -> Instant {
    origin.checked_add(elapsed).unwrap_or(origin)
}

/// Advance `elapsed` by `delta` while clamping at the maximum `Duration`
/// representable on top of `origin` on the host platform.
fn advance_elapsed(origin: Instant, elapsed: &mut Duration, delta: Duration) -> Instant {
    let candidate = elapsed.saturating_add(delta);
    if let Some(instant) = origin.checked_add(candidate) {
        *elapsed = candidate;
        return instant;
    }

    // Overflow fallback (e.g. `advance(Duration::MAX)`): binary-search the
    // exact maximum `Duration` (whole seconds, then sub-second nanoseconds)
    // representable on top of `origin` so every finite timer fires without
    // panicking.
    let mut lo_secs = elapsed.as_secs();
    let mut hi_secs = u64::MAX;
    while lo_secs < hi_secs {
        let mid = lo_secs + (hi_secs - lo_secs).div_ceil(2);
        if origin.checked_add(Duration::from_secs(mid)).is_some() {
            lo_secs = mid;
        } else {
            hi_secs = mid - 1;
        }
    }
    let mut lo_nanos = if lo_secs == elapsed.as_secs() {
        elapsed.subsec_nanos()
    } else {
        0
    };
    let mut hi_nanos = 999_999_999u32;
    while lo_nanos < hi_nanos {
        let mid = lo_nanos + (hi_nanos - lo_nanos).div_ceil(2);
        if origin.checked_add(Duration::new(lo_secs, mid)).is_some() {
            lo_nanos = mid;
        } else {
            hi_nanos = mid - 1;
        }
    }
    let clamped = Duration::new(lo_secs, lo_nanos);
    *elapsed = clamped;
    current_instant(origin, clamped)
}

/// Deterministic, thread-safe virtual monotonic clock with a timer wheel.
///
/// Anchored at `origin: std::time::Instant::now()` captured once on
/// construction so every [`Instant`] returned is a real monotonic instant that
/// works seamlessly with runtime-agnostic types (`ResolveRequest`,
/// `EndpointQuery`, `DnsCache`, `LookupMachine`, `ConnectionPool`).
#[derive(Clone)]
pub(crate) struct FakeClock {
    inner: Arc<FakeClockInner>,
}

impl FakeClock {
    /// Create a fresh virtual clock anchored at the current monotonic instant
    /// and a deterministic (under Miri) or current (native) UTC wall time.
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(FakeClockInner {
                origin: Instant::now(),
                state: Mutex::new(FakeClockState {
                    elapsed: Duration::ZERO,
                    wall_time: initial_wall_time(),
                    mono_reads: 0,
                    wall_reads: 0,
                    next_id: 0,
                    timers: BTreeMap::new(),
                    never_timers: 0,
                }),
                entropy: Mutex::new(FakeEntropyState {
                    rng: SplitMix64::new(DEFAULT_FAKE_ENTROPY_SEED),
                    error: None,
                    reads: 0,
                }),
            }),
        }
    }

    /// Return the current virtual monotonic instant without incrementing the
    /// runtime monotonic read counter.
    pub(crate) fn now(&self) -> Instant {
        let state = self.inner.state.lock();
        current_instant(self.inner.origin, state.elapsed)
    }

    /// Sample the virtual monotonic clock on behalf of `RuntimeCompletion::now`
    /// and increment `mono_reads`.
    fn read_now(&self) -> Instant {
        let mut state = self.inner.state.lock();
        state.mono_reads = state.mono_reads.saturating_add(1);
        current_instant(self.inner.origin, state.elapsed)
    }

    /// Return the current virtual UTC wall-clock time without incrementing the
    /// runtime wall-clock read counter.
    pub(crate) fn system_time(&self) -> SystemTime {
        self.inner.state.lock().wall_time
    }

    /// Sample the virtual UTC wall clock on behalf of
    /// `RuntimeCompletion::system_time` and increment `wall_reads`.
    fn read_system_time(&self) -> SystemTime {
        let mut state = self.inner.state.lock();
        state.wall_reads = state.wall_reads.saturating_add(1);
        state.wall_time
    }

    /// Return the current virtual UTC wall-clock time as a [`UnixTime`].
    pub(crate) fn unix_time(&self) -> UnixTime {
        UnixTime::from_system_time_saturating(self.system_time())
    }

    /// Set the virtual UTC wall-clock time directly without altering monotonic
    /// time or waking monotonic timers.
    pub(crate) fn set_system_time(&self, time: SystemTime) {
        self.inner.state.lock().wall_time = time;
    }

    /// Jump the virtual UTC wall-clock time forward by `delta` without altering
    /// monotonic time or waking monotonic timers.
    pub(crate) fn advance_system_time(&self, delta: Duration) -> SystemTime {
        let mut state = self.inner.state.lock();
        state.wall_time = add_wall_time_saturating(state.wall_time, delta);
        state.wall_time
    }

    /// Jump the virtual UTC wall-clock time backward by `delta` without
    /// altering monotonic time or waking monotonic timers.
    pub(crate) fn rewind_system_time(&self, delta: Duration) -> SystemTime {
        let mut state = self.inner.state.lock();
        state.wall_time = sub_wall_time_saturating(state.wall_time, delta);
        state.wall_time
    }

    /// Return how many times `RuntimeCompletion::now` sampled this clock.
    pub(crate) fn mono_reads(&self) -> u64 {
        self.inner.state.lock().mono_reads
    }

    /// Return how many times `RuntimeCompletion::system_time` sampled this clock.
    pub(crate) fn wall_reads(&self) -> u64 {
        self.inner.state.lock().wall_reads
    }

    /// Reseed the virtual entropy PRNG installed while this clock is active.
    pub(crate) fn set_entropy_seed(&self, seed: u64) {
        self.inner.entropy.lock().rng = SplitMix64::new(seed);
    }

    /// Configure the virtual entropy hook to fail with `error` (or succeed when
    /// `None`) so callers can deterministically test fail-closed OS entropy
    /// handling and non-cryptographic fallbacks.
    pub(crate) fn fail_entropy(&self, error: Option<AioductError>) {
        self.inner.entropy.lock().error = error;
    }

    /// Return how many times virtual entropy filled a buffer on this clock.
    pub(crate) fn entropy_reads(&self) -> u64 {
        self.inner.entropy.lock().reads
    }

    /// Fill `dest` from this clock's deterministic virtual entropy source (or
    /// return the injected error if configured).
    fn fill_entropy(&self, dest: &mut [u8]) -> Result<(), AioductError> {
        let mut entropy = self.inner.entropy.lock();
        entropy.reads = entropy.reads.saturating_add(1);
        if let Some(err) = entropy.error.clone() {
            return Err(err);
        }
        entropy.rng.fill_bytes(dest);
        Ok(())
    }

    /// Return total virtual time elapsed since this clock was created.
    pub(crate) fn elapsed(&self) -> Duration {
        self.inner.state.lock().elapsed
    }

    /// Return saturating elapsed nanoseconds for coarse-clock test-hook
    /// callers (`crate::clock::monotonic_nanos` / `CoarseInstant`).
    pub(crate) fn now_nanos(&self) -> u64 {
        u64::try_from(self.inner.state.lock().elapsed.as_nanos()).unwrap_or(u64::MAX)
    }

    /// Advance virtual monotonic and wall-clock time in lockstep by `duration`
    /// and wake all timers whose deadline is now `<= self.now()`.
    ///
    /// Releases the internal lock before calling [`Waker::wake`] so re-entrant
    /// wakers can inspect or schedule timers without deadlocking.
    pub(crate) fn advance(&self, duration: Duration) -> Instant {
        let mut wakers = Vec::new();
        let now = {
            let mut state = self.inner.state.lock();
            let prev_elapsed = state.elapsed;
            let now = advance_elapsed(self.inner.origin, &mut state.elapsed, duration);
            let actual_delta = state.elapsed.saturating_sub(prev_elapsed);
            state.wall_time = add_wall_time_saturating(state.wall_time, actual_delta);
            drain_expired_timers(&mut state, now, &mut wakers);
            now
        };
        for waker in wakers {
            waker.wake();
        }
        now
    }

    /// Advance virtual monotonic and wall-clock time in lockstep to at least
    /// `target`, waking all timers with `deadline <= new_now`, and return the
    /// duration actually advanced.
    ///
    /// Returns [`Duration::ZERO`] without modifying state if `target <= now()`.
    pub(crate) fn advance_to(&self, target: Instant) -> Duration {
        let mut wakers = Vec::new();
        let delta = {
            let mut state = self.inner.state.lock();
            let current = current_instant(self.inner.origin, state.elapsed);
            let delta = target.saturating_duration_since(current);
            if delta.is_zero() {
                return Duration::ZERO;
            }
            let prev_elapsed = state.elapsed;
            let now = advance_elapsed(self.inner.origin, &mut state.elapsed, delta);
            let actual_delta = state.elapsed.saturating_sub(prev_elapsed);
            state.wall_time = add_wall_time_saturating(state.wall_time, actual_delta);
            drain_expired_timers(&mut state, now, &mut wakers);
            actual_delta
        };
        for waker in wakers {
            waker.wake();
        }
        delta
    }

    /// Return the earliest registered reachable timer deadline, if any.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.inner
            .state
            .lock()
            .timers
            .first_key_value()
            .map(|(&(deadline, _), _)| deadline)
    }

    /// Return the total number of currently registered pending timers
    /// (including unreachable `Duration::MAX` timers).
    pub(crate) fn pending_timers(&self) -> usize {
        let state = self.inner.state.lock();
        state.timers.len() + state.never_timers
    }

    /// Create a [`FakeSleep`] completing after `duration` of virtual time.
    ///
    /// Handles extreme durations (such as [`Duration::MAX`]) safely without
    /// panicking: an unrepresentable deadline remains pending forever until
    /// dropped.
    pub(crate) fn sleep(&self, duration: Duration) -> FakeSleep {
        let target = self
            .now()
            .checked_add(duration)
            .map_or(SleepTarget::Never, SleepTarget::At);
        FakeSleep::new(self.clone(), target)
    }

    /// Create a [`FakeSleep`] completing once `self.now() >= deadline`.
    pub(crate) fn sleep_until(&self, deadline: Instant) -> FakeSleep {
        FakeSleep::new(self.clone(), SleepTarget::At(deadline))
    }
}

fn drain_expired_timers(state: &mut FakeClockState, now: Instant, out: &mut Vec<Waker>) {
    while let Some((&(deadline, id), _)) = state.timers.first_key_value() {
        if deadline > now {
            break;
        }
        if let Some(waker) = state.timers.remove(&(deadline, id)) {
            out.push(waker);
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum SleepTarget {
    At(Instant),
    Never,
}

/// Deterministic sleep future driven by [`FakeClock`].
///
/// Updates its stored [`Waker`] on every `Poll::Pending` and deregisters its
/// timer entry on [`Drop`] so cancelled timers never leak.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub(crate) struct FakeSleep {
    clock: FakeClock,
    target: SleepTarget,
    registered_id: Option<u64>,
    registered_never: bool,
}

impl FakeSleep {
    fn new(clock: FakeClock, target: SleepTarget) -> Self {
        Self {
            clock,
            target,
            registered_id: None,
            registered_never: false,
        }
    }
}

impl Future for FakeSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        let mut dropped_waker = None;
        let outcome = {
            let mut state = this.clock.inner.state.lock();
            match this.target {
                SleepTarget::At(deadline) => {
                    let now = current_instant(this.clock.inner.origin, state.elapsed);
                    if now >= deadline {
                        if let Some(id) = this.registered_id.take() {
                            dropped_waker = state.timers.remove(&(deadline, id));
                        }
                        Poll::Ready(())
                    } else {
                        let id = match this.registered_id {
                            Some(id) => id,
                            None => {
                                let id = state.next_id;
                                state.next_id = state.next_id.wrapping_add(1);
                                this.registered_id = Some(id);
                                id
                            }
                        };
                        dropped_waker = state.timers.insert((deadline, id), cx.waker().clone());
                        Poll::Pending
                    }
                }
                SleepTarget::Never => {
                    if !this.registered_never {
                        state.never_timers += 1;
                        this.registered_never = true;
                    }
                    Poll::Pending
                }
            }
        };
        drop(dropped_waker);
        outcome
    }
}

impl Drop for FakeSleep {
    fn drop(&mut self) {
        let mut dropped_waker = None;
        if let Some(id) = self.registered_id.take()
            && let SleepTarget::At(deadline) = self.target
        {
            dropped_waker = self.clock.inner.state.lock().timers.remove(&(deadline, id));
        }
        drop(dropped_waker);
        if self.registered_never {
            let mut state = self.clock.inner.state.lock();
            state.never_timers = state.never_timers.saturating_sub(1);
            self.registered_never = false;
        }
    }
}

// ── Single-threaded deterministic executor & thread-local context ────────────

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

type BoxedLocalTask = Pin<Box<dyn Future<Output = ()> + 'static>>;

struct FakeContext {
    clock: FakeClock,
    next_task_id: Cell<u64>,
    spawned_count: Cell<usize>,
    polling_task: Cell<bool>,
    tasks: RefCell<HashMap<u64, BoxedLocalTask>>,
    ready: Arc<Mutex<ReadyQueue>>,
}

struct PollingTaskGuard<'a>(&'a Cell<bool>);

impl Drop for PollingTaskGuard<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

impl FakeContext {
    fn new() -> Self {
        Self {
            clock: FakeClock::new(),
            next_task_id: Cell::new(0),
            spawned_count: Cell::new(0),
            polling_task: Cell::new(false),
            tasks: RefCell::new(HashMap::new()),
            ready: Arc::new(Mutex::new(ReadyQueue::default())),
        }
    }

    fn spawn(&self, future: BoxedLocalTask) {
        let id = self.next_task_id.get();
        self.next_task_id.set(id.wrapping_add(1));
        self.spawned_count.set(self.spawned_count.get() + 1);
        self.tasks.borrow_mut().insert(id, future);
        self.ready.lock().push(id);
    }

    fn drain_tasks(&self) {
        loop {
            let batch: Vec<BoxedLocalTask> = {
                let mut tasks = self.tasks.borrow_mut();
                if tasks.is_empty() {
                    break;
                }
                tasks.drain().map(|(_, task)| task).collect()
            };
            self.ready.lock().clear();
            // Drop outside any `RefCell` borrow so task destructors may safely
            // inspect the clock or drop `FakeSleep`s.
            drop(batch);
        }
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
            self.polling_task.set(true);
            let poll_guard = PollingTaskGuard(&self.polling_task);
            let outcome = task.as_mut().poll(&mut cx);
            drop(poll_guard);
            if outcome.is_pending() {
                self.tasks.borrow_mut().insert(task_id, task);
            } else {
                // Drop completed task outside any borrow.
                drop(task);
            }
        }
        panic!(
            "FakeRuntime::run_until_stalled exceeded {MAX_STALLED_POLLS} polls \
             (possible infinite self-wake loop; pending tasks: {}, pending timers: {})",
            self.tasks.borrow().len(),
            self.clock.pending_timers(),
        );
    }
}

thread_local! {
    static CURRENT_CONTEXT: RefCell<Option<Rc<FakeContext>>> = const { RefCell::new(None) };
}

fn current_context(caller: &str) -> Rc<FakeContext> {
    CURRENT_CONTEXT.with(|slot| {
        slot.borrow().clone().unwrap_or_else(|| {
            panic!("{caller} called outside FakeRuntime::enter(...) / FakeLocalRuntime::enter(...)")
        })
    })
}

fn try_current_context() -> Option<Rc<FakeContext>> {
    CURRENT_CONTEXT
        .try_with(|slot| slot.borrow().clone())
        .ok()
        .flatten()
}

/// Control handle exposed inside [`FakeRuntime::enter`] and
/// [`FakeLocalRuntime::enter`].
pub(crate) struct FakeHandle {
    ctx: Rc<FakeContext>,
}

impl FakeHandle {
    /// Return the current virtual monotonic instant.
    pub(crate) fn now(&self) -> Instant {
        self.ctx.clock.now()
    }

    /// Return the current virtual UTC wall-clock time.
    pub(crate) fn system_time(&self) -> SystemTime {
        self.ctx.clock.system_time()
    }

    /// Return the current virtual UTC wall-clock time as a [`UnixTime`].
    pub(crate) fn unix_time(&self) -> UnixTime {
        self.ctx.clock.unix_time()
    }

    /// Set the virtual UTC wall-clock time directly without altering monotonic
    /// time or waking monotonic timers.
    pub(crate) fn set_system_time(&self, time: SystemTime) {
        self.ctx.clock.set_system_time(time);
    }

    /// Jump the virtual UTC wall-clock time forward by `delta` without altering
    /// monotonic time or waking monotonic timers.
    pub(crate) fn advance_system_time(&self, delta: Duration) -> SystemTime {
        self.ctx.clock.advance_system_time(delta)
    }

    /// Jump the virtual UTC wall-clock time backward by `delta` without
    /// altering monotonic time or waking monotonic timers.
    pub(crate) fn rewind_system_time(&self, delta: Duration) -> SystemTime {
        self.ctx.clock.rewind_system_time(delta)
    }

    /// Return how many times `RuntimeCompletion::now` sampled this context.
    pub(crate) fn mono_reads(&self) -> u64 {
        self.ctx.clock.mono_reads()
    }

    /// Return how many times `RuntimeCompletion::system_time` sampled this
    /// context.
    pub(crate) fn wall_reads(&self) -> u64 {
        self.ctx.clock.wall_reads()
    }

    /// Reseed the deterministic virtual entropy source active in this context.
    pub(crate) fn set_entropy_seed(&self, seed: u64) {
        self.ctx.clock.set_entropy_seed(seed);
    }

    /// Inject (or clear) an OS entropy failure for this context.
    pub(crate) fn fail_entropy(&self, error: Option<AioductError>) {
        self.ctx.clock.fail_entropy(error);
    }

    /// Return how many times virtual entropy was sampled in this context.
    pub(crate) fn entropy_reads(&self) -> u64 {
        self.ctx.clock.entropy_reads()
    }

    /// Return total virtual time elapsed since this context was entered.
    pub(crate) fn elapsed(&self) -> Duration {
        self.ctx.clock.elapsed()
    }

    /// Return a cloneable handle to the underlying [`FakeClock`].
    pub(crate) fn clock(&self) -> FakeClock {
        self.ctx.clock.clone()
    }

    /// Advance virtual time by `duration` and wake expired timers (without
    /// polling spawned tasks).
    pub(crate) fn advance(&self, duration: Duration) -> Instant {
        self.ctx.clock.advance(duration)
    }

    /// Advance virtual time to at least `instant` and wake expired timers
    /// (without polling spawned tasks).
    pub(crate) fn advance_to(&self, instant: Instant) -> Duration {
        self.ctx.clock.advance_to(instant)
    }

    /// Poll all currently ready spawned tasks until none remain ready.
    pub(crate) fn run_until_stalled(&self) {
        self.ctx.run_until_stalled();
    }

    /// Poll all currently ready spawned tasks on the active fake runtime context.
    pub(crate) fn run_current_until_stalled() {
        current_context("FakeHandle::run_current_until_stalled").run_until_stalled();
    }

    /// Advance virtual time by `duration` and drive all woken spawned tasks
    /// until stalled.
    pub(crate) fn advance_and_drive(&self, duration: Duration) -> Instant {
        let now = self.ctx.clock.advance(duration);
        self.ctx.run_until_stalled();
        now
    }

    /// Jump directly to the earliest registered timer deadline, wake it, and
    /// drive all ready spawned tasks until stalled.
    ///
    /// Returns `Some(delta)` jumped, or `None` if no reachable timer is
    /// registered.
    pub(crate) fn advance_to_next_timer(&self) -> Option<Duration> {
        let deadline = self.ctx.clock.next_deadline()?;
        let delta = self.ctx.clock.advance_to(deadline);
        self.ctx.run_until_stalled();
        Some(delta)
    }

    /// Return the number of currently registered pending timers.
    pub(crate) fn pending_timers(&self) -> usize {
        self.ctx.clock.pending_timers()
    }

    /// Return the total number of tasks spawned via `spawn_send` and
    /// `spawn_local` in this context.
    pub(crate) fn spawned_count(&self) -> usize {
        self.ctx.spawned_count.get()
    }

    /// Return the number of spawned tasks still unfinished in this context.
    pub(crate) fn pending_tasks(&self) -> usize {
        self.ctx.tasks.borrow().len()
    }

    /// Poll `future` and run spawned tasks until `future` completes or stalls
    /// without advancing virtual time.
    ///
    /// # Panics
    ///
    /// Panics if `future` self-wakes more than [`MAX_BLOCK_ON_STEPS`] times
    /// without completing or stalling.
    pub(crate) fn poll_until_stalled<F: Future>(&self, mut future: Pin<&mut F>) -> Poll<F::Output> {
        let root_ready = Arc::new(RootWaker(AtomicBool::new(true)));
        let root_waker = Waker::from(Arc::clone(&root_ready));
        let mut cx = Context::from_waker(&root_waker);

        for _ in 0..MAX_BLOCK_ON_STEPS {
            if root_ready.0.swap(false, Ordering::AcqRel)
                && let Poll::Ready(output) = future.as_mut().poll(&mut cx)
            {
                return Poll::Ready(output);
            }

            self.ctx.run_until_stalled();

            if !root_ready.0.load(Ordering::Acquire) {
                return Poll::Pending;
            }
        }

        panic!(
            "FakeHandle::poll_until_stalled exceeded {MAX_BLOCK_ON_STEPS} steps \
             (possible infinite self-wake loop; pending tasks: {}, pending timers: {})",
            self.pending_tasks(),
            self.pending_timers(),
        );
    }

    /// Drive `future` to completion on the current thread's deterministic
    /// executor, auto-advancing virtual time to the next pending timer whenever
    /// all tasks stall.
    ///
    /// # Panics
    ///
    /// Panics with a diagnostic if `future` stalls with no ready tasks and no
    /// reachable pending timers, or if the loop exceeds [`MAX_BLOCK_ON_STEPS`].
    pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let root_ready = Arc::new(RootWaker(AtomicBool::new(true)));
        let root_waker = Waker::from(Arc::clone(&root_ready));
        let mut cx = Context::from_waker(&root_waker);

        for _ in 0..MAX_BLOCK_ON_STEPS {
            if root_ready.0.swap(false, Ordering::AcqRel)
                && let Poll::Ready(output) = future.as_mut().poll(&mut cx)
            {
                return output;
            }

            self.ctx.run_until_stalled();

            if root_ready.0.load(Ordering::Acquire) {
                continue;
            }

            if let Some(deadline) = self.ctx.clock.next_deadline() {
                self.ctx.clock.advance_to(deadline);
                continue;
            }

            panic!(
                "FakeRuntime::block_on stalled: root future is Pending with no ready tasks \
                 and no reachable pending timers (pending tasks: {}, pending timers: {})",
                self.pending_tasks(),
                self.pending_timers(),
            );
        }

        panic!(
            "FakeRuntime::block_on exceeded {MAX_BLOCK_ON_STEPS} steps \
             (possible infinite self-wake or zero-delay timer loop; \
             pending tasks: {}, pending timers: {})",
            self.pending_tasks(),
            self.pending_timers(),
        );
    }
}

fn enter_context<T>(f: impl FnOnce(&FakeHandle) -> T) -> T {
    struct RestoreContextGuard {
        previous: Option<Rc<FakeContext>>,
        _clock_hook: crate::clock::TestClockGuard,
        _entropy_hook: crate::entropy::TestEntropyGuard,
    }

    impl Drop for RestoreContextGuard {
        fn drop(&mut self) {
            let _ = CURRENT_CONTEXT.try_with(|slot| {
                *slot.borrow_mut() = self.previous.take();
            });
        }
    }

    struct DrainTasksGuard {
        ctx: Rc<FakeContext>,
    }

    impl Drop for DrainTasksGuard {
        fn drop(&mut self) {
            self.ctx.drain_tasks();
        }
    }

    let ctx = Rc::new(FakeContext::new());
    let clock_for_nanos = ctx.clock.clone();
    let clock_for_instant = ctx.clock.clone();
    let clock_hook = crate::clock::install_test_clock_with_instant(
        Arc::new(move || clock_for_nanos.now_nanos()),
        Arc::new(move || clock_for_instant.now()),
    );
    let entropy_for_hook = ctx.clock.clone();
    let entropy_hook = crate::entropy::install_test_entropy(Arc::new(move |dest| {
        entropy_for_hook.fill_entropy(dest)
    }));
    let previous = CURRENT_CONTEXT.with(|slot| slot.borrow_mut().replace(Rc::clone(&ctx)));

    // Drop order: `_drain` drops first while `ctx` is still installed, then
    // `_restore` restores the previous context, clock hook, and entropy hook
    // even if a task destructor panics.
    let _restore = RestoreContextGuard {
        previous,
        _clock_hook: clock_hook,
        _entropy_hook: entropy_hook,
    };
    let _drain = DrainTasksGuard {
        ctx: Rc::clone(&ctx),
    };
    let handle = FakeHandle { ctx };
    f(&handle)
}

/// Poll `future` to completion while waiting on external OS I/O or off-executor
/// worker threads without auto-advancing the active `FakeRuntime` virtual
/// clock.
#[cfg(feature = "dns")]
pub(crate) fn poll_external_io<F: Future>(future: F) -> F::Output {
    struct Signal {
        ready: std::sync::Mutex<bool>,
        condvar: std::sync::Condvar,
    }
    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            *self.ready.lock().unwrap() = true;
            self.condvar.notify_one();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            *self.ready.lock().unwrap() = true;
            self.condvar.notify_one();
        }
    }

    let signal = Arc::new(Signal {
        ready: std::sync::Mutex::new(false),
        condvar: std::sync::Condvar::new(),
    });
    let waker = Waker::from(Arc::clone(&signal));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        *signal.ready.lock().unwrap() = false;
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
        let mut ready = signal.ready.lock().unwrap();
        while !*ready {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("external I/O future did not complete within 5s");
            let (guard, timeout) = signal.condvar.wait_timeout(ready, remaining).unwrap();
            ready = guard;
            assert!(
                !timeout.timed_out() || *ready,
                "external I/O future timed out waiting for external wakeup"
            );
        }
    }
}

/// Drive an in-memory async future to completion inside a fresh deterministic
/// [`FakeRuntime`] context without requiring a real OS executor.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    enter_context(|rt| rt.block_on(future))
}

fn block_on_active_or_new<F: Future>(future: F) -> Result<F::Output, AioductError> {
    if let Some(ctx) = try_current_context() {
        if ctx.polling_task.get() {
            return Err(AioductError::BlockingInAsyncRuntime);
        }
        let handle = FakeHandle { ctx };
        Ok(handle.block_on(future))
    } else {
        Ok(enter_context(|rt| rt.block_on(future)))
    }
}

// ── FakeRuntime (SendMode) & FakeLocalRuntime (LocalMode) ────────────────────

/// Deterministic `SendMode` test runtime implementing [`RuntimeCompletion`] and
/// [`RuntimePoll`].
///
/// Shares the thread-scoped [`FakeContext`] with [`FakeLocalRuntime`].
pub(crate) struct FakeRuntime;

impl FakeRuntime {
    /// Enter a thread-scoped deterministic virtual-clock and executor context.
    ///
    /// Automatically hooks [`crate::observer::Instant`],
    /// [`crate::clock::monotonic_nanos`], and [`crate::entropy::fill_os_random`]
    /// to this context's [`FakeClock`], and restores any enclosing context on
    /// exit or panic unwind.
    pub(crate) fn enter<T>(f: impl FnOnce(&FakeHandle) -> T) -> T {
        enter_context(f)
    }
}

impl RuntimeCompletion for FakeRuntime {
    type Mode = SendMode;
    type Sleep = FakeSleep;

    fn now() -> Instant {
        current_context("FakeRuntime::now").clock.read_now()
    }

    fn system_time() -> SystemTime {
        current_context("FakeRuntime::system_time")
            .clock
            .read_system_time()
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        current_context("FakeRuntime::sleep").clock.sleep(duration)
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        current_context("FakeRuntime::sleep_until")
            .clock
            .sleep_until(deadline)
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        block_on_active_or_new(future)
    }
}

impl RuntimePoll for FakeRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        current_context("FakeRuntime::spawn_send").spawn(Box::pin(future));
    }
}

/// Zero-size `hyper::rt::{Read, Write}` stream used by [`NoopSendConnector`].
pub(crate) struct NoopSendStream;

impl hyper::rt::Read for NoopSendStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl hyper::rt::Write for NoopSendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl crate::runtime::SocketConfig for NoopSendStream {
    fn set_keepalive(
        &self,
        _time: Duration,
        _interval: Option<Duration>,
        _retries: Option<u32>,
    ) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runtime-agnostic [`ConnectorSend`] stub for unit tests that construct an
/// `HttpEngine<FakeRuntime, NoopSendConnector>` without touching real sockets.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NoopSendConnector;

impl crate::runtime::ConnectorSend for NoopSendConnector {
    type Stream = NoopSendStream;

    async fn connect(
        &self,
        _addr: std::net::SocketAddr,
        lifetime: crate::runtime::TransportLifetime,
    ) -> std::io::Result<Self::Stream> {
        let err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "noop test connector");
        lifetime.finish(Err(std::io::Error::new(err.kind(), err.to_string())));
        Err(err)
    }
}

/// Deterministic `LocalMode` test runtime implementing [`RuntimeCompletion`]
/// and [`RuntimeLocal`].
///
/// Shares the exact same thread-scoped [`FakeContext`] as [`FakeRuntime`].
pub(crate) struct FakeLocalRuntime;

impl FakeLocalRuntime {
    /// Enter a thread-scoped deterministic virtual-clock and executor context.
    pub(crate) fn enter<T>(f: impl FnOnce(&FakeHandle) -> T) -> T {
        enter_context(f)
    }
}

impl RuntimeCompletion for FakeLocalRuntime {
    type Mode = LocalMode;
    type Sleep = FakeSleep;

    fn now() -> Instant {
        current_context("FakeLocalRuntime::now").clock.read_now()
    }

    fn system_time() -> SystemTime {
        current_context("FakeLocalRuntime::system_time")
            .clock
            .read_system_time()
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        current_context("FakeLocalRuntime::sleep")
            .clock
            .sleep(duration)
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        current_context("FakeLocalRuntime::sleep_until")
            .clock
            .sleep_until(deadline)
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        block_on_active_or_new(future)
    }
}

impl RuntimeLocal for FakeLocalRuntime {
    fn spawn_local<F: Future<Output = ()> + 'static>(future: F) {
        current_context("FakeLocalRuntime::spawn_local").spawn(Box::pin(future));
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::future::poll_fn;
    use std::pin::pin;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::Duration;

    use super::{FakeClock, FakeLocalRuntime, FakeRuntime};
    use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};

    struct FlagWaker(Arc<AtomicBool>);

    impl Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn fake_clock_advance_waker_replacement_and_drop_cleanup() {
        let clock = FakeClock::new();
        let t0 = clock.now();
        assert_eq!(clock.elapsed(), Duration::ZERO);
        assert_eq!(clock.now_nanos(), 0);
        assert_eq!(clock.next_deadline(), None);
        assert_eq!(clock.pending_timers(), 0);

        // Zero-duration sleep and past-deadline sleep_until resolve immediately.
        let mut cx_noop = Context::from_waker(Waker::noop());
        assert!(
            pin!(clock.sleep(Duration::ZERO))
                .poll(&mut cx_noop)
                .is_ready()
        );
        assert!(pin!(clock.sleep_until(t0)).poll(&mut cx_noop).is_ready());
        assert_eq!(clock.pending_timers(), 0);

        // Register a sleep, then replace its waker before expiry.
        let mut sleep = pin!(clock.sleep(Duration::from_millis(50)));
        let first_woken = Arc::new(AtomicBool::new(false));
        let first_waker = Waker::from(Arc::new(FlagWaker(Arc::clone(&first_woken))));
        let mut cx1 = Context::from_waker(&first_waker);
        assert!(sleep.as_mut().poll(&mut cx1).is_pending());
        assert_eq!(clock.pending_timers(), 1);
        assert_eq!(clock.next_deadline(), Some(t0 + Duration::from_millis(50)));

        let second_woken = Arc::new(AtomicBool::new(false));
        let second_waker = Waker::from(Arc::new(FlagWaker(Arc::clone(&second_woken))));
        let mut cx2 = Context::from_waker(&second_waker);
        assert!(sleep.as_mut().poll(&mut cx2).is_pending());
        assert_eq!(clock.pending_timers(), 1);

        // Advancing to a past instant is a no-op.
        assert_eq!(clock.advance_to(t0), Duration::ZERO);

        clock.advance(Duration::from_millis(49));
        assert!(!first_woken.load(Ordering::SeqCst));
        assert!(!second_woken.load(Ordering::SeqCst));

        clock.advance(Duration::from_millis(1));
        assert!(!first_woken.load(Ordering::SeqCst));
        assert!(second_woken.load(Ordering::SeqCst));
        assert_eq!(clock.pending_timers(), 0);
        assert_eq!(clock.now_nanos(), 50_000_000);
        assert!(sleep.as_mut().poll(&mut cx2).is_ready());

        // Dropping a registered pending sleep deregisters it immediately.
        {
            let mut cancelled = pin!(clock.sleep(Duration::from_secs(10)));
            assert!(cancelled.as_mut().poll(&mut cx_noop).is_pending());
            assert_eq!(clock.pending_timers(), 1);
        }
        assert_eq!(clock.pending_timers(), 0);
        assert_eq!(clock.next_deadline(), None);
    }

    #[test]
    fn fake_clock_handles_duration_max_safely_and_reentrant_waker_without_deadlock() {
        let clock = FakeClock::new();
        let mut cx_noop = Context::from_waker(Waker::noop());

        // `sleep(Duration::MAX)` must never panic or spuriously complete, and
        // must clean up on drop.
        {
            let mut forever = pin!(clock.sleep(Duration::MAX));
            assert!(forever.as_mut().poll(&mut cx_noop).is_pending());
            assert_eq!(clock.pending_timers(), 1);
            assert_eq!(clock.next_deadline(), None);
        }
        assert_eq!(clock.pending_timers(), 0);

        // Re-entrant waker reads the clock and registers a new timer inside `wake()`.
        struct ReentrantWaker {
            clock: FakeClock,
            reentered: Arc<AtomicBool>,
        }

        impl Wake for ReentrantWaker {
            fn wake(self: Arc<Self>) {
                let _now = self.clock.now();
                let mut follow_up = pin!(self.clock.sleep(Duration::from_secs(1)));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(follow_up.as_mut().poll(&mut cx).is_pending());
                self.reentered.store(true, Ordering::SeqCst);
            }
        }

        let reentered = Arc::new(AtomicBool::new(false));
        let reentrant_waker = Waker::from(Arc::new(ReentrantWaker {
            clock: clock.clone(),
            reentered: Arc::clone(&reentered),
        }));
        let mut cx = Context::from_waker(&reentrant_waker);
        let mut timer = pin!(clock.sleep(Duration::from_secs(1)));
        assert!(timer.as_mut().poll(&mut cx).is_pending());

        clock.advance(Duration::from_secs(1));
        assert!(reentered.load(Ordering::SeqCst));
        assert_eq!(clock.pending_timers(), 0);

        // Re-entrant `Waker::drop` during both waker replacement (`poll`) and
        // cancellation (`drop`) reads clock and virtual entropy without deadlocking.
        struct ReentrantDropWaker {
            clock: FakeClock,
            dropped: Arc<AtomicBool>,
            woken: Arc<AtomicBool>,
        }

        impl Wake for ReentrantDropWaker {
            fn wake(self: Arc<Self>) {
                self.woken.store(true, Ordering::SeqCst);
            }
        }

        impl Drop for ReentrantDropWaker {
            fn drop(&mut self) {
                let _now = self.clock.now();
                let mut buf = [0u8; 8];
                self.clock.fill_entropy(&mut buf).unwrap();
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        {
            let dropped_on_replace = Arc::new(AtomicBool::new(false));
            let woken_on_replace = Arc::new(AtomicBool::new(false));
            let dropped_on_cancel = Arc::new(AtomicBool::new(false));
            let woken_on_cancel = Arc::new(AtomicBool::new(false));
            {
                let mut sleep = pin!(clock.sleep(Duration::from_secs(10)));
                {
                    let w1 = Waker::from(Arc::new(ReentrantDropWaker {
                        clock: clock.clone(),
                        dropped: Arc::clone(&dropped_on_replace),
                        woken: Arc::clone(&woken_on_replace),
                    }));
                    let mut cx1 = Context::from_waker(&w1);
                    assert!(sleep.as_mut().poll(&mut cx1).is_pending());
                }
                {
                    let w2 = Waker::from(Arc::new(ReentrantDropWaker {
                        clock: clock.clone(),
                        dropped: Arc::clone(&dropped_on_cancel),
                        woken: Arc::clone(&woken_on_cancel),
                    }));
                    let mut cx2 = Context::from_waker(&w2);
                    assert!(sleep.as_mut().poll(&mut cx2).is_pending());
                }
                assert!(dropped_on_replace.load(Ordering::SeqCst));
                assert!(!woken_on_replace.load(Ordering::SeqCst));
            }
            assert!(dropped_on_cancel.load(Ordering::SeqCst));
            assert!(!woken_on_cancel.load(Ordering::SeqCst));
        }
        assert_eq!(clock.pending_timers(), 0);

        // Advancing by `Duration::MAX` clamps safely without panicking and fires
        // finite timers.
        let mut finite = pin!(clock.sleep(Duration::from_secs(3600)));
        assert!(finite.as_mut().poll(&mut cx_noop).is_pending());
        let _ = clock.advance(Duration::MAX);
        assert!(finite.as_mut().poll(&mut cx_noop).is_ready());
        assert_eq!(clock.pending_timers(), 0);
    }

    #[test]
    fn fake_runtime_and_fake_local_runtime_share_context_and_drive_tasks() {
        FakeLocalRuntime::enter(|rt| {
            let start = rt.now();
            assert_eq!(FakeRuntime::now(), start);
            assert_eq!(FakeLocalRuntime::now(), start);

            let send_done = Arc::new(AtomicBool::new(false));
            let send_flag = Arc::clone(&send_done);
            FakeRuntime::spawn_send(async move {
                FakeRuntime::sleep(Duration::from_secs(2)).await;
                send_flag.store(true, Ordering::SeqCst);
            });

            // `!Send` Rc<Cell<_>> task proves `FakeLocalRuntime` requires no `Send`.
            let local_done = Rc::new(Cell::new(false));
            let local_flag = Rc::clone(&local_done);
            FakeLocalRuntime::spawn_local(async move {
                FakeLocalRuntime::sleep_until(FakeLocalRuntime::now() + Duration::from_secs(5))
                    .await;
                local_flag.set(true);
            });

            assert_eq!(rt.spawned_count(), 2);
            assert_eq!(rt.pending_tasks(), 2);

            rt.run_until_stalled();
            assert!(!send_done.load(Ordering::SeqCst));
            assert!(!local_done.get());
            assert_eq!(rt.pending_timers(), 2);

            assert_eq!(rt.advance_to_next_timer(), Some(Duration::from_secs(2)));
            assert!(send_done.load(Ordering::SeqCst));
            assert!(!local_done.get());
            assert_eq!(rt.pending_tasks(), 1);

            let after = rt.advance_and_drive(Duration::from_secs(3));
            assert_eq!(after, start + Duration::from_secs(5));
            assert_eq!(rt.elapsed(), Duration::from_secs(5));
            assert!(local_done.get());
            assert_eq!(rt.pending_tasks(), 0);
            assert_eq!(rt.pending_timers(), 0);
            assert_eq!(rt.advance_to_next_timer(), None);
        });
    }

    #[test]
    fn block_on_drives_spawned_tasks_and_auto_advances_timers() {
        let out = FakeRuntime::block_on(async {
            let t0 = FakeRuntime::now();
            let (tx, rx) = futures_channel::oneshot::channel();
            FakeRuntime::spawn_send(async move {
                FakeRuntime::sleep(Duration::from_secs(7)).await;
                let _ = tx.send(FakeRuntime::now().duration_since(t0));
            });
            rx.await.unwrap()
        })
        .unwrap();
        assert_eq!(out, Duration::from_secs(7));

        let local_out = FakeLocalRuntime::block_on(async {
            let t0 = FakeLocalRuntime::now();
            FakeLocalRuntime::sleep(Duration::from_millis(250)).await;
            FakeLocalRuntime::now().duration_since(t0)
        })
        .unwrap();
        assert_eq!(local_out, Duration::from_millis(250));

        // Calling `<FakeRuntime as RuntimeCompletion>::block_on` inside an
        // active `FakeRuntime::enter` reuses the active context and clock.
        FakeRuntime::enter(|rt| {
            rt.advance(Duration::from_secs(1));
            let before = rt.now();
            let nested = <FakeRuntime as RuntimeCompletion>::block_on(async {
                FakeRuntime::sleep(Duration::from_secs(4)).await;
                FakeRuntime::now()
            })
            .unwrap();
            assert_eq!(nested.duration_since(before), Duration::from_secs(4));
            assert_eq!(rt.elapsed(), Duration::from_secs(5));
        });
    }

    #[test]
    fn nested_enter_and_panic_unwind_restore_outer_context_and_clock_hook() {
        FakeRuntime::enter(|outer| {
            let outer_clock = outer.clock();
            outer.advance(Duration::from_secs(10));
            let outer_nanos = crate::clock::monotonic_nanos();
            assert_eq!(outer_nanos, 10_000_000_000);

            let inner_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                FakeRuntime::enter(|inner| {
                    // Inner scope starts fresh at 0 ns and spawns an unfinished task.
                    assert_eq!(crate::clock::monotonic_nanos(), 0);
                    inner.advance(Duration::from_millis(5));
                    assert_eq!(crate::clock::monotonic_nanos(), 5_000_000);
                    FakeRuntime::spawn_send(std::future::pending());
                    panic!("simulated inner test failure");
                });
            }));
            assert!(inner_panic.is_err());

            // Outer context and clock test hook are cleanly restored.
            assert_eq!(FakeRuntime::now(), outer_clock.now());
            assert_eq!(crate::clock::monotonic_nanos(), 10_000_000_000);
            assert_eq!(outer.spawned_count(), 0);

            let coarse =
                crate::observer::Instant::now_with(crate::observer::TimingPrecision::Coarse);
            let precise =
                crate::observer::Instant::now_with(crate::observer::TimingPrecision::Precise);
            outer.advance_to(outer.now() + Duration::from_millis(25));
            assert_eq!(coarse.elapsed(), Duration::from_millis(25));
            assert_eq!(precise.elapsed(), Duration::from_millis(25));
            let later_coarse =
                crate::observer::Instant::now_with(crate::observer::TimingPrecision::Coarse);
            let later_precise =
                crate::observer::Instant::now_with(crate::observer::TimingPrecision::Precise);
            assert_eq!(
                later_coarse.duration_since(coarse),
                Duration::from_millis(25)
            );
            assert_eq!(
                later_precise.duration_since(precise),
                Duration::from_millis(25)
            );
        });
    }

    #[test]
    #[should_panic(expected = "FakeRuntime::block_on stalled")]
    fn block_on_panics_with_diagnostic_when_stalled() {
        FakeRuntime::enter(|rt| {
            rt.block_on(std::future::pending::<()>());
        });
    }

    #[test]
    #[should_panic(expected = "FakeRuntime::run_until_stalled exceeded")]
    fn run_until_stalled_guards_against_infinite_self_wake_loop() {
        FakeRuntime::enter(|rt| {
            FakeRuntime::spawn_send(poll_fn(|cx| {
                cx.waker().wake_by_ref();
                Poll::Pending
            }));
            rt.run_until_stalled();
        });
    }

    #[test]
    #[should_panic(expected = "FakeRuntime::block_on exceeded")]
    fn block_on_guards_against_infinite_self_wake_loop() {
        FakeRuntime::enter(|rt| {
            let count = AtomicUsize::new(0);
            rt.block_on(poll_fn(|cx| {
                count.fetch_add(1, Ordering::Relaxed);
                cx.waker().wake_by_ref();
                Poll::Pending::<()>
            }));
        });
    }

    #[test]
    fn poll_until_stalled_stalls_without_advancing_time_and_resumes_on_wake() {
        FakeRuntime::enter(|rt| {
            let (tx, rx) = futures_channel::oneshot::channel::<u32>();
            FakeRuntime::spawn_send(async move {
                FakeRuntime::sleep(Duration::from_millis(25)).await;
                let _ = tx.send(42);
            });
            let mut fut = pin!(rx);

            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert_eq!(rt.elapsed(), Duration::ZERO);
            assert_eq!(rt.pending_timers(), 1);

            rt.advance(Duration::from_millis(25));
            assert_eq!(rt.poll_until_stalled(fut.as_mut()), Poll::Ready(Ok(42)));
            assert_eq!(rt.pending_timers(), 0);
            assert_eq!(rt.pending_tasks(), 0);
        });
    }

    #[test]
    #[should_panic(expected = "FakeHandle::poll_until_stalled exceeded")]
    fn poll_until_stalled_guards_against_infinite_self_wake_loop() {
        FakeRuntime::enter(|rt| {
            let mut fut = pin!(poll_fn(|cx| {
                cx.waker().wake_by_ref();
                Poll::Pending::<()>
            }));
            let _ = rt.poll_until_stalled(fut.as_mut());
        });
    }

    #[test]
    fn reentrant_block_on_from_task_returns_error_and_stale_waker_is_ignored() {
        use std::cell::RefCell;

        FakeRuntime::enter(|rt| {
            // Re-entrant `block_on` from inside a spawned task returns
            // `BlockingInAsyncRuntime` instead of dropping in-flight wakes.
            let nested_result = Arc::new(parking_lot::Mutex::new(None));
            let nested_slot = Arc::clone(&nested_result);
            FakeRuntime::spawn_send(async move {
                let res = FakeRuntime::block_on(async { 1usize });
                *nested_slot.lock() = Some(res);
            });

            // Capture a task's waker, let the task complete, then wake the
            // stale waker and drive the executor cleanly.
            let captured = Rc::new(RefCell::new(None::<Waker>));
            let captured_slot = Rc::clone(&captured);
            FakeLocalRuntime::spawn_local(poll_fn(move |cx| {
                *captured_slot.borrow_mut() = Some(cx.waker().clone());
                Poll::Ready(())
            }));

            rt.run_until_stalled();
            assert!(matches!(
                nested_result.lock().take(),
                Some(Err(crate::error::AioductError::BlockingInAsyncRuntime))
            ));
            let stale_waker = captured.borrow_mut().take().unwrap();
            stale_waker.wake();
            rt.run_until_stalled();
            assert_eq!(rt.pending_tasks(), 0);

            // Sub-second `advance(Duration::MAX)` clamps within 1 us of
            // host `Instant::MAX` without panicking.
            let clock = FakeClock::new();
            clock.advance(Duration::MAX);
            let max_now = clock.now();
            assert!(
                max_now
                    .checked_add(Duration::from_nanos(1))
                    .is_none_or(|next| next == max_now)
            );
            assert!(max_now.checked_add(Duration::from_micros(1)).is_none());
        });
    }

    #[test]
    fn dual_clock_advances_in_lockstep_supports_independent_wall_jumps_and_tracks_reads() {
        use std::time::SystemTime;

        FakeRuntime::enter(|rt| {
            assert_eq!(rt.mono_reads(), 0);
            assert_eq!(rt.wall_reads(), 0);

            let anchor = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
            rt.set_system_time(anchor);
            assert_eq!(rt.system_time(), anchor);
            assert_eq!(rt.unix_time().seconds(), 1_700_000_000);
            // Inspecting via `FakeHandle` does not inflate runtime read counters.
            assert_eq!(rt.mono_reads(), 0);
            assert_eq!(rt.wall_reads(), 0);

            assert_eq!(FakeRuntime::system_time(), anchor);
            assert_eq!(FakeLocalRuntime::system_time(), anchor);
            assert_eq!(rt.wall_reads(), 2);

            let t0 = FakeRuntime::now();
            assert_eq!(FakeLocalRuntime::now(), t0);
            assert_eq!(rt.mono_reads(), 2);

            // Advancing monotonic time advances wall time in lockstep.
            rt.advance(Duration::from_secs(30));
            assert_eq!(rt.elapsed(), Duration::from_secs(30));
            assert_eq!(FakeRuntime::system_time(), anchor + Duration::from_secs(30));
            assert_eq!(rt.wall_reads(), 3);

            // `advance_to` also advances wall time in lockstep.
            let jumped = rt.advance_to(t0 + Duration::from_secs(90));
            assert_eq!(jumped, Duration::from_secs(60));
            assert_eq!(rt.system_time(), anchor + Duration::from_secs(90));

            // Independent wall-clock jump forward and backward leaves monotonic
            // time and registered monotonic timers untouched.
            let mut timer = pin!(FakeRuntime::sleep(Duration::from_secs(10)));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(timer.as_mut().poll(&mut cx).is_pending());

            let forward = rt.advance_system_time(Duration::from_secs(3600));
            assert_eq!(forward, anchor + Duration::from_secs(3690));
            assert_eq!(rt.elapsed(), Duration::from_secs(90));
            assert!(timer.as_mut().poll(&mut cx).is_pending());

            let rewound = rt.rewind_system_time(Duration::from_secs(3650));
            assert_eq!(rewound, anchor + Duration::from_secs(40));
            assert_eq!(rt.elapsed(), Duration::from_secs(90));
            assert!(timer.as_mut().poll(&mut cx).is_pending());

            // Saturating extreme wall-clock jumps exercise both `add_wall_time_saturating`
            // and `sub_wall_time_saturating` binary-search paths without panicking or
            // perturbing monotonic elapsed time.
            rt.set_system_time(anchor);
            let min_wall = rt.rewind_system_time(Duration::MAX);
            assert!(min_wall < anchor);
            assert!(min_wall.checked_sub(Duration::from_secs(1)).is_none());
            assert_eq!(rt.rewind_system_time(Duration::from_nanos(1)), min_wall);
            assert_eq!(rt.rewind_system_time(Duration::from_micros(1)), min_wall);
            assert_eq!(rt.elapsed(), Duration::from_secs(90));
            // Sub-second underflow saturation near platform min wall time.
            let near_min = min_wall
                .checked_add(Duration::from_millis(500))
                .expect("500ms above min wall time");
            rt.set_system_time(near_min);
            assert_eq!(rt.rewind_system_time(Duration::from_millis(700)), min_wall);

            rt.set_system_time(anchor);
            let max_wall = rt.advance_system_time(Duration::MAX);
            assert!(max_wall > anchor);
            assert!(max_wall.checked_add(Duration::from_secs(1)).is_none());
            assert_eq!(rt.advance_system_time(Duration::from_nanos(1)), max_wall);
            assert_eq!(rt.advance_system_time(Duration::from_micros(1)), max_wall);
            assert_eq!(rt.elapsed(), Duration::from_secs(90));
            // Sub-second overflow saturation near platform max wall time.
            let near_max = max_wall
                .checked_sub(Duration::from_millis(500))
                .expect("500ms below max wall time");
            rt.set_system_time(near_max);
            assert_eq!(rt.advance_system_time(Duration::from_millis(700)), max_wall);
        });
    }

    #[test]
    fn virtual_entropy_supports_seeding_fault_injection_reads_and_nested_unwind_restoration() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        use crate::core::entropy::SplitMix64;
        use crate::error::AioductError;

        FakeRuntime::enter(|outer| {
            outer.set_entropy_seed(0x1111_2222);
            assert_eq!(outer.entropy_reads(), 0);

            let mut expected_outer = SplitMix64::new(0x1111_2222);
            let mut buf = [0u8; 16];
            crate::entropy::fill_os_random(&mut buf).unwrap();
            assert_eq!(buf, expected_outer.next_array::<16>());
            assert_eq!(outer.entropy_reads(), 1);

            // Nested context installs its own entropy stream and restores outer
            // cleanly even when unwinding from a panic.
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                FakeLocalRuntime::enter(|inner| {
                    assert_eq!(inner.entropy_reads(), 0);
                    inner.fail_entropy(Some(AioductError::Entropy {
                        os_code: Some(38),
                        message: "nested entropy fail".to_owned(),
                    }));
                    let mut inner_buf = [0u8; 8];
                    assert_eq!(
                        crate::entropy::fill_os_random(&mut inner_buf),
                        Err(AioductError::Entropy {
                            os_code: Some(38),
                            message: "nested entropy fail".to_owned(),
                        })
                    );
                    assert_eq!(inner.entropy_reads(), 1);
                    panic!("deliberate nested entropy unwind");
                });
            }));
            assert!(panicked.is_err());

            // Outer stream resumes uninterrupted from where it left off.
            assert_eq!(outer.entropy_reads(), 1);
            let mut next = [0u8; 16];
            crate::entropy::fill_os_random(&mut next).unwrap();
            assert_eq!(next, expected_outer.next_array::<16>());
            assert_eq!(outer.entropy_reads(), 2);

            // Clearing fault injection restores deterministic generation.
            outer.fail_entropy(Some(AioductError::Entropy {
                os_code: None,
                message: "temporary failure".to_owned(),
            }));
            assert!(crate::entropy::fill_os_random(&mut next).is_err());
            outer.fail_entropy(None);
            crate::entropy::fill_os_random(&mut next).unwrap();
            assert_eq!(next, expected_outer.next_array::<16>());
            assert_eq!(outer.entropy_reads(), 4);
        });
    }

    #[test]
    #[should_panic(expected = "called outside FakeRuntime::enter")]
    fn runtime_methods_panic_clearly_outside_enter() {
        let _ = FakeRuntime::now();
    }
}
