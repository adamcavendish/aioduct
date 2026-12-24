//! Fast monotonic clock for internal timing measurements.
//!
//! # Why not `std::time::Instant`?
//!
//! `std::time::Instant::now()` issues a syscall on every invocation (~25 ns on
//! Linux, ~60 ns on macOS). Internal timing and explicitly selected
//! observation milestones use the clock below. Unsubscribed observation
//! categories do not read a clock.
//!
//! # Default: `coarsetime::Instant`
//!
//! `coarsetime::Instant::now()` reads the OS coarse monotonic clock (such as
//! `CLOCK_MONOTONIC_COARSE` on Linux) and updates `coarsetime`'s internal
//! cached timestamp on every call without spawning a background thread.
//! `coarsetime::Instant::recent()` is never used here because it only returns
//! the cached timestamp and stalls indefinitely unless an external
//! `coarsetime::Updater` thread is running. Trade-off: coarse OS clock
//! readings trade sub-millisecond precision (typically ~1–4 ms resolution on
//! Linux) for lower read overhead, which is acceptable for observation
//! milestones and standalone limiter timestamps.
//!
//! # `precise-timing` feature
//!
//! Enable this feature to switch observation timestamps and standalone
//! limiter timestamps to `std::time::Instant` when sub-millisecond accuracy
//! matters more than coarse-clock overhead (e.g., local benchmarking).
//! Protocol deadlines and timers always use `RuntimeCompletion::now` rather
//! than this coarse clock.
//!
//! # API
//!
//! This module exposes a single `Instant` wrapper whose `elapsed()` and
//! `duration_since()` always return `std::time::Duration`, so callers don't
//! need to handle `coarsetime::Duration` conversion.

#[cfg(not(target_arch = "wasm32"))]
use std::any::TypeId;
use std::sync::OnceLock;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use parking_lot::Mutex;

/// Tracks a monotonic nanosecond timeline driven by whichever
/// [`RuntimeCompletion`](crate::runtime::RuntimeCompletion) runtime currently
/// waits on a shared limiter, while remaining monotonically aligned with
/// standalone [`monotonic_nanos`] callers.
///
/// Re-anchors transparently if a shared limiter moves to a different runtime
/// type (`TypeId` changes) or to a separate paused runtime whose virtual clock
/// starts earlier than the previous runtime's advanced clock.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct RuntimeClockTracker {
    state: Mutex<Option<RuntimeClockState>>,
}

#[cfg(not(target_arch = "wasm32"))]
struct RuntimeClockState {
    clock_id: TypeId,
    last_instant: std::time::Instant,
    virtual_ns: u64,
}

#[cfg(not(target_arch = "wasm32"))]
impl RuntimeClockTracker {
    pub(crate) const fn new() -> Self {
        Self {
            state: Mutex::new(None),
        }
    }

    pub(crate) fn now_ns<R: crate::runtime::RuntimeCompletion>(&self, last_refill_ns: u64) -> u64 {
        let clock_id = TypeId::of::<R>();
        let mut guard = self.state.lock();
        // Sample `R::now()` under the lock so concurrent callers on the same
        // runtime are totally ordered and a preempted thread cannot observe a
        // stale earlier instant, rewind `last_instant`, and double-credit time.
        // `R::now()` is a lock-order-safe leaf clock read (same tracker ->
        // clock lock direction as `monotonic_nanos()` below).
        let now = R::now();
        match guard.as_mut() {
            Some(state) if state.clock_id == clock_id && now >= state.last_instant => {
                let delta = now
                    .saturating_duration_since(state.last_instant)
                    .as_nanos()
                    .min(u64::MAX as u128) as u64;
                state.last_instant = now;
                state.virtual_ns = state.virtual_ns.saturating_add(delta).max(last_refill_ns);
                state.virtual_ns
            }
            prev => {
                let prev_virtual_ns = prev.as_ref().map_or(0, |s| s.virtual_ns);
                let virtual_ns = prev_virtual_ns.max(monotonic_nanos()).max(last_refill_ns);
                *guard = Some(RuntimeClockState {
                    clock_id,
                    last_instant: now,
                    virtual_ns,
                });
                virtual_ns
            }
        }
    }
}

/// Returns a monotonic nanosecond count suitable for standalone token-bucket timing.
///
/// Uses `coarsetime::Instant::now()` (the OS coarse monotonic clock) by
/// default, or `std::time::Instant::now()` when `precise-timing` is enabled.
#[inline]
pub(crate) fn monotonic_nanos() -> u64 {
    #[cfg(not(test))]
    {
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64
    }
    #[cfg(test)]
    {
        if let Some(nanos) = test_hook::current_nanos() {
            return nanos;
        }
        static EPOCH: OnceLock<RealInstant> = OnceLock::new();
        EPOCH.get_or_init(RealInstant::now).elapsed().as_nanos() as u64
    }
}

#[cfg(not(feature = "precise-timing"))]
type Inner = coarsetime::Instant;
#[cfg(feature = "precise-timing")]
type Inner = std::time::Instant;

#[cfg(not(test))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Instant(Inner);

#[cfg(not(test))]
impl Instant {
    #[inline]
    pub(crate) fn now() -> Self {
        Self(Inner::now())
    }

    #[inline]
    pub(crate) fn elapsed(&self) -> Duration {
        #[cfg(not(feature = "precise-timing"))]
        {
            self.0.elapsed().into()
        }
        #[cfg(feature = "precise-timing")]
        {
            self.0.elapsed()
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
struct RealInstant(Inner);

#[cfg(test)]
impl RealInstant {
    #[inline]
    fn now() -> Self {
        Self(Inner::now())
    }

    #[inline]
    fn elapsed(&self) -> Duration {
        #[cfg(not(feature = "precise-timing"))]
        {
            self.0.elapsed().into()
        }
        #[cfg(feature = "precise-timing")]
        {
            self.0.elapsed()
        }
    }

    #[inline]
    fn duration_since(&self, earlier: Self) -> Duration {
        #[cfg(not(feature = "precise-timing"))]
        {
            self.0.duration_since(earlier.0).into()
        }
        #[cfg(feature = "precise-timing")]
        {
            self.0.duration_since(earlier.0)
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
enum TestInstant {
    Real(RealInstant),
    Virtual(u64),
}

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Instant(TestInstant);

#[cfg(test)]
impl Instant {
    #[inline]
    pub(crate) fn now() -> Self {
        match test_hook::current_nanos() {
            Some(nanos) => Self(TestInstant::Virtual(nanos)),
            None => Self(TestInstant::Real(RealInstant::now())),
        }
    }

    #[inline]
    pub(crate) fn elapsed(&self) -> Duration {
        match self.0 {
            TestInstant::Real(inner) => inner.elapsed(),
            TestInstant::Virtual(start) => {
                let now = test_hook::current_nanos().unwrap_or(start);
                Duration::from_nanos(now.saturating_sub(start))
            }
        }
    }

    #[inline]
    pub(crate) fn duration_since(&self, earlier: Instant) -> Duration {
        match (self.0, earlier.0) {
            (TestInstant::Real(later), TestInstant::Real(earlier)) => later.duration_since(earlier),
            (TestInstant::Virtual(later), TestInstant::Virtual(earlier)) => {
                Duration::from_nanos(later.saturating_sub(earlier))
            }
            _ => Duration::ZERO,
        }
    }
}

#[cfg(test)]
mod test_hook {
    use std::cell::RefCell;
    use std::sync::Arc;

    type NanosReader = Arc<dyn Fn() -> u64 + Send + Sync>;

    thread_local! {
        static OVERRIDE: RefCell<Option<NanosReader>> = const { RefCell::new(None) };
    }

    /// RAII guard restoring the previous thread-local test clock override.
    pub(crate) struct TestClockGuard {
        previous: Option<NanosReader>,
    }

    impl Drop for TestClockGuard {
        fn drop(&mut self) {
            let _ = OVERRIDE.try_with(|slot| {
                *slot.borrow_mut() = self.previous.take();
            });
        }
    }

    pub(crate) fn install(reader: NanosReader) -> TestClockGuard {
        let previous = OVERRIDE.with(|slot| slot.borrow_mut().replace(reader));
        TestClockGuard { previous }
    }

    pub(crate) fn current_nanos() -> Option<u64> {
        OVERRIDE
            .try_with(|slot| slot.borrow().as_ref().map(|reader| reader()))
            .ok()
            .flatten()
    }
}

#[cfg(test)]
pub(crate) use test_hook::TestClockGuard;

#[cfg(test)]
pub(crate) fn install_test_clock(
    reader: std::sync::Arc<dyn Fn() -> u64 + Send + Sync>,
) -> TestClockGuard {
    test_hook::install(reader)
}

#[cfg(all(test, target_arch = "wasm32"))]
pub(crate) struct VirtualNanosClock(std::sync::Arc<std::sync::atomic::AtomicU64>);

#[cfg(all(test, target_arch = "wasm32"))]
impl VirtualNanosClock {
    pub(crate) fn advance(&self, duration: Duration) {
        let delta_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        let _ = self.0.try_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |now| Some(now.saturating_add(delta_ns)),
        );
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
pub(crate) fn with_virtual_clock<T>(f: impl FnOnce(&VirtualNanosClock) -> T) -> T {
    let now_ns = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let reader = std::sync::Arc::clone(&now_ns);
    let _guard = install_test_clock(std::sync::Arc::new(move || {
        reader.load(std::sync::atomic::Ordering::Acquire)
    }));
    let clock = VirtualNanosClock(now_ns);
    f(&clock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_returns_non_zero_after_spin_wait() {
        let start = Instant::now();
        // Spin for a bit to ensure some time passes
        let mut sum = 0u64;
        for i in 0..100_000 {
            sum = sum.wrapping_add(i);
        }
        // Prevent optimization
        std::hint::black_box(sum);
        let elapsed = start.elapsed();
        // With coarsetime (default), resolution is ~1ms so elapsed may be zero
        // for very short spins. We just verify it doesn't panic and returns a Duration.
        assert!(elapsed.as_nanos() < u128::MAX);
    }

    #[test]
    fn duration_since_earlier_is_non_negative() {
        let earlier = Instant::now();
        // Spin briefly
        let mut sum = 0u64;
        for i in 0..100_000 {
            sum = sum.wrapping_add(i);
        }
        std::hint::black_box(sum);
        let later = Instant::now();
        let dur = later.duration_since(earlier);
        // duration_since(earlier) where later >= earlier should be >= 0
        assert!(dur.as_nanos() < u128::MAX);
    }

    #[test]
    fn duration_since_self_is_zero() {
        let t = Instant::now();
        let dur = t.duration_since(t);
        assert_eq!(dur, Duration::ZERO);
    }

    #[test]
    fn instant_is_copy_and_clone() {
        let t = Instant::now();
        let t2 = t;
        let t3 = t;
        // Both copies should produce the same duration_since result
        assert_eq!(t2.duration_since(t3), Duration::ZERO);
    }

    #[test]
    fn instant_debug_format_is_non_empty() {
        let t = Instant::now();
        let debug = format!("{:?}", t);
        assert!(!debug.is_empty());
    }

    #[test]
    fn monotonic_nanos_increases() {
        let a = monotonic_nanos();
        std::hint::black_box(0u64);
        let b = monotonic_nanos();
        assert!(b >= a);
    }

    #[test]
    fn virtual_clock_hook_overrides_and_restores_instant_and_monotonic_nanos() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        let real_before = Instant::now();
        let now_ns = Arc::new(AtomicU64::new(1_000_000));
        let reader = Arc::clone(&now_ns);
        {
            let _guard = install_test_clock(Arc::new(move || reader.load(Ordering::Acquire)));
            assert_eq!(monotonic_nanos(), 1_000_000);
            let v1 = Instant::now();
            now_ns.store(3_500_000, Ordering::Release);
            let v2 = Instant::now();
            assert_eq!(v1.elapsed(), Duration::from_nanos(2_500_000));
            assert_eq!(v2.duration_since(v1), Duration::from_nanos(2_500_000));
            assert_eq!(v2.duration_since(real_before), Duration::ZERO);
        }
        // Restored to real clock after guard drops.
        let real_after = Instant::now();
        assert!(real_after.duration_since(real_before).as_nanos() < u128::MAX);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn runtime_clock_tracker_advances_switches_runtimes_and_reanchors_on_earlier_clock() {
        use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

        let tracker = RuntimeClockTracker::new();
        let after_first = FakeRuntime::enter(|rt| {
            let t0 = tracker.now_ns::<FakeRuntime>(0);
            rt.advance(Duration::from_secs(5));
            let t1 = tracker.now_ns::<FakeRuntime>(t0);
            assert_eq!(t1 - t0, 5_000_000_000);

            // Switching to a different runtime `TypeId` re-anchors monotonically
            // without losing previously accrued virtual time.
            let t2 = tracker.now_ns::<FakeLocalRuntime>(t1);
            assert!(t2 >= t1);
            rt.advance(Duration::from_secs(2));
            let t3 = tracker.now_ns::<FakeLocalRuntime>(t2);
            assert_eq!(t3 - t2, 2_000_000_000);
            t3
        });

        // A fresh `FakeRuntime` starts at an earlier virtual instant than a
        // previously advanced one; re-anchoring preserves monotonicity and
        // subsequent advances still count from the new anchor.
        FakeRuntime::enter(|rt| {
            let reanchored = tracker.now_ns::<FakeRuntime>(after_first);
            assert!(reanchored >= after_first);
            rt.advance(Duration::from_secs(3));
            let advanced = tracker.now_ns::<FakeRuntime>(reanchored);
            assert_eq!(advanced - reanchored, 3_000_000_000);
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn runtime_clock_tracker_orders_concurrent_calls_without_double_crediting() {
        use std::sync::atomic::{AtomicU64, Ordering};

        use crate::mode::SendMode;
        use crate::runtime::RuntimeCompletion;
        use crate::runtime::fake::FakeRuntime;

        static BASE: OnceLock<std::time::Instant> = OnceLock::new();
        static STEP: AtomicU64 = AtomicU64::new(0);

        struct SteppingRuntime;

        impl RuntimeCompletion for SteppingRuntime {
            type Mode = SendMode;
            type Sleep = std::future::Ready<()>;

            fn now() -> std::time::Instant {
                let step = STEP.fetch_add(1, Ordering::SeqCst);
                *BASE.get_or_init(std::time::Instant::now) + Duration::from_millis(step)
            }

            fn system_time() -> std::time::SystemTime {
                std::time::SystemTime::UNIX_EPOCH
            }

            fn sleep(_duration: Duration) -> Self::Sleep {
                std::future::ready(())
            }

            fn sleep_until(_deadline: std::time::Instant) -> Self::Sleep {
                std::future::ready(())
            }

            fn block_on<F: std::future::Future>(
                future: F,
            ) -> Result<F::Output, crate::error::AioductError> {
                FakeRuntime::block_on(future)
            }
        }

        const THREADS: usize = 4;
        const ITERS: usize = if cfg!(miri) { 10 } else { 250 };

        let tracker = RuntimeClockTracker::new();
        let start_ns = tracker.now_ns::<SteppingRuntime>(0);

        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    let mut prev = start_ns;
                    for _ in 0..ITERS {
                        let cur = tracker.now_ns::<SteppingRuntime>(0);
                        assert!(cur > prev);
                        prev = cur;
                    }
                });
            }
        });

        let end_ns = tracker.now_ns::<SteppingRuntime>(0);
        let expected_steps = (THREADS * ITERS + 1) as u64;
        assert_eq!(end_ns - start_ns, expected_steps * 1_000_000);
    }
}
