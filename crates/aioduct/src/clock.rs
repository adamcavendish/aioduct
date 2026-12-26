//! Internal monotonic clock primitives for observation and standalone limiters.
//!
//! Two monotonic precisions coexist in `aioduct` rather than being toggled by a
//! compile-time feature flag:
//!
//! - **Precise monotonic timing** (`std::time::Instant` / `RuntimeCompletion::now`):
//!   always used for protocol deadlines, timers, caches, HSTS, pools, DNS,
//!   HTTP/2, HTTP/3, and standalone token-bucket limiters ([`monotonic_nanos`]),
//!   as well as observers opting into
//!   [`TimingPrecision::Precise`](crate::observer::TimingPrecision::Precise).
//! - **Coarse monotonic timing** ([`CoarseInstant`]): low-overhead OS coarse
//!   monotonic timestamps (`CLOCK_MONOTONIC_COARSE` on Linux/Android,
//!   `clock_gettime_nsec_np(CLOCK_UPTIME_RAW_APPROX)` on Apple platforms,
//!   `CLOCK_MONOTONIC_FAST` on FreeBSD/DragonFly, `GetTickCount64` on Windows,
//!   native `wasi:clocks/monotonic-clock` on WASI-P2, and a strictly monotonic
//!   `std::time::Instant` epoch fallback on Miri and all other targets). Used
//!   by default for [`Observer`](crate::observer::Observer) timestamps.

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
                let delta =
                    u64::try_from(now.saturating_duration_since(state.last_instant).as_nanos())
                        .unwrap_or(u64::MAX);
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

/// Returns a precise monotonic nanosecond count anchored to an internal process
/// epoch, saturating at `u64::MAX` (~584.5 years).
#[inline]
pub(crate) fn monotonic_nanos() -> u64 {
    #[cfg(test)]
    if let Some(nanos) = test_hook::current_nanos() {
        return nanos;
    }
    fallback_instant_nanos()
}

/// Returns a precise `std::time::Instant`, honoring the active test clock hook
/// when running inside `FakeRuntime::enter` / `FakeLocalRuntime::enter`.
#[inline]
pub(crate) fn precise_now() -> std::time::Instant {
    #[cfg(test)]
    if let Some(instant) = test_hook::current_instant() {
        return instant;
    }
    std::time::Instant::now()
}

#[inline]
fn fallback_instant_nanos() -> u64 {
    static EPOCH: OnceLock<std::time::Instant> = OnceLock::new();
    u64::try_from(
        EPOCH
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_nanos(),
    )
    .unwrap_or(u64::MAX)
}

#[cfg(any(
    test,
    all(
        not(miri),
        any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
        )
    )
))]
#[inline]
fn timespec_parts_to_nanos<S, N>(tv_sec: S, tv_nsec: N) -> Option<u64>
where
    u64: TryFrom<S> + TryFrom<N>,
{
    let secs = u64::try_from(tv_sec).ok()?;
    let nsecs = u64::try_from(tv_nsec).ok()?;
    if nsecs >= 1_000_000_000 {
        return None;
    }
    // Saturate rather than falling back to a different epoch if uptime ever
    // exceeds 584.5 years.
    Some(secs.saturating_mul(1_000_000_000).saturating_add(nsecs))
}

#[cfg(all(
    not(miri),
    any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
    )
))]
#[inline]
fn timespec_to_nanos(tp: libc::timespec) -> Option<u64> {
    timespec_parts_to_nanos(tp.tv_sec, tp.tv_nsec)
}

#[cfg(all(
    not(miri),
    any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
    )
))]
#[inline]
fn clock_gettime_nanos(clock_id: libc::clockid_t) -> Option<u64> {
    let mut tp = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `tp.as_mut_ptr()` points to valid writable storage for one
    // `libc::timespec`, and we only read `tp.assume_init()` when
    // `clock_gettime` returns `0`.
    let rc = unsafe { libc::clock_gettime(clock_id, tp.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `clock_gettime` returned `0`, so `tp` is fully initialized.
    let tp = unsafe { tp.assume_init() };
    timespec_to_nanos(tp)
}

#[cfg(all(not(miri), any(target_os = "linux", target_os = "android")))]
#[inline]
fn coarse_os_nanos() -> u64 {
    clock_gettime_nanos(libc::CLOCK_MONOTONIC_COARSE)
        .or_else(|| clock_gettime_nanos(libc::CLOCK_MONOTONIC))
        .unwrap_or_else(fallback_instant_nanos)
}

#[cfg(all(not(miri), target_vendor = "apple"))]
#[inline]
fn coarse_os_nanos() -> u64 {
    // `libSystem` exports `clock_gettime_nsec_np` on macOS 10.12+, iOS 10+,
    // tvOS 10+, watchOS 3+, and visionOS 1+. `libc` does not declare it.
    unsafe extern "C" {
        fn clock_gettime_nsec_np(clock_id: libc::clockid_t) -> u64;
    }
    // `CLOCK_UPTIME_RAW_APPROX` is a commpage fast-path read that pauses during
    // system sleep, matching Apple `std::time::Instant` and Linux
    // `CLOCK_MONOTONIC_COARSE`. A return value of `0` signals an error.
    // SAFETY: `CLOCK_UPTIME_RAW_APPROX` is a valid Apple `clockid_t`, and
    // `clock_gettime_nsec_np` has no pointer arguments or aliasing preconditions.
    let nsec = unsafe { clock_gettime_nsec_np(libc::CLOCK_UPTIME_RAW_APPROX) };
    if nsec != 0 {
        return nsec;
    }
    clock_gettime_nanos(libc::CLOCK_UPTIME_RAW_APPROX)
        .or_else(|| clock_gettime_nanos(libc::CLOCK_UPTIME_RAW))
        .unwrap_or_else(fallback_instant_nanos)
}

#[cfg(all(not(miri), any(target_os = "freebsd", target_os = "dragonfly")))]
#[inline]
fn coarse_os_nanos() -> u64 {
    clock_gettime_nanos(libc::CLOCK_MONOTONIC_FAST)
        .or_else(|| clock_gettime_nanos(libc::CLOCK_MONOTONIC))
        .unwrap_or_else(fallback_instant_nanos)
}

#[cfg(all(not(miri), windows))]
#[inline]
fn coarse_os_nanos() -> u64 {
    // SAFETY: `GetTickCount64` takes no arguments and reads kernel-maintained
    // monotonic uptime milliseconds from user-space `KUSER_SHARED_DATA`.
    let ms = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
    ms.saturating_mul(1_000_000)
}

#[cfg(all(
    not(miri),
    target_arch = "wasm32",
    target_os = "wasi",
    feature = "wasi-p2"
))]
#[inline]
fn coarse_os_nanos() -> u64 {
    wasi::clocks::monotonic_clock::now()
}

#[cfg(any(
    miri,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        windows,
        all(target_arch = "wasm32", target_os = "wasi", feature = "wasi-p2"),
    ))
))]
#[inline]
fn coarse_os_nanos() -> u64 {
    fallback_instant_nanos()
}

/// Internal coarse monotonic instant backed directly by `u64` nanoseconds.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CoarseInstant(u64);

#[cfg(not(test))]
impl CoarseInstant {
    #[inline]
    pub(crate) fn now() -> Self {
        Self(coarse_os_nanos())
    }

    #[inline]
    pub(crate) fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0).map(Duration::from_nanos)
    }

    #[inline]
    pub(crate) fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }

    #[inline]
    pub(crate) fn elapsed(self) -> Duration {
        Self::now().saturating_duration_since(self)
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CoarseRepr {
    Real(u64),
    Virtual(u64),
}

/// Internal coarse monotonic instant backed by `u64` nanoseconds, tagging
/// real vs virtual-hook samples under `#[cfg(test)]` so unrelated epochs never
/// alias.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CoarseInstant(CoarseRepr);

#[cfg(test)]
impl PartialOrd for CoarseInstant {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        match (self.0, other.0) {
            (CoarseRepr::Real(a), CoarseRepr::Real(b))
            | (CoarseRepr::Virtual(a), CoarseRepr::Virtual(b)) => Some(a.cmp(&b)),
            _ => None,
        }
    }
}

#[cfg(test)]
impl CoarseInstant {
    #[inline]
    pub(crate) fn now() -> Self {
        match test_hook::current_nanos() {
            Some(nanos) => Self(CoarseRepr::Virtual(nanos)),
            None => Self(CoarseRepr::Real(coarse_os_nanos())),
        }
    }

    #[inline]
    pub(crate) fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        match (self.0, earlier.0) {
            (CoarseRepr::Real(later), CoarseRepr::Real(earlier))
            | (CoarseRepr::Virtual(later), CoarseRepr::Virtual(earlier)) => {
                later.checked_sub(earlier).map(Duration::from_nanos)
            }
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn saturating_duration_since(self, earlier: Self) -> Duration {
        match (self.0, earlier.0) {
            (CoarseRepr::Real(later), CoarseRepr::Real(earlier))
            | (CoarseRepr::Virtual(later), CoarseRepr::Virtual(earlier)) => {
                Duration::from_nanos(later.saturating_sub(earlier))
            }
            _ => Duration::ZERO,
        }
    }

    #[inline]
    pub(crate) fn elapsed(self) -> Duration {
        match self.0 {
            CoarseRepr::Real(start) => {
                Duration::from_nanos(coarse_os_nanos().saturating_sub(start))
            }
            CoarseRepr::Virtual(start) => {
                let now = test_hook::current_nanos().unwrap_or(start);
                Duration::from_nanos(now.saturating_sub(start))
            }
        }
    }
}

#[cfg(test)]
mod test_hook {
    use std::cell::RefCell;
    use std::sync::Arc;

    type NanosReader = Arc<dyn Fn() -> u64 + Send + Sync>;
    type InstantReader = Arc<dyn Fn() -> std::time::Instant + Send + Sync>;

    struct Hook {
        nanos: NanosReader,
        instant: Option<InstantReader>,
    }

    thread_local! {
        static OVERRIDE: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// RAII guard restoring the previous thread-local test clock override.
    pub(crate) struct TestClockGuard {
        previous: Option<Hook>,
    }

    impl Drop for TestClockGuard {
        fn drop(&mut self) {
            // Move the displaced hook out before releasing the `RefCell`
            // borrow so any captured `Drop` impl can re-entrantly query or
            // modify the test clock without a `BorrowMutError`.
            let displaced = OVERRIDE
                .try_with(|slot| std::mem::replace(&mut *slot.borrow_mut(), self.previous.take()))
                .ok()
                .flatten();
            drop(displaced);
        }
    }

    pub(crate) fn install(nanos: NanosReader, instant: Option<InstantReader>) -> TestClockGuard {
        let previous = OVERRIDE.with(|slot| slot.borrow_mut().replace(Hook { nanos, instant }));
        TestClockGuard { previous }
    }

    pub(crate) fn current_nanos() -> Option<u64> {
        let reader = OVERRIDE
            .try_with(|slot| slot.borrow().as_ref().map(|hook| Arc::clone(&hook.nanos)))
            .ok()
            .flatten()?;
        Some(reader())
    }

    pub(crate) fn current_instant() -> Option<std::time::Instant> {
        let reader = OVERRIDE
            .try_with(|slot| {
                slot.borrow()
                    .as_ref()
                    .and_then(|hook| hook.instant.as_ref().map(Arc::clone))
            })
            .ok()
            .flatten()?;
        Some(reader())
    }
}

#[cfg(test)]
pub(crate) use test_hook::TestClockGuard;

#[cfg(test)]
pub(crate) fn install_test_clock(
    reader: std::sync::Arc<dyn Fn() -> u64 + Send + Sync>,
) -> TestClockGuard {
    test_hook::install(reader, None)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn install_test_clock_with_instant(
    nanos: std::sync::Arc<dyn Fn() -> u64 + Send + Sync>,
    instant: std::sync::Arc<dyn Fn() -> std::time::Instant + Send + Sync>,
) -> TestClockGuard {
    test_hook::install(nanos, Some(instant))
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
    fn coarse_instant_basic_monotonic_properties() {
        let earlier = CoarseInstant::now();
        let iters = if cfg!(miri) { 10 } else { 10_000 };
        let mut sum = 0u64;
        for i in 0..iters {
            sum = sum.wrapping_add(i);
        }
        std::hint::black_box(sum);
        let later = CoarseInstant::now();

        assert_eq!(earlier.saturating_duration_since(earlier), Duration::ZERO);
        assert_eq!(
            earlier.checked_duration_since(earlier),
            Some(Duration::ZERO)
        );
        assert!(later >= earlier);
        let diff = later
            .checked_duration_since(earlier)
            .expect("monotonic coarse clock");
        assert!(earlier.elapsed() >= diff);
        assert!(!format!("{earlier:?}").is_empty());
    }

    #[test]
    fn monotonic_nanos_increases() {
        let a = monotonic_nanos();
        std::hint::black_box(0u64);
        let b = monotonic_nanos();
        assert!(b >= a);
    }

    #[test]
    fn virtual_clock_hook_overrides_and_restores_coarse_and_monotonic_nanos() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        let real_before = CoarseInstant::now();
        let now_ns = Arc::new(AtomicU64::new(1_000_000));
        let reader = Arc::clone(&now_ns);
        {
            let _guard = install_test_clock(Arc::new(move || reader.load(Ordering::Acquire)));
            assert_eq!(monotonic_nanos(), 1_000_000);
            let v1 = CoarseInstant::now();
            now_ns.store(3_500_000, Ordering::Release);
            let v2 = CoarseInstant::now();
            assert_eq!(v1.elapsed(), Duration::from_nanos(2_500_000));
            assert_eq!(
                v2.checked_duration_since(v1),
                Some(Duration::from_nanos(2_500_000))
            );
            assert_eq!(v1.checked_duration_since(v2), None);
            assert_eq!(v2.checked_duration_since(real_before), None);
            assert_eq!(v2.saturating_duration_since(real_before), Duration::ZERO);
            assert_eq!(v2.partial_cmp(&real_before), None);
        }
        // Restored to real clock after guard drops.
        let real_after = CoarseInstant::now();
        assert!(real_after.checked_duration_since(real_before).is_some());
    }

    #[test]
    fn virtual_clock_hook_allows_reentrant_callback_and_drop_without_borrow_panic() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct ReentrantDrop(Arc<AtomicBool>);
        impl Drop for ReentrantDrop {
            fn drop(&mut self) {
                // Re-entering `monotonic_nanos` during displaced-hook drop
                // must not hit a `RefCell` `BorrowMutError`.
                let _ = monotonic_nanos();
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let token = ReentrantDrop(Arc::clone(&dropped));
        {
            let _guard = install_test_clock(Arc::new(move || {
                let _keep = &token;
                // Re-entering `install_test_clock` inside the reader closure
                // must not hit a `RefCell` `BorrowError`.
                let _nested = install_test_clock(Arc::new(|| 777));
                assert_eq!(monotonic_nanos(), 777);
                42
            }));
            assert_eq!(monotonic_nanos(), 42);
        }
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn timespec_parts_to_nanos_validates_bounds_and_saturates_overflow() {
        assert_eq!(
            timespec_parts_to_nanos(12i64, 345_678_901i64),
            Some(12_345_678_901)
        );
        assert_eq!(timespec_parts_to_nanos(0i32, 0i32), Some(0));
        assert_eq!(timespec_parts_to_nanos(-1i64, 0i64), None);
        assert_eq!(timespec_parts_to_nanos(1i64, -1i64), None);
        assert_eq!(timespec_parts_to_nanos(1i64, 1_000_000_000i64), None);

        // Exact boundary just before saturation vs saturation at `u64::MAX`.
        let max_whole_secs = (u64::MAX / 1_000_000_000) as i64;
        let max_rem_nanos = (u64::MAX % 1_000_000_000) as i64;
        assert_eq!(
            timespec_parts_to_nanos(max_whole_secs, max_rem_nanos - 1),
            Some(u64::MAX - 1)
        );
        assert_eq!(
            timespec_parts_to_nanos(max_whole_secs, max_rem_nanos),
            Some(u64::MAX)
        );
        assert_eq!(
            timespec_parts_to_nanos(max_whole_secs, 999_999_999i64),
            Some(u64::MAX)
        );
        assert_eq!(
            timespec_parts_to_nanos(i64::MAX, 999_999_999i64),
            Some(u64::MAX)
        );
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
