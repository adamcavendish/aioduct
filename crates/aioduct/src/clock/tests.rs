#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;
use std::time::Duration;

use super::coarse::timespec_parts_to_nanos;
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
fn duration_from_nanos_u128_handles_full_range_and_saturates() {
    assert_eq!(duration_from_nanos_u128(0), Duration::ZERO);
    assert_eq!(
        duration_from_nanos_u128(1_500_000_007),
        Duration::new(1, 500_000_007)
    );
    // Above `u64::MAX` ns (~584.5 years) must never wrap modulo 2^64.
    let above_u64 = u128::from(u64::MAX) + 1;
    assert_eq!(
        duration_from_nanos_u128(above_u64),
        Duration::new(18_446_744_073, 709_551_616)
    );
    assert_eq!(
        duration_from_nanos_u128(Duration::MAX.as_nanos()),
        Duration::MAX
    );
    assert_eq!(duration_from_nanos_u128(u128::MAX), Duration::MAX);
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
fn runtime_clock_tracker_shares_fake_scope_separates_scopes_and_guards_backward_jitter() {
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::mode::SendMode;
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    let (mut tracker, _) = RuntimeClockTracker::new();
    assert!(tracker.is_system_monotonic());
    let after_first = FakeRuntime::enter(|rt| {
        let t0 = tracker.now_ns::<FakeRuntime>(0);
        assert!(!tracker.is_system_monotonic());
        rt.advance(Duration::from_secs(5));
        let t1 = tracker.now_ns::<FakeRuntime>(t0);
        assert_eq!(t1 - t0, 5_000_000_000);

        // `FakeRuntime` and `FakeLocalRuntime` inside the same `enter(...)`
        // share one `FakeClock` ID and advance continuously without re-anchor.
        rt.advance(Duration::from_secs(2));
        let t2 = tracker.now_ns::<FakeLocalRuntime>(t1);
        assert_eq!(t2 - t1, 2_000_000_000);

        // Standalone calls inside the same `enter(...)` also share the clock.
        rt.advance(Duration::from_secs(1));
        let t3 = tracker.system_now_ns(t2);
        assert_eq!(t3 - t2, 1_000_000_000);
        t3
    });

    // A fresh `FakeRuntime` scope has a distinct clock ID: even if it advances
    // ahead of the previous scope before its first call, switching scopes must
    // re-anchor without granting phantom cross-scope elapsed time or rewinding.
    FakeRuntime::enter(|rt| {
        rt.advance(Duration::from_secs(100));
        let reanchored = tracker.now_ns::<FakeRuntime>(after_first);
        assert_eq!(reanchored, after_first);
        rt.advance(Duration::from_secs(3));
        let advanced = tracker.now_ns::<FakeRuntime>(reanchored);
        assert_eq!(advanced - reanchored, 3_000_000_000);
    });

    // Backward-jittering custom clock must neither rewind `virtual_ns` nor
    // lower its high-water mark to mint phantom credit on repeated oscillations.
    static BASE: OnceLock<std::time::Instant> = OnceLock::new();
    static OFFSET_MS: AtomicU64 = AtomicU64::new(100);

    struct JitterRuntime;

    impl RuntimeCompletion for JitterRuntime {
        type Mode = SendMode;
        type Sleep = std::future::Ready<()>;

        fn now() -> std::time::Instant {
            *BASE.get_or_init(std::time::Instant::now)
                + Duration::from_millis(OFFSET_MS.load(Ordering::SeqCst))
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

    let (mut jitter_tracker, _) = RuntimeClockTracker::new();
    let j0 = jitter_tracker.now_ns::<JitterRuntime>(0);
    OFFSET_MS.store(110, Ordering::SeqCst);
    let j1 = jitter_tracker.now_ns::<JitterRuntime>(j0);
    assert_eq!(j1 - j0, 10_000_000);

    // Oscillate backward (110 -> 105 -> 110 -> 105 -> 110): zero phantom time!
    for ms in [105, 110, 105, 110] {
        OFFSET_MS.store(ms, Ordering::SeqCst);
        let j = jitter_tracker.now_ns::<JitterRuntime>(j1);
        assert_eq!(
            j, j1,
            "backward jitter at {ms}ms must not mint phantom time"
        );
    }
    // Only progress strictly above the high-water mark (110 -> 115) counts.
    OFFSET_MS.store(115, Ordering::SeqCst);
    let j2 = jitter_tracker.now_ns::<JitterRuntime>(j1);
    assert_eq!(j2 - j1, 5_000_000);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn runtime_clock_tracker_orders_concurrent_calls_without_double_crediting() {
    use std::sync::atomic::{AtomicU64, Ordering};

    use parking_lot::Mutex;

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

    let (tracker, _) = RuntimeClockTracker::new();
    let tracker = Mutex::new(tracker);
    let start_ns = tracker.lock().now_ns::<SteppingRuntime>(0);

    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                let mut prev = start_ns;
                for _ in 0..ITERS {
                    let cur = tracker.lock().now_ns::<SteppingRuntime>(0);
                    assert!(cur > prev);
                    prev = cur;
                }
            });
        }
    });

    let end_ns = tracker.lock().now_ns::<SteppingRuntime>(0);
    let expected_steps = (THREADS * ITERS + 1) as u64;
    assert_eq!(end_ns - start_ns, expected_steps * 1_000_000);
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(miri),
    feature = "tokio",
    feature = "smol",
    feature = "compio"
))]
#[test]
fn runtime_clock_tracker_shares_system_monotonic_across_production_runtimes_and_isolates_current_thread_tokio()
 {
    use std::sync::Arc;

    use crate::runtime::{CompioRuntime, SmolRuntime, TokioRuntime};

    // 1. Multi-thread Tokio, SmolRuntime, CompioRuntime, and standalone all
    //    share the exact same `SystemMonotonic` source and accrue real elapsed
    //    time continuously across transitions without re-anchoring.
    let (mut tracker, t0) = RuntimeClockTracker::new();
    assert!(tracker.is_system_monotonic());

    std::thread::sleep(Duration::from_millis(5));
    let t_smol = tracker.now_ns::<SmolRuntime>(t0);
    assert!(tracker.is_system_monotonic());
    assert!(
        t_smol > t0,
        "SmolRuntime must share SystemMonotonic with standalone without re-anchoring"
    );

    std::thread::sleep(Duration::from_millis(5));
    let t_compio = tracker.now_ns::<CompioRuntime>(t_smol);
    assert!(tracker.is_system_monotonic());
    assert!(
        t_compio > t_smol,
        "CompioRuntime must share SystemMonotonic with SmolRuntime without re-anchoring"
    );

    let mt_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_time()
        .build()
        .unwrap();
    std::thread::sleep(Duration::from_millis(5));
    let t_mt = mt_rt.block_on(async { tracker.now_ns::<TokioRuntime>(t_compio) });
    assert!(tracker.is_system_monotonic());
    assert!(
        t_mt > t_compio,
        "multi-thread TokioRuntime must share SystemMonotonic without re-anchoring"
    );

    std::thread::sleep(Duration::from_millis(5));
    let t_standalone = tracker.system_now_ns(t_mt);
    assert!(tracker.is_system_monotonic());
    assert!(
        t_standalone > t_mt,
        "standalone calls must share SystemMonotonic with multi-thread TokioRuntime"
    );

    // An active thread-local test clock hook must NOT hijack or freeze
    // production OS-timer runtimes (`SmolRuntime`/`CompioRuntime`/MT Tokio).
    let _frozen_hook = install_test_clock(Arc::new(|| 999));
    std::thread::sleep(Duration::from_millis(5));
    let t_smol_under_hook = tracker.now_ns::<SmolRuntime>(t_standalone);
    assert!(tracker.is_system_monotonic());
    assert!(t_smol_under_hook > t_standalone);
    drop(_frozen_hook);

    // 2. Two distinct paused `current_thread` Tokio runtimes (`rt1`, `rt2`)
    //    have distinct `tokio::runtime::Id`s: even when `rt2.now() > rt1.now()`,
    //    switching from `rt1` to `rt2` must re-anchor with zero phantom credit.
    let (mut ct_tracker, _) = RuntimeClockTracker::new();
    let rt1 = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let rt2 = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();

    let after_rt1 = rt1.block_on(async {
        let a = ct_tracker.now_ns::<TokioRuntime>(0);
        assert!(!ct_tracker.is_system_monotonic());
        tokio::time::advance(Duration::from_secs(5)).await;
        let b = ct_tracker.now_ns::<TokioRuntime>(a);
        assert_eq!(b - a, 5_000_000_000);
        b
    });

    rt2.block_on(async {
        // Advance `rt2` far ahead of `rt1` BEFORE touching the shared tracker.
        tokio::time::advance(Duration::from_secs(300)).await;
        let c = ct_tracker.now_ns::<TokioRuntime>(after_rt1);
        assert_eq!(
            c, after_rt1,
            "switching to a distinct current_thread Tokio runtime must not credit cross-runtime offset"
        );
        tokio::time::advance(Duration::from_secs(4)).await;
        let d = ct_tracker.now_ns::<TokioRuntime>(c);
        assert_eq!(d - c, 4_000_000_000);

        // Standalone calls inside the owning `current_thread` Tokio runtime
        // stay on `TokioInstance(rt2.id())` without clobbering the anchor.
        tokio::time::advance(Duration::from_secs(2)).await;
        let e = ct_tracker.system_now_ns(d);
        assert!(!ct_tracker.is_system_monotonic());
        assert_eq!(e - d, 2_000_000_000);
        tokio::time::advance(Duration::from_secs(1)).await;
        let f = ct_tracker.now_ns::<TokioRuntime>(e);
        assert_eq!(f - e, 1_000_000_000);
    });

    // Outside `rt2`, standalone calls cleanly re-anchor to `SystemMonotonic`.
    let _ = ct_tracker.system_now_ns(0);
    assert!(ct_tracker.is_system_monotonic());

    // Conversely, when a tracker is on `SystemMonotonic` (e.g., owned by
    // `SmolRuntime`), standalone calls inside a `current_thread` Tokio runtime
    // must NOT adopt `TokioInstance`.
    let (mut smol_tracker, s0) = RuntimeClockTracker::new();
    let s1 = smol_tracker.now_ns::<SmolRuntime>(s0);
    assert!(smol_tracker.is_system_monotonic());
    rt2.block_on(async {
        let _ = smol_tracker.system_now_ns(s1);
        assert!(smol_tracker.is_system_monotonic());
    });
}
