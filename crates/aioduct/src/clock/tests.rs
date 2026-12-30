#![forbid(unsafe_code)]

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

#[test]
fn once_mono_clock_system_is_inline_and_monotonic() {
    let clock = OnceMonoClock::system();
    assert!(clock.is_system());
    let a = clock.now();
    let b = clock.now();
    assert!(b >= a);
    assert!(format!("{clock:?}").contains("OnceMonoClock"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn once_mono_clock_for_runtime_constructs_outside_runtime_and_anchors_once() {
    use crate::core::time::MonoTime;
    use crate::runtime::RuntimeCompletion;
    #[cfg(debug_assertions)]
    use crate::runtime::fake::FakeLocalRuntime;
    use crate::runtime::fake::FakeRuntime;

    let clock = OnceMonoClock::for_runtime::<FakeRuntime>();
    assert!(!clock.is_system());
    assert!(format!("{clock:?}").contains("None"));

    #[cfg(debug_assertions)]
    {
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            clock.assert_runtime::<FakeLocalRuntime>();
        }))
        .expect_err("mismatched runtime must panic before lazy anchoring");
        let msg = err
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| err.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string>");
        assert!(
            msg.contains("MonoClock must match the driving RuntimeCompletion"),
            "unexpected panic payload: {msg}"
        );
        assert!(format!("{clock:?}").contains("None"));
    }

    FakeRuntime::enter(|rt| {
        let earlier = FakeRuntime::now();
        rt.advance(Duration::from_millis(25));
        let reads_before = rt.mono_reads();
        assert_eq!(clock.now(), MonoTime::ZERO);
        assert_eq!(
            rt.mono_reads() - reads_before,
            1,
            "first OnceMonoClock::now() must sample R::now() exactly once"
        );
        assert_eq!(
            clock.resolve().at(earlier),
            MonoTime::ZERO.minus(Duration::from_millis(25))
        );
        rt.advance(Duration::from_millis(40));
        assert_eq!(clock.now(), MonoTime::ZERO.plus(Duration::from_millis(40)));
    });
}

#[test]
fn shared_stores_are_send_sync_clone_debug_regardless_of_domain_marker_bounds() {
    use std::rc::Rc;

    // Deliberately !Send, !Sync, !Clone, !Debug.
    struct OpaqueLocalMarker(#[allow(dead_code)] Rc<()>);

    fn assert_store_traits<T: Send + Sync + Clone + std::fmt::Debug>() {}

    assert_store_traits::<crate::HttpCache<OpaqueLocalMarker>>();
    assert_store_traits::<crate::HstsStore<OpaqueLocalMarker>>();
    assert_store_traits::<crate::RateLimiter<OpaqueLocalMarker>>();
    assert_store_traits::<crate::BandwidthLimiter<OpaqueLocalMarker>>();
}
