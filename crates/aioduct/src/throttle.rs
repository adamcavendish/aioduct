use std::sync::Arc;
#[cfg(target_arch = "wasm32")]
use std::sync::Mutex;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use parking_lot::Mutex;

#[cfg(not(target_arch = "wasm32"))]
use crate::clock::RuntimeClockTracker;
use crate::clock::duration_from_nanos_u128;

/// A token-bucket rate limiter for throttling outgoing requests.
///
/// Tokens replenish at a fixed rate. Each request consumes one token.
/// When no tokens are available, the request waits until one is refilled.
///
/// # Clock Semantics and Shared Limiters
///
/// Cloning a `RateLimiter` shares the same token bucket. Clients on
/// multi-thread Tokio (`RuntimeFlavor::MultiThread`), `BlockingTokioClient`,
/// `smol`, `compio`, and standalone [`try_acquire`](Self::try_acquire) /
/// [`wait_duration`](Self::wait_duration) calls share one continuous OS
/// monotonic clock directly. Calls driven on a `current_thread` Tokio runtime
/// (whether paused or unpaused) are scoped to that runtime instance: standalone
/// calls made inside that same runtime stay on its clock, whereas interleaving
/// with another runtime or external-thread standalone calls re-anchors without
/// crediting inter-call elapsed time and can starve refills. Use multi-thread
/// Tokio, `BlockingTokioClient`, `smol`, or `compio` when concurrently sharing
/// a `RateLimiter` across runtimes or with external threads, and do **not** use
/// `tokio::time::pause()` when sharing a `RateLimiter` across multiple clients
/// or runtimes; paused Tokio clocks are only supported for single-client,
/// single-runtime tests.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<RateLimiterInner>,
}

struct RateLimiterInner {
    max_tokens: u64,
    refill_interval: Duration,
    state: Mutex<RateLimiterState>,
}

struct RateLimiterState {
    tokens: u64,
    last_refill_ns: u64,
    #[cfg(not(target_arch = "wasm32"))]
    clock: RuntimeClockTracker,
}

impl RateLimiterState {
    fn refill_at(&mut self, max_tokens: u64, refill_interval: Duration, now_ns: u64) {
        // While the bucket is at full capacity, idle time cannot bank
        // fractional refill credit beyond `max_tokens`.
        if self.tokens >= max_tokens {
            self.last_refill_ns = self.last_refill_ns.max(now_ns);
            return;
        }
        let refill_ns = refill_interval.as_nanos();
        if refill_ns == 0 {
            return;
        }
        let elapsed_ns = u128::from(now_ns.saturating_sub(self.last_refill_ns));
        let new_tokens_u128 = elapsed_ns / refill_ns;
        if new_tokens_u128 == 0 {
            return;
        }
        let new_tokens = u64::try_from(new_tokens_u128).unwrap_or(u64::MAX);
        if self.tokens.saturating_add(new_tokens) >= max_tokens {
            self.tokens = max_tokens;
            self.last_refill_ns = now_ns;
        } else {
            // `new_tokens_u128 * refill_ns <= elapsed_ns <= u64::MAX`.
            let consumed_ns = (new_tokens_u128 * refill_ns) as u64;
            self.tokens += new_tokens;
            self.last_refill_ns = self.last_refill_ns.saturating_add(consumed_ns);
        }
    }

    fn try_acquire_at(&mut self, max_tokens: u64, refill_interval: Duration, now_ns: u64) -> bool {
        self.refill_at(max_tokens, refill_interval, now_ns);
        if self.tokens > 0 {
            self.tokens -= 1;
            true
        } else {
            false
        }
    }

    fn wait_duration_at(
        &mut self,
        max_tokens: u64,
        refill_interval: Duration,
        now_ns: u64,
    ) -> Duration {
        self.refill_at(max_tokens, refill_interval, now_ns);
        if self.tokens > 0 {
            return Duration::ZERO;
        }
        if max_tokens == 0 || refill_interval.is_zero() {
            return refill_interval;
        }
        let elapsed_ns = u128::from(now_ns.saturating_sub(self.last_refill_ns));
        let remaining_ns = refill_interval.as_nanos().saturating_sub(elapsed_ns);
        duration_from_nanos_u128(remaining_ns)
    }
}

impl RateLimiter {
    /// Create a rate limiter that allows `max_tokens` requests per `per` duration.
    ///
    /// For example, `RateLimiter::new(10, Duration::from_secs(1))` allows 10 requests
    /// per second, refilling one token every 100ms.
    pub fn new(max_tokens: u64, per: Duration) -> Self {
        let refill_interval = if max_tokens > 0 {
            duration_from_nanos_u128(per.as_nanos() / u128::from(max_tokens))
        } else {
            per
        };
        #[cfg(not(target_arch = "wasm32"))]
        let state = {
            let (clock, now_ns) = RuntimeClockTracker::new();
            RateLimiterState {
                tokens: max_tokens,
                last_refill_ns: now_ns,
                clock,
            }
        };
        #[cfg(target_arch = "wasm32")]
        let state = RateLimiterState {
            tokens: max_tokens,
            last_refill_ns: crate::clock::monotonic_nanos(),
        };
        Self {
            inner: Arc::new(RateLimiterInner {
                max_tokens,
                refill_interval,
                state: Mutex::new(state),
            }),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn lock_state(&self) -> parking_lot::MutexGuard<'_, RateLimiterState> {
        self.inner.state.lock()
    }

    #[cfg(target_arch = "wasm32")]
    fn lock_state(&self) -> std::sync::MutexGuard<'_, RateLimiterState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn try_acquire_or_wait_on<R: crate::runtime::RuntimeCompletion>(&self) -> Option<Duration> {
        let mut state = self.lock_state();
        let floor = state.last_refill_ns;
        let now_ns = state.clock.now_ns::<R>(floor);
        if state.try_acquire_at(self.inner.max_tokens, self.inner.refill_interval, now_ns) {
            None
        } else {
            Some(state.wait_duration_at(self.inner.max_tokens, self.inner.refill_interval, now_ns))
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn acquire<R: crate::runtime::RuntimeCompletion>(&self) {
        loop {
            let Some(wait) = self.try_acquire_or_wait_on::<R>() else {
                return;
            };
            if wait.is_zero() {
                // Retry once in case a concurrent refill just made a token
                // available. Otherwise yield cooperatively even if
                // `R::sleep(Duration::ZERO)` completes immediately so outer
                // timeouts and other tasks are never starved.
                if self.try_acquire_or_wait_on::<R>().is_none() {
                    return;
                }
                R::sleep(Duration::ZERO).await;
                crate::runtime::executor::yield_once().await;
                continue;
            }
            let end = R::now().checked_add(wait);
            crate::runtime::time::DeadlineSleep::<R>::new(end, wait).await;
        }
    }

    /// Try to acquire a token without waiting.
    /// Returns `true` if a token was available.
    pub fn try_acquire(&self) -> bool {
        let mut state = self.lock_state();
        let now_ns = Self::standalone_now_ns(&mut state);
        state.try_acquire_at(self.inner.max_tokens, self.inner.refill_interval, now_ns)
    }

    /// Returns the duration to wait before a token becomes available,
    /// or `Duration::ZERO` if one is available now.
    pub fn wait_duration(&self) -> Duration {
        let mut state = self.lock_state();
        let now_ns = Self::standalone_now_ns(&mut state);
        state.wait_duration_at(self.inner.max_tokens, self.inner.refill_interval, now_ns)
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn is_on_system_monotonic_clock(&self) -> bool {
        self.lock_state().clock.is_system_monotonic()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn standalone_now_ns(state: &mut RateLimiterState) -> u64 {
        let floor = state.last_refill_ns;
        state.clock.system_now_ns(floor)
    }

    #[cfg(target_arch = "wasm32")]
    fn standalone_now_ns(_state: &mut RateLimiterState) -> u64 {
        crate::clock::monotonic_nanos()
    }
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let available = self.lock_state().tokens;
        f.debug_struct("RateLimiter")
            .field("max_tokens", &self.inner.max_tokens)
            .field("refill_interval", &self.inner.refill_interval)
            .field("available", &available)
            .finish()
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::time::Duration;

    use super::RateLimiter;

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzThrottleOp {
        TryAcquire,
        WaitDuration,
        AdvanceNanos(u64),
    }

    pub fn run_rate_limiter_sequence(max_tokens: u64, per_ns: u64, ops: &[FuzzThrottleOp]) {
        let per = Duration::from_nanos(per_ns);
        let limiter = RateLimiter::new(max_tokens, per);
        let start_ns = limiter.lock_state().last_refill_ns;
        let mut now_ns = start_ns;
        let mut total_granted: u128 = 0;

        for &op in ops.iter().take(64) {
            match op {
                FuzzThrottleOp::TryAcquire => {
                    let acquired = limiter.lock_state().try_acquire_at(
                        limiter.inner.max_tokens,
                        limiter.inner.refill_interval,
                        now_ns,
                    );
                    if acquired {
                        total_granted = total_granted.saturating_add(1);
                    }
                    if max_tokens == 0 {
                        assert!(
                            !acquired,
                            "zero-capacity RateLimiter must never grant tokens"
                        );
                    }
                }
                FuzzThrottleOp::WaitDuration => {
                    let wait = limiter.lock_state().wait_duration_at(
                        limiter.inner.max_tokens,
                        limiter.inner.refill_interval,
                        now_ns,
                    );
                    let state = limiter.lock_state();
                    if state.tokens > 0 {
                        assert_eq!(wait, Duration::ZERO);
                    } else if max_tokens == 0 || limiter.inner.refill_interval.is_zero() {
                        assert_eq!(wait, limiter.inner.refill_interval);
                    } else {
                        assert!(
                            wait > Duration::ZERO && wait <= limiter.inner.refill_interval,
                            "exhausted wait ({wait:?}) out of (0, {:?}]",
                            limiter.inner.refill_interval
                        );
                    }
                }
                FuzzThrottleOp::AdvanceNanos(delta) => {
                    now_ns = now_ns.saturating_add(delta);
                }
            }
            let state = limiter.lock_state();
            assert!(
                state.tokens <= max_tokens,
                "RateLimiter tokens ({}) exceeded max_tokens ({max_tokens})",
                state.tokens
            );
            assert!(
                state.last_refill_ns <= now_ns,
                "RateLimiter last_refill_ns ({}) exceeded synthetic clock ({now_ns})",
                state.last_refill_ns
            );
            let refill_ns = limiter.inner.refill_interval.as_nanos();
            let refilled = u128::from(now_ns.saturating_sub(start_ns))
                .checked_div(refill_ns)
                .unwrap_or(0);
            let max_allowed = u128::from(max_tokens).saturating_add(refilled);
            assert!(
                total_granted <= max_allowed,
                "RateLimiter conservation violated: granted={total_granted} > max_allowed={max_allowed}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_virtual_clock(f: impl FnOnce(&dyn Fn(Duration))) {
        #[cfg(not(target_arch = "wasm32"))]
        crate::runtime::fake::FakeRuntime::enter(|rt| {
            let advance = |dur: Duration| {
                let _ = rt.advance(dur);
            };
            f(&advance);
        });

        #[cfg(target_arch = "wasm32")]
        crate::clock::with_virtual_clock(|clock| {
            let advance = |dur: Duration| clock.advance(dur);
            f(&advance);
        });
    }

    #[test]
    fn new_starts_with_full_tokens() {
        with_virtual_clock(|_| {
            let limiter = RateLimiter::new(5, Duration::from_secs(1));
            for _ in 0..5 {
                assert!(limiter.try_acquire());
            }
            assert!(!limiter.try_acquire());
        });
    }

    #[test]
    fn try_acquire_returns_false_when_exhausted() {
        with_virtual_clock(|_| {
            let limiter = RateLimiter::new(2, Duration::from_secs(1));
            assert!(limiter.try_acquire());
            assert!(limiter.try_acquire());
            assert!(!limiter.try_acquire());
            assert!(!limiter.try_acquire());
        });
    }

    #[test]
    fn zero_tokens_always_denies() {
        let limiter = RateLimiter::new(0, Duration::from_secs(1));
        assert!(!limiter.try_acquire());
    }

    #[test]
    fn wait_duration_zero_when_tokens_available() {
        let limiter = RateLimiter::new(5, Duration::from_secs(1));
        #[cfg(not(target_arch = "wasm32"))]
        assert!(limiter.is_on_system_monotonic_clock());
        assert_eq!(limiter.wait_duration(), Duration::ZERO);
    }

    #[test]
    fn wait_duration_reports_exact_remaining_time_without_oversleep() {
        with_virtual_clock(|advance| {
            let limiter = RateLimiter::new(10, Duration::from_secs(1));
            for _ in 0..10 {
                assert!(limiter.try_acquire());
            }
            assert_eq!(limiter.wait_duration(), Duration::from_millis(100));
            advance(Duration::from_millis(99));
            assert_eq!(limiter.wait_duration(), Duration::from_millis(1));
            advance(Duration::from_millis(1));
            assert_eq!(limiter.wait_duration(), Duration::ZERO);
            assert!(limiter.try_acquire());
        });
    }

    #[test]
    fn full_bucket_idle_time_does_not_bank_extra_fractional_credit() {
        with_virtual_clock(|advance| {
            let limiter = RateLimiter::new(2, Duration::from_secs(2));
            // Sit idle while already full for 0.99s, then drain the 2-token burst.
            advance(Duration::from_millis(990));
            assert!(limiter.try_acquire());
            assert!(limiter.try_acquire());
            assert!(!limiter.try_acquire());

            // 10ms later must NOT refill a 3rd token: full 1s interval is required.
            advance(Duration::from_millis(10));
            assert!(!limiter.try_acquire());
            assert_eq!(limiter.wait_duration(), Duration::from_millis(990));

            advance(Duration::from_millis(990));
            assert!(limiter.try_acquire());

            // Similarly, idle for >2s while partially full refills to capacity
            // and discards any fractional remainder above full capacity.
            advance(Duration::from_millis(2_900));
            assert!(limiter.try_acquire());
            assert!(limiter.try_acquire());
            assert!(!limiter.try_acquire());
            advance(Duration::from_millis(200));
            assert!(!limiter.try_acquire());
            assert_eq!(limiter.wait_duration(), Duration::from_millis(800));
        });
    }

    #[test]
    fn huge_period_above_u64_nanos_does_not_truncate() {
        with_virtual_clock(|advance| {
            // `u64::MAX + 1` nanoseconds (~584.5 years): an unchecked `as u64`
            // cast would wrap this to 0 ns and break rate limiting completely.
            let huge = Duration::new(18_446_744_073, 709_551_616);
            let limiter = RateLimiter::new(1, huge);
            assert_eq!(limiter.inner.refill_interval, huge);
            assert!(limiter.try_acquire());
            assert!(!limiter.try_acquire());

            advance(Duration::from_secs(10));
            assert!(!limiter.try_acquire());
            assert_eq!(limiter.wait_duration(), huge - Duration::from_secs(10));
        });
    }

    #[test]
    fn refill_replenishes_after_interval() {
        with_virtual_clock(|advance| {
            let limiter = RateLimiter::new(1, Duration::from_millis(50));
            assert!(limiter.try_acquire());
            assert!(!limiter.try_acquire());
            advance(Duration::from_millis(49));
            assert!(!limiter.try_acquire());
            advance(Duration::from_millis(1));
            assert!(limiter.try_acquire());
        });
    }

    #[test]
    fn clone_shares_state() {
        with_virtual_clock(|_| {
            let a = RateLimiter::new(2, Duration::from_secs(10));
            let b = a.clone();
            assert!(a.try_acquire());
            assert!(b.try_acquire());
            assert!(!a.try_acquire());
            assert!(!b.try_acquire());
        });
    }

    #[test]
    fn debug_format() {
        let limiter = RateLimiter::new(5, Duration::from_secs(1));
        let dbg = format!("{limiter:?}");
        assert!(dbg.contains("RateLimiter"));
        assert!(dbg.contains("max_tokens"));
        assert!(dbg.contains("5"));
    }

    #[test]
    fn large_max_tokens_no_truncation() {
        let large = u32::MAX as u64 + 1;
        let limiter = RateLimiter::new(large, Duration::from_secs(1));
        assert!(limiter.try_acquire());
    }

    #[cfg(all(not(target_arch = "wasm32"), not(miri), feature = "tokio"))]
    #[tokio::test(start_paused = true)]
    async fn acquire_tracks_paused_tokio_clock_without_spinning_or_oversleeping() {
        use crate::runtime::{RuntimeCompletion, TokioRuntime};

        let limiter = RateLimiter::new(1, Duration::from_secs(10));
        let start = TokioRuntime::now();

        limiter.acquire::<TokioRuntime>().await;
        assert_eq!(TokioRuntime::now(), start);

        // Advance 9s before next acquire: remaining wait must be 1s, not 10s.
        tokio::time::advance(Duration::from_secs(9)).await;
        limiter.acquire::<TokioRuntime>().await;
        assert_eq!(TokioRuntime::now(), start + Duration::from_secs(10));

        limiter.acquire::<TokioRuntime>().await;
        assert_eq!(TokioRuntime::now(), start + Duration::from_secs(20));
    }

    #[cfg(all(not(target_arch = "wasm32"), not(miri), feature = "tokio"))]
    #[tokio::test(start_paused = true)]
    async fn standalone_wait_and_try_acquire_stay_coherent_inside_owning_current_thread_tokio_runtime()
     {
        use crate::runtime::{RuntimeCompletion, TokioRuntime};

        let limiter = RateLimiter::new(1, Duration::from_secs(1));
        let start = TokioRuntime::now();

        // First acquire claims the bucket on this `current_thread` Tokio runtime.
        limiter.acquire::<TokioRuntime>().await;
        assert_eq!(TokioRuntime::now(), start);

        // Repeated standalone `wait_duration()` / `try_acquire()` polls inside
        // the same runtime must neither discard elapsed time nor starve `acquire`.
        for elapsed_ms in [200u64, 400, 600, 900] {
            let target = start + Duration::from_millis(elapsed_ms);
            let step = target.saturating_duration_since(TokioRuntime::now());
            tokio::time::advance(step).await;
            assert!(!limiter.try_acquire());
            assert_eq!(
                limiter.wait_duration(),
                Duration::from_millis(1_000 - elapsed_ms)
            );
        }

        // Next `acquire` must complete at exact t=1000ms (100ms remaining), not
        // oversleep another full 1000ms.
        limiter.acquire::<TokioRuntime>().await;
        assert_eq!(TokioRuntime::now(), start + Duration::from_secs(1));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn acquire_with_zero_refill_interval_yields_cooperatively_and_is_cancellable() {
        use std::future::Future;
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};

        use crate::runtime::RuntimeCompletion;
        use crate::runtime::fake::FakeRuntime;
        use crate::runtime::time::RaceDeadline;

        for (max_tokens, per) in [(1, Duration::ZERO), (2, Duration::from_nanos(1))] {
            FakeRuntime::enter(|rt| {
                let limiter = RateLimiter::new(max_tokens, per);
                for _ in 0..max_tokens {
                    rt.block_on(limiter.acquire::<FakeRuntime>());
                }
                let deadline = FakeRuntime::now() + Duration::from_millis(50);
                let mut raced = pin!(RaceDeadline::<FakeRuntime, _>::new(
                    deadline,
                    limiter.acquire::<FakeRuntime>(),
                ));
                let mut cx = Context::from_waker(Waker::noop());
                // Must yield `Pending` instead of spinning synchronously forever.
                assert!(raced.as_mut().poll(&mut cx).is_pending());
                rt.advance(Duration::from_millis(50));
                assert_eq!(raced.as_mut().poll(&mut cx), Poll::Ready(None));
            });
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn standalone_methods_do_not_panic_or_freeze_after_fake_runtime_use() {
        use std::sync::atomic::{AtomicU64, Ordering};

        use crate::runtime::fake::FakeRuntime;

        let limiter = RateLimiter::new(1, Duration::from_secs(60));
        let clone = limiter.clone();
        FakeRuntime::enter(|rt| {
            // Advance virtual clock far ahead of wall time, then drain.
            rt.advance(Duration::from_secs(600));
            rt.block_on(limiter.acquire::<FakeRuntime>());
        });

        // Standalone inspection after `FakeRuntime::enter` exits must neither
        // panic nor freeze behind the +600s virtual clock offset.
        let synthetic = Arc::new(AtomicU64::new(1_000));
        let reader = Arc::clone(&synthetic);
        let _hook =
            crate::clock::install_test_clock(Arc::new(move || reader.load(Ordering::Acquire)));

        assert!(!clone.try_acquire());
        assert_eq!(clone.wait_duration(), Duration::from_secs(60));
        synthetic.fetch_add(60_000_000_000, Ordering::AcqRel);
        assert!(clone.try_acquire());
    }

    #[cfg(all(not(target_arch = "wasm32"), not(miri), feature = "tokio"))]
    #[test]
    fn shared_rate_limiter_works_across_runtimes_and_separate_paused_tokio_runtimes() {
        use crate::runtime::fake::FakeRuntime;
        use crate::runtime::{RuntimeCompletion, TokioRuntime};

        // 1. Used first on `FakeRuntime`, then on a paused `TokioRuntime`.
        let shared = RateLimiter::new(1, Duration::from_secs(2));
        FakeRuntime::enter(|rt| {
            rt.block_on(shared.acquire::<FakeRuntime>());
        });

        let rt1 = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        rt1.block_on(async {
            // Advance virtual clock far ahead (+60s) on the first paused Tokio runtime.
            tokio::time::advance(Duration::from_secs(60)).await;
            let t0 = TokioRuntime::now();
            shared.acquire::<TokioRuntime>().await;
            assert_eq!(TokioRuntime::now(), t0 + Duration::from_secs(2));
            let t1 = TokioRuntime::now();
            shared.acquire::<TokioRuntime>().await;
            assert_eq!(TokioRuntime::now(), t1 + Duration::from_secs(2));
        });

        // 2. Reused on a second paused Tokio runtime starting EARLIER than `rt1`.
        let rt2 = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        rt2.block_on(async {
            let start = TokioRuntime::now();
            shared.acquire::<TokioRuntime>().await;
            assert_eq!(TokioRuntime::now(), start + Duration::from_secs(2));
        });

        // 3. Reused on a third paused Tokio runtime advanced AHEAD of `rt2`:
        //    distinct `tokio::runtime::Id` must not grant phantom cross-runtime credit.
        let rt3 = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        rt3.block_on(async {
            tokio::time::advance(Duration::from_secs(300)).await;
            let start = TokioRuntime::now();
            shared.acquire::<TokioRuntime>().await;
            assert_eq!(TokioRuntime::now(), start + Duration::from_secs(2));
        });
    }
}
