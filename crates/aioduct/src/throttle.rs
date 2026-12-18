use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use crate::clock::RuntimeClockTracker;

/// A token-bucket rate limiter for throttling outgoing requests.
///
/// Tokens replenish at a fixed rate. Each request consumes one token.
/// When no tokens are available, the request waits until one is refilled.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<RateLimiterInner>,
}

struct RateLimiterInner {
    max_tokens: u64,
    refill_interval: Duration,
    tokens: AtomicU64,
    last_refill_ns: AtomicU64,
    #[cfg(not(target_arch = "wasm32"))]
    tracker: RuntimeClockTracker,
}

impl RateLimiter {
    /// Create a rate limiter that allows `max_tokens` requests per `per` duration.
    ///
    /// For example, `RateLimiter::new(10, Duration::from_secs(1))` allows 10 requests
    /// per second, refilling one token every 100ms.
    pub fn new(max_tokens: u64, per: Duration) -> Self {
        let refill_interval = if max_tokens > 0 {
            Duration::from_nanos((per.as_nanos() / max_tokens as u128) as u64)
        } else {
            per
        };
        let now_ns = crate::clock::monotonic_nanos();
        Self {
            inner: Arc::new(RateLimiterInner {
                max_tokens,
                refill_interval,
                tokens: AtomicU64::new(max_tokens),
                last_refill_ns: AtomicU64::new(now_ns),
                #[cfg(not(target_arch = "wasm32"))]
                tracker: RuntimeClockTracker::new(),
            }),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn runtime_now_ns<R: crate::runtime::RuntimeCompletion>(&self) -> u64 {
        let last = self.inner.last_refill_ns.load(Ordering::Acquire);
        self.inner.tracker.now_ns::<R>(last)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn acquire<R: crate::runtime::RuntimeCompletion>(&self) {
        loop {
            let now_ns = self.runtime_now_ns::<R>();
            if self.try_acquire_at(now_ns) {
                return;
            }
            let wait = self.wait_duration_at(now_ns);
            if wait.is_zero() {
                // Retry once in case a concurrent refill just made a token
                // available. Otherwise yield cooperatively even if
                // `R::sleep(Duration::ZERO)` completes immediately so outer
                // timeouts and other tasks are never starved.
                let retry_ns = self.runtime_now_ns::<R>();
                if self.try_acquire_at(retry_ns) {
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
        self.try_acquire_at(crate::clock::monotonic_nanos())
    }

    fn try_acquire_at(&self, now_ns: u64) -> bool {
        self.refill_at(now_ns);
        self.inner
            .tokens
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                if current > 0 { Some(current - 1) } else { None }
            })
            .is_ok()
    }

    /// Returns the duration to wait before a token becomes available,
    /// or `Duration::ZERO` if one is available now.
    pub fn wait_duration(&self) -> Duration {
        self.wait_duration_at(crate::clock::monotonic_nanos())
    }

    fn wait_duration_at(&self, now_ns: u64) -> Duration {
        self.refill_at(now_ns);
        if self.inner.tokens.load(Ordering::Relaxed) > 0 {
            Duration::ZERO
        } else {
            self.inner.refill_interval
        }
    }

    fn refill_at(&self, now_ns: u64) {
        let inner = &self.inner;
        let last = inner.last_refill_ns.load(Ordering::Acquire);
        let elapsed_ns = now_ns.saturating_sub(last);
        let refill_ns = inner.refill_interval.as_nanos() as u64;
        if refill_ns == 0 {
            return;
        }
        let new_tokens = elapsed_ns / refill_ns;
        if new_tokens > 0 {
            let consumed_ns = new_tokens * refill_ns;
            let won_refill = inner
                .last_refill_ns
                .try_update(Ordering::AcqRel, Ordering::Acquire, |l| {
                    if l == last {
                        Some(l + consumed_ns)
                    } else {
                        None
                    }
                })
                .is_ok();
            if won_refill {
                inner
                    .tokens
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                        Some(current.saturating_add(new_tokens).min(inner.max_tokens))
                    })
                    .ok();
            }
        }
    }
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("max_tokens", &self.inner.max_tokens)
            .field("refill_interval", &self.inner.refill_interval)
            .field("available", &self.inner.tokens.load(Ordering::Relaxed))
            .finish()
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::sync::atomic::Ordering;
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
        let mut now_ns = limiter.inner.last_refill_ns.load(Ordering::Acquire);

        for &op in ops.iter().take(64) {
            match op {
                FuzzThrottleOp::TryAcquire => {
                    let acquired = limiter.try_acquire_at(now_ns);
                    if max_tokens == 0 {
                        assert!(
                            !acquired,
                            "zero-capacity RateLimiter must never grant tokens"
                        );
                    }
                }
                FuzzThrottleOp::WaitDuration => {
                    let wait = limiter.wait_duration_at(now_ns);
                    if limiter.inner.tokens.load(Ordering::Relaxed) > 0 {
                        assert_eq!(wait, Duration::ZERO);
                    } else {
                        assert_eq!(wait, limiter.inner.refill_interval);
                    }
                }
                FuzzThrottleOp::AdvanceNanos(delta) => {
                    now_ns = now_ns.saturating_add(delta);
                }
            }
            let available = limiter.inner.tokens.load(Ordering::Relaxed);
            assert!(
                available <= max_tokens,
                "RateLimiter tokens ({available}) exceeded max_tokens ({max_tokens})"
            );
            let last = limiter.inner.last_refill_ns.load(Ordering::Acquire);
            assert!(
                last <= now_ns,
                "RateLimiter last_refill_ns ({last}) exceeded synthetic clock ({now_ns})"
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
        assert_eq!(limiter.wait_duration(), Duration::ZERO);
    }

    #[test]
    fn wait_duration_nonzero_when_exhausted() {
        with_virtual_clock(|advance| {
            let limiter = RateLimiter::new(10, Duration::from_secs(1));
            for _ in 0..10 {
                assert!(limiter.try_acquire());
            }
            assert_eq!(limiter.wait_duration(), Duration::from_millis(100));
            advance(Duration::from_millis(99));
            assert_eq!(limiter.wait_duration(), Duration::from_millis(100));
            advance(Duration::from_millis(1));
            assert_eq!(limiter.wait_duration(), Duration::ZERO);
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

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn acquire_tracks_paused_tokio_clock_without_spinning() {
        use crate::runtime::{RuntimeCompletion, TokioRuntime};

        let limiter = RateLimiter::new(1, Duration::from_secs(2));
        let start = TokioRuntime::now();

        limiter.acquire::<TokioRuntime>().await;
        assert_eq!(TokioRuntime::now(), start);

        limiter.acquire::<TokioRuntime>().await;
        assert_eq!(TokioRuntime::now(), start + Duration::from_secs(2));

        limiter.acquire::<TokioRuntime>().await;
        assert_eq!(TokioRuntime::now(), start + Duration::from_secs(4));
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
    fn standalone_methods_do_not_panic_after_fake_runtime_use() {
        use crate::runtime::fake::FakeRuntime;

        let limiter = RateLimiter::new(1, Duration::from_secs(60));
        let clone = limiter.clone();
        FakeRuntime::enter(|rt| {
            rt.block_on(limiter.acquire::<FakeRuntime>());
        });
        // Inspecting the clone outside `FakeRuntime::enter` stays on
        // `clock::monotonic_nanos()` and never panics.
        assert!(!clone.try_acquire());
        assert_eq!(clone.wait_duration(), Duration::from_secs(60));
    }

    #[cfg(feature = "tokio")]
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
            assert!(TokioRuntime::now().saturating_duration_since(t0) <= Duration::from_secs(2));
            let t1 = TokioRuntime::now();
            shared.acquire::<TokioRuntime>().await;
            assert_eq!(TokioRuntime::now(), t1 + Duration::from_secs(2));
        });

        // 2. Reused on a second paused Tokio runtime starting at an earlier instant
        //    than `rt1`'s advanced clock (+60s). Must re-anchor and refill in 2s.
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
    }
}
