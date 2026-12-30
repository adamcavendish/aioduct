use std::marker::PhantomData;
use std::sync::Arc;
#[cfg(target_arch = "wasm32")]
use std::sync::Mutex;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use parking_lot::Mutex;

#[cfg(not(target_arch = "wasm32"))]
use crate::clock::AttachedClock;
#[cfg(any(test, feature = "__fuzz"))]
use crate::clock::MonoClock;
use crate::clock::{OnceMonoClock, SystemClock, duration_from_nanos_u128};
use crate::core::time::MonoTime;
use crate::error::AioductError;

fn validate_rate_limit(max_tokens: u64, per: Duration) -> Result<Duration, AioductError> {
    if max_tokens == 0 {
        return Err(AioductError::ZeroLimit {
            field: "max_tokens",
        });
    }
    if per.is_zero() {
        return Err(AioductError::ZeroLimit { field: "per" });
    }
    let interval_ns = per.as_nanos() / u128::from(max_tokens);
    if interval_ns == 0 {
        return Err(AioductError::InvalidConfig {
            field: "rate_limiter",
            message: "refill interval (per / max_tokens) must be at least 1 nanosecond".to_owned(),
        });
    }
    Ok(duration_from_nanos_u128(interval_ns))
}

/// Token-bucket rate limiter for throttling outgoing HTTP requests.
///
/// Cheap to clone — clones share the same bucket state and monotonic clock.
///
/// # Clock ownership
///
/// - [`RateLimiter::new`] binds to the process-global OS monotonic clock
///   ([`SystemClock`]) and can be shared safely across multiple clients and
///   runtimes via `HttpEngineBuilder::system_rate_limiter`. When a client
///   awaits refill on a system-bound limiter, it uses an OS-monotonic timer
///   matching that clock.
/// - `RateLimiter::for_runtime` (on native targets) binds to runtime `R`'s
///   monotonic clock (including `tokio::time::pause()` and custom
///   `RuntimeCompletion` simulators) and attaches to matching clients via
///   `HttpEngineBuilder::rate_limiter`.
/// - Builder shortcuts such as `HttpEngineBuilder::max_requests_per_sec`
///   automatically construct a runtime-bound limiter for the client's runtime.
///
/// Do **not** share a runtime-bound `RateLimiter<TokioRuntime>` across
/// multiple clients or runtimes under `tokio::time::pause()`; paused Tokio
/// clocks are only supported for single-runtime tests.
pub struct RateLimiter<D = SystemClock> {
    inner: Arc<RateLimiterInner>,
    _clock: PhantomData<fn(D) -> D>,
}

impl<D> Clone for RateLimiter<D> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            _clock: PhantomData,
        }
    }
}

struct RateLimiterInner {
    clock: OnceMonoClock,
    max_tokens: u64,
    refill_interval: Duration,
    state: Mutex<RateLimiterState>,
}

struct RateLimiterState {
    tokens: u64,
    last_refill: Option<MonoTime>,
}

#[cfg(not(target_arch = "wasm32"))]
enum AcquireDecision {
    Granted,
    WaitUntil(MonoTime),
}

impl RateLimiterState {
    fn refill_at(&mut self, max_tokens: u64, refill_interval: Duration, now: MonoTime) {
        let Some(last) = self.last_refill else {
            self.last_refill = Some(now);
            return;
        };
        // While the bucket is at full capacity, idle time cannot bank
        // fractional refill credit beyond `max_tokens`.
        if self.tokens >= max_tokens {
            if now > last {
                self.last_refill = Some(now);
            }
            return;
        }
        let elapsed = now.saturating_duration_since(last);
        if elapsed < refill_interval {
            return;
        }
        // `refill_interval >= 1ns` is enforced at construction.
        let refill_ns = refill_interval.as_nanos();
        let new_tokens_u128 = elapsed.as_nanos() / refill_ns;
        if new_tokens_u128 == 0 {
            return;
        }
        let deficit = max_tokens - self.tokens;
        if new_tokens_u128 >= u128::from(deficit) {
            self.tokens = max_tokens;
            self.last_refill = Some(now);
        } else {
            // `new_tokens_u128 < deficit <= u64::MAX`, and
            // `new_tokens_u128 * refill_ns <= elapsed.as_nanos() <= Duration::MAX.as_nanos()`.
            let consumed = duration_from_nanos_u128(new_tokens_u128 * refill_ns);
            self.tokens += new_tokens_u128 as u64;
            self.last_refill = Some(last.saturating_add(consumed));
        }
    }

    fn try_acquire_at(
        &mut self,
        max_tokens: u64,
        refill_interval: Duration,
        now: MonoTime,
    ) -> bool {
        self.refill_at(max_tokens, refill_interval, now);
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
        now: MonoTime,
    ) -> Duration {
        self.refill_at(max_tokens, refill_interval, now);
        if self.tokens > 0 {
            return Duration::ZERO;
        }
        let last = self.last_refill.unwrap_or(now);
        let elapsed = now.saturating_duration_since(last);
        refill_interval.saturating_sub(elapsed)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn acquire_or_deadline_at(
        &mut self,
        max_tokens: u64,
        refill_interval: Duration,
        now: MonoTime,
    ) -> AcquireDecision {
        if self.try_acquire_at(max_tokens, refill_interval, now) {
            return AcquireDecision::Granted;
        }
        let last = self.last_refill.unwrap_or(now);
        AcquireDecision::WaitUntil(last.saturating_add(refill_interval))
    }
}

impl RateLimiter<SystemClock> {
    /// Create a rate limiter on the process-global OS monotonic clock that
    /// allows `max_tokens` requests per `per` duration.
    ///
    /// For example, `RateLimiter::new(10, Duration::from_secs(1))` allows 10
    /// requests per second, refilling one token every 100ms.
    ///
    /// # Errors
    ///
    /// - [`AioductError::ZeroLimit`] (`field: "max_tokens"`) if `max_tokens` is `0`.
    /// - [`AioductError::ZeroLimit`] (`field: "per"`) if `per` is [`Duration::ZERO`].
    /// - [`AioductError::InvalidConfig`] (`field: "rate_limiter"`) if
    ///   `per / max_tokens` is less than 1 nanosecond.
    pub fn new(max_tokens: u64, per: Duration) -> Result<Self, AioductError> {
        Self::from_once_clock(max_tokens, per, OnceMonoClock::system())
    }

    /// Create a rate limiter bound to runtime `R`'s monotonic clock.
    ///
    /// Anchors lazily on first timed operation so builders and tests can
    /// construct the limiter outside an entered runtime context.
    ///
    /// # Errors
    ///
    /// - [`AioductError::ZeroLimit`] (`field: "max_tokens"`) if `max_tokens` is `0`.
    /// - [`AioductError::ZeroLimit`] (`field: "per"`) if `per` is [`Duration::ZERO`].
    /// - [`AioductError::InvalidConfig`] (`field: "rate_limiter"`) if
    ///   `per / max_tokens` is less than 1 nanosecond.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn for_runtime<R: crate::runtime::RuntimeCompletion>(
        max_tokens: u64,
        per: Duration,
    ) -> Result<RateLimiter<R>, AioductError> {
        RateLimiter::<R>::from_once_clock(max_tokens, per, OnceMonoClock::for_runtime::<R>())
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn with_clock(
        max_tokens: u64,
        per: Duration,
        clock: MonoClock,
    ) -> Result<Self, AioductError> {
        Self::from_once_clock(max_tokens, per, OnceMonoClock::fixed(clock))
    }
}

impl<D> RateLimiter<D> {
    fn from_once_clock(
        max_tokens: u64,
        per: Duration,
        clock: OnceMonoClock,
    ) -> Result<Self, AioductError> {
        let refill_interval = validate_rate_limit(max_tokens, per)?;
        Ok(Self {
            inner: Arc::new(RateLimiterInner {
                clock,
                max_tokens,
                refill_interval,
                state: Mutex::new(RateLimiterState {
                    tokens: max_tokens,
                    last_refill: None,
                }),
            }),
            _clock: PhantomData,
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn into_attached(self) -> RateLimiter<AttachedClock> {
        RateLimiter {
            inner: self.inner,
            _clock: PhantomData,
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
    pub(crate) async fn acquire<R: crate::runtime::RuntimeCompletion>(&self) {
        self.inner.clock.assert_limiter_runtime::<R>();
        loop {
            let deadline = {
                let mut state = self.lock_state();
                let now = self.inner.clock.now();
                match state.acquire_or_deadline_at(
                    self.inner.max_tokens,
                    self.inner.refill_interval,
                    now,
                ) {
                    AcquireDecision::Granted => return,
                    AcquireDecision::WaitUntil(end) => end,
                }
            };
            self.inner.clock.sleep_for_limiter::<R>(deadline).await;
        }
    }

    /// Try to acquire a token without waiting.
    /// Returns `true` if a token was available.
    pub fn try_acquire(&self) -> bool {
        let mut state = self.lock_state();
        let now = self.inner.clock.now();
        state.try_acquire_at(self.inner.max_tokens, self.inner.refill_interval, now)
    }

    /// Returns the duration to wait before a token becomes available,
    /// or `Duration::ZERO` if one is available now.
    pub fn wait_duration(&self) -> Duration {
        let mut state = self.lock_state();
        let now = self.inner.clock.now();
        state.wait_duration_at(self.inner.max_tokens, self.inner.refill_interval, now)
    }

    #[cfg(test)]
    pub(crate) fn is_system_clock(&self) -> bool {
        self.inner.clock.is_system()
    }
}

impl<D> std::fmt::Debug for RateLimiter<D> {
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
    use std::cell::Cell;
    use std::time::Duration;

    use crate::clock::MonoClock;
    use crate::core::time::MonoTime;

    use super::RateLimiter;

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzThrottleOp {
        TryAcquire,
        WaitDuration,
        AdvanceNanos(u64),
    }

    pub fn run_rate_limiter_sequence(max_tokens: u64, per_ns: u64, ops: &[FuzzThrottleOp]) {
        thread_local! {
            static NOW: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
        }
        fn read_now() -> MonoTime {
            NOW.with(Cell::get)
        }

        let per = Duration::from_nanos(per_ns);
        let Ok(limiter) =
            RateLimiter::with_clock(max_tokens, per, MonoClock::from_mono_fn(read_now))
        else {
            assert!(
                max_tokens == 0 || per.is_zero() || per.as_nanos() < u128::from(max_tokens),
                "unexpected validation rejection for max_tokens={max_tokens}, per={per:?}"
            );
            return;
        };

        let start = MonoTime::ZERO;
        NOW.with(|c| c.set(start));
        let mut now = start;
        let mut total_granted: u128 = 0;

        for &op in ops.iter().take(64) {
            match op {
                FuzzThrottleOp::TryAcquire => {
                    let acquired = limiter.try_acquire();
                    if acquired {
                        total_granted = total_granted.saturating_add(1);
                    }
                }
                FuzzThrottleOp::WaitDuration => {
                    let wait = limiter.wait_duration();
                    let state = limiter.lock_state();
                    if state.tokens > 0 {
                        assert_eq!(wait, Duration::ZERO);
                    } else {
                        assert!(
                            wait > Duration::ZERO && wait <= limiter.inner.refill_interval,
                            "exhausted wait ({wait:?}) out of (0, {:?}]",
                            limiter.inner.refill_interval
                        );
                    }
                }
                FuzzThrottleOp::AdvanceNanos(delta) => {
                    now = now.saturating_add(Duration::from_nanos(delta));
                    NOW.with(|c| c.set(now));
                }
            }
            let state = limiter.lock_state();
            assert!(
                state.tokens <= max_tokens,
                "RateLimiter tokens ({}) exceeded max_tokens ({max_tokens})",
                state.tokens
            );
            if let Some(last) = state.last_refill {
                assert!(
                    last <= now,
                    "RateLimiter last_refill ({last:?}) exceeded synthetic clock ({now:?})"
                );
            }
            let refill_ns = limiter.inner.refill_interval.as_nanos();
            let elapsed_ns = now.saturating_duration_since(start).as_nanos();
            let refilled = elapsed_ns / refill_ns;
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
    use std::cell::Cell;

    use super::*;

    thread_local! {
        static TEST_NOW: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
    }

    fn read_test_now() -> MonoTime {
        TEST_NOW.with(Cell::get)
    }

    fn with_virtual_clock(f: impl FnOnce(MonoClock, &dyn Fn(Duration))) {
        TEST_NOW.with(|c| c.set(MonoTime::ZERO));
        let advance = |dur: Duration| {
            TEST_NOW.with(|c| c.set(c.get().saturating_add(dur)));
        };
        f(MonoClock::from_mono_fn(read_test_now), &advance);
    }

    #[test]
    fn new_starts_with_full_tokens() {
        with_virtual_clock(|clock, _| {
            let limiter = RateLimiter::with_clock(5, Duration::from_secs(1), clock).unwrap();
            for _ in 0..5 {
                assert!(limiter.try_acquire());
            }
            assert!(!limiter.try_acquire());
        });
    }

    #[test]
    fn try_acquire_returns_false_when_exhausted() {
        with_virtual_clock(|clock, _| {
            let limiter = RateLimiter::with_clock(2, Duration::from_secs(1), clock).unwrap();
            assert!(limiter.try_acquire());
            assert!(limiter.try_acquire());
            assert!(!limiter.try_acquire());
            assert!(!limiter.try_acquire());
        });
    }

    #[test]
    fn invalid_zero_or_sub_nanosecond_limits_return_structured_errors() {
        let zero_tokens = RateLimiter::new(0, Duration::from_secs(1)).unwrap_err();
        let zero_per = RateLimiter::new(1, Duration::ZERO).unwrap_err();
        assert_eq!(
            zero_tokens,
            AioductError::ZeroLimit {
                field: "max_tokens"
            }
        );
        assert_eq!(zero_per, AioductError::ZeroLimit { field: "per" });
        assert_ne!(zero_tokens, zero_per);
        assert_eq!(zero_tokens.clone(), zero_tokens);
        assert!(zero_tokens.to_string().contains("max_tokens"));
        assert!(zero_per.to_string().contains("per"));

        // Exact 1 req/ns boundary succeeds; 1_000_000_001 per 1s fails.
        assert!(RateLimiter::new(1_000_000_000, Duration::from_secs(1)).is_ok());
        let sub_ns = RateLimiter::new(1_000_000_001, Duration::from_secs(1)).unwrap_err();
        assert!(matches!(
            sub_ns,
            AioductError::InvalidConfig {
                field: "rate_limiter",
                ..
            }
        ));
        assert_eq!(sub_ns.clone(), sub_ns);
        assert!(sub_ns.to_string().contains("rate_limiter"));
        assert!(matches!(
            RateLimiter::new(2, Duration::from_nanos(1)).unwrap_err(),
            AioductError::InvalidConfig {
                field: "rate_limiter",
                ..
            }
        ));
        // `u32::MAX + 1` per 1s truncates to < 1ns per token; rejected cleanly.
        assert!(matches!(
            RateLimiter::new(u64::from(u32::MAX) + 1, Duration::from_secs(1)).unwrap_err(),
            AioductError::InvalidConfig {
                field: "rate_limiter",
                ..
            }
        ));

        #[cfg(not(target_arch = "wasm32"))]
        {
            use crate::runtime::fake::FakeRuntime;

            assert_eq!(
                RateLimiter::for_runtime::<FakeRuntime>(0, Duration::from_secs(1)).unwrap_err(),
                AioductError::ZeroLimit {
                    field: "max_tokens"
                }
            );
            assert_eq!(
                RateLimiter::for_runtime::<FakeRuntime>(1, Duration::ZERO).unwrap_err(),
                AioductError::ZeroLimit { field: "per" }
            );
            assert!(
                RateLimiter::for_runtime::<FakeRuntime>(1_000_000_000, Duration::from_secs(1))
                    .is_ok()
            );
            assert!(matches!(
                RateLimiter::for_runtime::<FakeRuntime>(1_000_000_001, Duration::from_secs(1))
                    .unwrap_err(),
                AioductError::InvalidConfig {
                    field: "rate_limiter",
                    ..
                }
            ));
        }
    }

    #[test]
    fn wait_duration_zero_when_tokens_available() {
        let limiter = RateLimiter::new(5, Duration::from_secs(1)).unwrap();
        assert!(limiter.is_system_clock());
        assert_eq!(limiter.wait_duration(), Duration::ZERO);
    }

    #[test]
    fn wait_duration_reports_exact_remaining_time_without_oversleep() {
        with_virtual_clock(|clock, advance| {
            let limiter = RateLimiter::with_clock(10, Duration::from_secs(1), clock).unwrap();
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
        with_virtual_clock(|clock, advance| {
            let limiter = RateLimiter::with_clock(2, Duration::from_secs(2), clock).unwrap();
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
    fn backward_clock_step_never_mints_phantom_tokens() {
        with_virtual_clock(|clock, advance| {
            let limiter = RateLimiter::with_clock(1, Duration::from_secs(1), clock).unwrap();
            advance(Duration::from_secs(10));
            assert!(limiter.try_acquire());
            assert!(!limiter.try_acquire());

            // Step clock backward by 5s, then back to +10s: zero phantom refill.
            TEST_NOW.with(|c| c.set(MonoTime::ZERO.plus(Duration::from_secs(5))));
            assert!(!limiter.try_acquire());
            assert_eq!(limiter.wait_duration(), Duration::from_secs(1));

            TEST_NOW.with(|c| c.set(MonoTime::ZERO.plus(Duration::from_secs(10))));
            assert!(!limiter.try_acquire());
            assert_eq!(limiter.wait_duration(), Duration::from_secs(1));

            // Only strictly forward progress beyond t=10s counts.
            advance(Duration::from_secs(1));
            assert!(limiter.try_acquire());
        });
    }

    #[test]
    fn huge_period_above_u64_nanos_does_not_truncate() {
        with_virtual_clock(|clock, advance| {
            // `u64::MAX + 1` nanoseconds (~584.5 years): an unchecked `as u64`
            // cast would wrap this to 0 ns and break rate limiting completely.
            let huge = Duration::new(18_446_744_073, 709_551_616);
            let limiter = RateLimiter::with_clock(1, huge, clock).unwrap();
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
        with_virtual_clock(|clock, advance| {
            let limiter = RateLimiter::with_clock(1, Duration::from_millis(50), clock).unwrap();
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
        with_virtual_clock(|clock, _| {
            let a = RateLimiter::with_clock(2, Duration::from_secs(10), clock).unwrap();
            let b = a.clone();
            assert!(a.try_acquire());
            assert!(b.try_acquire());
            assert!(!a.try_acquire());
            assert!(!b.try_acquire());
        });
    }

    #[test]
    fn debug_format() {
        let limiter = RateLimiter::new(5, Duration::from_secs(1)).unwrap();
        let dbg = format!("{limiter:?}");
        assert!(dbg.contains("RateLimiter"));
        assert!(dbg.contains("max_tokens"));
        assert!(dbg.contains("5"));
    }

    #[test]
    fn large_max_tokens_with_matching_period_no_truncation() {
        let large = u64::from(u32::MAX) + 1;
        let limiter = RateLimiter::new(large, Duration::from_secs(5)).unwrap();
        assert!(limiter.try_acquire());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn for_runtime_constructs_outside_fake_runtime_and_anchors_lazily() {
        use crate::runtime::fake::FakeRuntime;

        let limiter = RateLimiter::for_runtime::<FakeRuntime>(1, Duration::from_secs(10)).unwrap();
        let clone = limiter.clone();
        assert!(!limiter.is_system_clock());

        FakeRuntime::enter(|rt| {
            rt.advance(Duration::from_secs(5));
            assert!(limiter.try_acquire());
            assert!(!clone.try_acquire());

            rt.advance(Duration::from_secs(9));
            assert_eq!(clone.wait_duration(), Duration::from_secs(1));

            rt.block_on(limiter.acquire::<FakeRuntime>());
            assert_eq!(clone.wait_duration(), Duration::from_secs(10));
        });
    }

    #[cfg(all(not(target_arch = "wasm32"), not(miri), feature = "tokio"))]
    #[tokio::test(start_paused = true)]
    async fn acquire_tracks_paused_tokio_clock_without_spinning_or_oversleeping() {
        use crate::runtime::{RuntimeCompletion, TokioRuntime};

        let limiter = RateLimiter::for_runtime::<TokioRuntime>(1, Duration::from_secs(10)).unwrap();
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
    async fn standalone_wait_and_try_acquire_stay_coherent_with_runtime_bound_limiter() {
        use crate::runtime::{RuntimeCompletion, TokioRuntime};

        let limiter = RateLimiter::for_runtime::<TokioRuntime>(1, Duration::from_secs(1)).unwrap();
        let start = TokioRuntime::now();

        limiter.acquire::<TokioRuntime>().await;
        assert_eq!(TokioRuntime::now(), start);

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

        limiter.acquire::<TokioRuntime>().await;
        assert_eq!(TokioRuntime::now(), start + Duration::from_secs(1));
    }

    #[cfg(all(not(target_arch = "wasm32"), not(miri), feature = "tokio"))]
    #[tokio::test(start_paused = true)]
    async fn system_rate_limiter_under_paused_tokio_does_not_spin_or_refill_on_virtual_advance() {
        use std::future::Future;
        use std::pin::pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Wake, Waker};

        use crate::runtime::{RuntimeCompletion as _, TokioRuntime};

        struct CountingWaker(AtomicUsize);
        impl Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let limiter = RateLimiter::new(1, Duration::from_secs(60)).unwrap();
        assert!(limiter.try_acquire());

        let wakes = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        let mut fut = pin!(limiter.acquire::<TokioRuntime>());
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(
            wakes.0.load(Ordering::SeqCst),
            0,
            "SystemClock limiter must not self-wake/spin when pending"
        );

        // Advancing Tokio's virtual clock by 120s must NOT wake or refill the
        // OS-clock bucket.
        tokio::time::advance(Duration::from_secs(120)).await;
        assert_eq!(
            wakes.0.load(Ordering::SeqCst),
            0,
            "Tokio virtual advance must not wake a SystemClock limiter"
        );
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert!(!limiter.try_acquire());

        // A short real-time SystemClock limiter completes on OS monotonic time
        // while Tokio's virtual clock stays paused.
        let tokio_before = TokioRuntime::now();
        let fast = RateLimiter::new(1, Duration::from_millis(25)).unwrap();
        assert!(fast.try_acquire());
        fast.acquire::<TokioRuntime>().await;
        assert_eq!(
            TokioRuntime::now(),
            tokio_before,
            "SystemClock limiter completion must not advance paused Tokio time"
        );
    }

    #[cfg(all(
        not(target_arch = "wasm32"),
        not(miri),
        feature = "tokio",
        feature = "smol",
        feature = "compio"
    ))]
    #[test]
    fn system_rate_limiter_shares_budget_across_production_runtimes() {
        use crate::runtime::{CompioRuntime, RuntimeCompletion as _, SmolRuntime, TokioRuntime};

        let shared = RateLimiter::new(2, Duration::from_millis(200)).unwrap();
        // Capture before the first acquire: consuming 3 tokens from a 2-token
        // burst at 100 ms/token must span at least 100 ms regardless of runtime
        // startup latency between Tokio, smol, and compio.
        let burst_start = std::time::Instant::now();
        TokioRuntime::block_on(async {
            shared.acquire::<TokioRuntime>().await;
        })
        .unwrap();
        SmolRuntime::block_on(async {
            shared.acquire::<SmolRuntime>().await;
        })
        .unwrap();
        CompioRuntime::block_on(async {
            shared.acquire::<CompioRuntime>().await;
        })
        .unwrap();
        assert!(
            burst_start.elapsed() >= Duration::from_millis(100),
            "3 acquires on a 2/200ms shared OS-monotonic limiter must span >= 100ms, got {:?}",
            burst_start.elapsed()
        );
    }
}
