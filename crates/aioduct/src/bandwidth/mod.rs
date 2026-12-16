#[cfg(not(target_arch = "wasm32"))]
mod body;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use body::BandwidthBody;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// A token-bucket bandwidth limiter for throttling download throughput.
///
/// Unlike [`RateLimiter`](crate::RateLimiter) which limits requests per second,
/// this limits bytes per second. It is designed to be attached to the client
/// and applied to response bodies.
#[derive(Clone)]
pub struct BandwidthLimiter {
    inner: Arc<BandwidthInner>,
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct TestClock {
    now_ns: Arc<AtomicU64>,
}

#[cfg(test)]
impl TestClock {
    pub(crate) fn new() -> Self {
        Self {
            now_ns: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn now_nanos(&self) -> u64 {
        self.now_ns.load(Ordering::Acquire)
    }

    pub(crate) fn advance(&self, duration: Duration) {
        let delta_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        let _ = self
            .now_ns
            .try_update(Ordering::AcqRel, Ordering::Acquire, |now| {
                Some(now.saturating_add(delta_ns))
            });
    }
}

struct BandwidthInner {
    bytes_per_sec: u64,
    tokens: AtomicU64,
    last_refill_ns: AtomicU64,
    #[cfg(test)]
    clock: Option<TestClock>,
}

impl BandwidthLimiter {
    /// Create a bandwidth limiter that allows `bytes_per_sec` bytes per second.
    ///
    /// # Panics
    ///
    /// Panics if `bytes_per_sec` is 0.
    pub fn new(bytes_per_sec: u64) -> Self {
        assert!(bytes_per_sec > 0, "bytes_per_sec must be greater than 0");
        let now_ns = crate::clock::monotonic_nanos();
        Self {
            inner: Arc::new(BandwidthInner {
                bytes_per_sec,
                tokens: AtomicU64::new(bytes_per_sec),
                last_refill_ns: AtomicU64::new(now_ns),
                #[cfg(test)]
                clock: None,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_clock(bytes_per_sec: u64, clock: TestClock) -> Self {
        assert!(bytes_per_sec > 0, "bytes_per_sec must be greater than 0");
        let now_ns = clock.now_nanos();
        Self {
            inner: Arc::new(BandwidthInner {
                bytes_per_sec,
                tokens: AtomicU64::new(bytes_per_sec),
                last_refill_ns: AtomicU64::new(now_ns),
                clock: Some(clock),
            }),
        }
    }

    fn now_nanos(&self) -> u64 {
        #[cfg(test)]
        if let Some(clock) = &self.inner.clock {
            return clock.now_nanos();
        }
        crate::clock::monotonic_nanos()
    }

    /// Try to consume `n` bytes. Returns the number of bytes actually granted
    /// (may be less than requested or zero).
    pub fn try_consume(&self, n: u64) -> u64 {
        self.refill();
        let mut consumed = 0;
        self.inner
            .tokens
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                let take = current.min(n);
                consumed = take;
                Some(current - take)
            })
            .ok();
        consumed
    }

    /// Returns the duration to wait before bytes become available.
    pub fn wait_duration(&self, bytes_needed: u64) -> Duration {
        self.refill();
        let available = self.inner.tokens.load(Ordering::Relaxed);
        if available >= bytes_needed {
            return Duration::ZERO;
        }
        let deficit = bytes_needed - available;
        let bps = self.inner.bytes_per_sec.max(1) as u128;
        let nanos = (deficit as u128 * 1_000_000_000u128 / bps).min(u64::MAX as u128) as u64;
        Duration::from_nanos(nanos)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn body_refill_delay(&self, remaining: u64) -> Duration {
        // A short grant drained the bucket. Aim for 10 ms of data, or the
        // rest of this frame if smaller. Even at 1 B/s a batch fits the bucket.
        const BATCHES_PER_SECOND: u64 = 100;
        let rate = self.inner.bytes_per_sec;
        let batch = remaining.min(rate.div_ceil(BATCHES_PER_SECOND));
        let nanos = (u128::from(batch) * 1_000_000_000).div_ceil(u128::from(rate));
        Duration::from_nanos(nanos as u64)
    }

    fn refill(&self) {
        let inner = &self.inner;
        let now = self.now_nanos();
        let last = inner.last_refill_ns.load(Ordering::Relaxed);
        let elapsed_ns = now.saturating_sub(last);
        if elapsed_ns == 0 {
            return;
        }

        let new_bytes = (elapsed_ns as u128 * inner.bytes_per_sec as u128 / 1_000_000_000) as u64;
        if new_bytes == 0 {
            return;
        }

        let consumed_ns =
            (new_bytes as u128 * 1_000_000_000u128 / inner.bytes_per_sec.max(1) as u128) as u64;
        let won_refill = inner
            .last_refill_ns
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |l| {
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
                    Some(current.saturating_add(new_bytes).min(inner.bytes_per_sec))
                })
                .ok();
        }
    }
}

impl std::fmt::Debug for BandwidthLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BandwidthLimiter")
            .field("bytes_per_sec", &self.inner.bytes_per_sec)
            .field("available", &self.inner.tokens.load(Ordering::Relaxed))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn body_refill_delay_bounds_batches_and_rounds_up() {
        let limiter = BandwidthLimiter::new(1_000);
        assert_eq!(limiter.body_refill_delay(2_000), Duration::from_millis(10));
        assert_eq!(limiter.body_refill_delay(3), Duration::from_millis(3));
        assert_eq!(
            BandwidthLimiter::new(1).body_refill_delay(2),
            Duration::from_secs(1)
        );
        assert_eq!(
            BandwidthLimiter::new(u64::MAX).body_refill_delay(1),
            Duration::from_nanos(1)
        );
    }

    #[test]
    fn new_starts_with_full_bandwidth() {
        let bw = BandwidthLimiter::with_clock(1, TestClock::new());
        assert_eq!(bw.try_consume(1), 1);
        assert_eq!(bw.try_consume(1), 0);
    }

    #[test]
    fn wait_duration_zero_when_available() {
        let bw = BandwidthLimiter::new(1000);
        assert_eq!(bw.wait_duration(100), Duration::ZERO);
    }

    #[test]
    fn wait_duration_nonzero_when_exhausted() {
        let clock = TestClock::new();
        let bw = BandwidthLimiter::with_clock(1000, clock.clone());
        assert_eq!(bw.try_consume(1000), 1000);
        assert_eq!(bw.wait_duration(100), Duration::from_millis(100));
        clock.advance(Duration::from_millis(40));
        assert_eq!(bw.wait_duration(100), Duration::from_millis(60));
    }

    #[test]
    fn refill_preserves_sub_byte_remainder_and_caps_at_rate() {
        let clock = TestClock::new();
        let bw = BandwidthLimiter::with_clock(100, clock.clone());
        assert_eq!(bw.try_consume(100), 100);

        clock.advance(Duration::from_millis(5));
        assert_eq!(bw.try_consume(1), 0);

        clock.advance(Duration::from_millis(5));
        assert_eq!(bw.try_consume(10), 1);

        clock.advance(Duration::from_secs(2));
        assert_eq!(bw.try_consume(200), 100);
    }

    #[test]
    fn refill_replenishes() {
        let bw = BandwidthLimiter::new(10_000);
        bw.try_consume(10_000);
        std::thread::sleep(Duration::from_millis(110));
        let got = bw.try_consume(5000);
        assert!(got > 0, "expected some tokens after refill, got {got}");
    }

    #[test]
    fn clone_shares_state() {
        let a = BandwidthLimiter::with_clock(100, TestClock::new());
        let b = a.clone();
        assert_eq!(a.try_consume(50), 50);
        assert_eq!(b.try_consume(50), 50);
        assert_eq!(b.try_consume(1), 0);
    }

    #[test]
    fn debug_output() {
        let bw = BandwidthLimiter::new(500);
        let dbg = format!("{bw:?}");
        assert!(dbg.contains("BandwidthLimiter"));
        assert!(dbg.contains("500"));
    }

    #[test]
    fn try_consume_zero() {
        let bw = BandwidthLimiter::new(100);
        assert_eq!(bw.try_consume(0), 0);
    }

    #[test]
    fn wait_duration_zero_bytes() {
        let bw = BandwidthLimiter::new(100);
        assert_eq!(bw.wait_duration(0), Duration::ZERO);
    }

    #[test]
    fn wait_duration_exact_boundary() {
        let bw = BandwidthLimiter::new(100);
        assert_eq!(bw.wait_duration(100), Duration::ZERO);
    }

    #[test]
    fn partial_consumption() {
        let bw = BandwidthLimiter::with_clock(100, TestClock::new());
        assert_eq!(bw.try_consume(60), 60);
        assert_eq!(bw.try_consume(60), 40);
    }

    #[test]
    fn wait_duration_does_not_overflow_for_large_deficit() {
        let bw = BandwidthLimiter::with_clock(1, TestClock::new());
        assert_eq!(bw.try_consume(1), 1);
        let wait = bw.wait_duration(20_000_000_000);
        assert!(
            wait >= Duration::from_secs(1_000_000),
            "expected large non-overflowing wait duration, got {wait:?}"
        );
    }

    #[test]
    #[should_panic(expected = "bytes_per_sec must be greater than 0")]
    fn zero_bytes_per_sec() {
        BandwidthLimiter::new(0);
    }
}
