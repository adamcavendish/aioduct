#[cfg(not(target_arch = "wasm32"))]
mod body;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use body::BandwidthBody;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use crate::clock::RuntimeClockTracker;

/// A token-bucket bandwidth limiter for throttling download throughput.
///
/// Unlike [`RateLimiter`](crate::RateLimiter) which limits requests per second,
/// this limits bytes per second. It is designed to be attached to the client
/// and applied to response bodies.
#[derive(Clone)]
pub struct BandwidthLimiter {
    inner: Arc<BandwidthInner>,
}

struct BandwidthInner {
    bytes_per_sec: u64,
    tokens: AtomicU64,
    last_refill_ns: AtomicU64,
    #[cfg(not(target_arch = "wasm32"))]
    tracker: RuntimeClockTracker,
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
                #[cfg(not(target_arch = "wasm32"))]
                tracker: RuntimeClockTracker::new(),
            }),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn anchor_runtime_clock<R: crate::runtime::RuntimeCompletion>(&self) {
        let last = self.inner.last_refill_ns.load(Ordering::Acquire);
        let _ = self.inner.tracker.now_ns::<R>(last);
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn try_consume_on<R: crate::runtime::RuntimeCompletion>(&self, n: u64) -> u64 {
        let last = self.inner.last_refill_ns.load(Ordering::Acquire);
        let now = self.inner.tracker.now_ns::<R>(last);
        self.try_consume_at(n, now)
    }

    /// Try to consume `n` bytes. Returns the number of bytes actually granted
    /// (may be less than requested or zero).
    pub fn try_consume(&self, n: u64) -> u64 {
        self.try_consume_at(n, crate::clock::monotonic_nanos())
    }

    fn try_consume_at(&self, n: u64, now: u64) -> u64 {
        self.refill_at(now);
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
        self.refill_at(crate::clock::monotonic_nanos());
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

    fn refill_at(&self, now: u64) {
        let inner = &self.inner;
        let last = inner.last_refill_ns.load(Ordering::Acquire);
        let elapsed_ns = now.saturating_sub(last);
        if elapsed_ns == 0 {
            return;
        }

        let raw_bytes = u128::from(elapsed_ns) * u128::from(inner.bytes_per_sec) / 1_000_000_000;
        if raw_bytes == 0 {
            return;
        }

        let (new_bytes, next_last) = if raw_bytes >= u128::from(inner.bytes_per_sec) {
            // At least one full bucket accrued: saturate tokens to capacity and
            // advance `last_refill_ns` to `now` without `u64` truncation.
            (inner.bytes_per_sec, now)
        } else {
            let new_bytes = raw_bytes as u64;
            // Round up so `1 <= consumed_ns <= elapsed_ns` whenever
            // `new_bytes >= 1`, preventing `consumed_ns == 0` from minting
            // unbounded free bytes at a single timestamp for rates > 1 GB/s.
            let consumed_ns = (u128::from(new_bytes) * 1_000_000_000)
                .div_ceil(u128::from(inner.bytes_per_sec.max(1)))
                as u64;
            (new_bytes, last.saturating_add(consumed_ns))
        };
        let won_refill = inner
            .last_refill_ns
            .try_update(Ordering::AcqRel, Ordering::Acquire, |l| {
                if l == last { Some(next_last) } else { None }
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
        with_virtual_clock(|_| {
            let bw = BandwidthLimiter::new(1);
            assert_eq!(bw.try_consume(1), 1);
            assert_eq!(bw.try_consume(1), 0);
        });
    }

    #[test]
    fn wait_duration_zero_when_available() {
        let bw = BandwidthLimiter::new(1000);
        assert_eq!(bw.wait_duration(100), Duration::ZERO);
    }

    #[test]
    fn wait_duration_nonzero_when_exhausted() {
        with_virtual_clock(|advance| {
            let bw = BandwidthLimiter::new(1000);
            assert_eq!(bw.try_consume(1000), 1000);
            assert_eq!(bw.wait_duration(100), Duration::from_millis(100));
            advance(Duration::from_millis(40));
            assert_eq!(bw.wait_duration(100), Duration::from_millis(60));
        });
    }

    #[test]
    fn refill_preserves_sub_byte_remainder_and_caps_at_rate() {
        with_virtual_clock(|advance| {
            let bw = BandwidthLimiter::new(100);
            assert_eq!(bw.try_consume(100), 100);

            advance(Duration::from_millis(5));
            assert_eq!(bw.try_consume(1), 0);

            advance(Duration::from_millis(5));
            assert_eq!(bw.try_consume(10), 1);

            advance(Duration::from_secs(2));
            assert_eq!(bw.try_consume(200), 100);
        });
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
        with_virtual_clock(|_| {
            let a = BandwidthLimiter::new(100);
            let b = a.clone();
            assert_eq!(a.try_consume(50), 50);
            assert_eq!(b.try_consume(50), 50);
            assert_eq!(b.try_consume(1), 0);
        });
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
        with_virtual_clock(|_| {
            let bw = BandwidthLimiter::new(100);
            assert_eq!(bw.try_consume(60), 60);
            assert_eq!(bw.try_consume(60), 40);
        });
    }

    #[test]
    fn wait_duration_does_not_overflow_for_large_deficit() {
        with_virtual_clock(|_| {
            let bw = BandwidthLimiter::new(1);
            assert_eq!(bw.try_consume(1), 1);
            let wait = bw.wait_duration(20_000_000_000);
            assert!(
                wait >= Duration::from_secs(1_000_000),
                "expected large non-overflowing wait duration, got {wait:?}"
            );
        });
    }

    #[test]
    fn refill_saturates_without_wrapping_at_u64_max_rate_and_large_jump() {
        with_virtual_clock(|advance| {
            let bw = BandwidthLimiter::new(u64::MAX);
            assert_eq!(bw.try_consume(u64::MAX), u64::MAX);
            assert_eq!(bw.try_consume(1), 0);

            advance(Duration::from_secs(10));
            assert_eq!(bw.try_consume(u64::MAX), u64::MAX);
            // Advancing `last_refill_ns` to `now` ensures stale elapsed time
            // cannot grant a second full burst immediately afterwards.
            assert_eq!(bw.try_consume(1), 0);
        });
    }

    #[test]
    fn refill_does_not_mint_free_bytes_above_one_gb_per_sec() {
        with_virtual_clock(|advance| {
            let rate = 1_500_000_000;
            let bw = BandwidthLimiter::new(rate);
            assert_eq!(bw.try_consume(rate), rate);
            assert_eq!(bw.try_consume(1), 0);

            // 1ns at 1.5 GB/s accrues 1 byte and must advance `last_refill_ns`
            // by 1ns so repeated calls at the same timestamp cannot mint free bytes.
            advance(Duration::from_nanos(1));
            assert_eq!(bw.try_consume(10), 1);
            assert_eq!(bw.try_consume(10), 0);
            assert_eq!(bw.try_consume(10), 0);

            // 2ns at 1.5 GB/s accrues 3 bytes and advances `last_refill_ns` by 2ns.
            advance(Duration::from_nanos(2));
            assert_eq!(bw.try_consume(10), 3);
            assert_eq!(bw.try_consume(10), 0);
        });
    }

    #[test]
    #[should_panic(expected = "bytes_per_sec must be greater than 0")]
    fn zero_bytes_per_sec() {
        BandwidthLimiter::new(0);
    }
}
