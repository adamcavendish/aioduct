//! Shared monotonic bridge quarantining `quinn-proto`'s `std::time::Instant`
//! timestamps strictly at the `quinn-proto` boundary so `crate::quic` (HTTP/3)
//! and `crate::dns::driver::quic` (DoQ / DoH3) operate exclusively on [`MonoTime`].

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use crate::core::time::MonoTime;

/// Bridge quarantining `quinn-proto`'s `std::time::Instant` timestamps
/// strictly to the `quinn-proto` boundary while internal QUIC state machines
/// operate exclusively on [`MonoTime`].
///
/// Precomputes the remaining host `Instant` span once on anchor and caps
/// translated offsets at `self.max_delta`, reserving `>= 15 * max_delta`
/// headroom below host `Instant::MAX` (and `>= (2^18 - 1) * max_delta` on wide
/// 64-bit monotonic clocks) so `quinn-proto`'s unchecked `now + duration` timer
/// arithmetic never overflows even if a peer ACK arrives after a saturated jump
/// and measures `latest_rtt == max_delta` (`3 * PTO` close/idle/key-discard on
/// all targets, plus full `pto_base * 2^16` backoff on wide 64-bit clocks).
#[derive(Clone, Copy, Debug)]
pub(crate) struct QuinnInstantBridge {
    base: Instant,
    origin: MonoTime,
    max_delta: Duration,
    ceiling: Instant,
}

/// Preferred minimum lossless bridge span before stepping down from the `2^18`
/// divisor (covering worst-case `pto_base * 2^16` after a saturated RTT
/// sample) to `/ 16` (covering worst-case `3 * PTO` close/idle/key-discard
/// timers on narrower host clocks such as 10 MHz Windows QPC).
const PREFERRED_MIN_LOSSLESS_DELTA: Duration = Duration::from_secs(100 * 365 * 86_400);

impl QuinnInstantBridge {
    /// Anchor a new bridge pairing `origin` with the current host monotonic
    /// [`Instant`].
    #[inline]
    pub(crate) fn new(origin: MonoTime) -> Self {
        let base = Instant::now();
        let max_span = max_representable_instant_span(base);
        let wide_delta = max_span / (1u32 << 18);
        let max_delta = if wide_delta >= PREFERRED_MIN_LOSSLESS_DELTA {
            wide_delta
        } else {
            max_span / 16
        };
        let ceiling = base.checked_add(max_delta).unwrap_or(base);
        Self {
            base,
            origin,
            max_delta,
            ceiling,
        }
    }

    /// Maximum relative offset from `origin` mapped losslessly before
    /// saturating at `self.ceiling`.
    #[cfg(all(
        test,
        any(feature = "http3", feature = "doq", feature = "doh3"),
        feature = "rustls"
    ))]
    #[inline]
    pub(crate) fn max_delta(self) -> Duration {
        self.max_delta
    }

    /// Returns `true` when an idle endpoint has drifted far enough forward
    /// (more than half of `self.max_delta`) that it should re-anchor its
    /// bridge and `quinn_proto::Endpoint` so newly created connections start
    /// with ample lossless lifetime remaining.
    ///
    /// Samples slightly behind `self.origin` (possible when two threads read
    /// `runtime.now()` concurrently before locking `EndpointCore`) deliberately
    /// return `false` so normal multi-threaded scheduling never triggers
    /// spurious `Endpoint` reconstruction or resets `last_stateless_reset`.
    #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
    #[inline]
    pub(crate) fn should_reanchor(self, now: MonoTime) -> bool {
        now > self.origin
            && now
                .checked_duration_since(self.origin)
                .is_none_or(|delta| delta > self.max_delta / 2)
    }

    /// Map a [`MonoTime`] onto `quinn-proto`'s host [`Instant`] coordinate
    /// system, returning `(instant, saturated)`.
    ///
    /// Preserves exact relative offsets in O(1) while saturating monotonically
    /// at `self.ceiling` (retaining `>= 15 * self.max_delta` headroom below
    /// host `Instant::MAX`) on multi-century synthetic jumps.
    #[inline]
    pub(crate) fn to_quinn_checked(self, now: MonoTime) -> (Instant, bool) {
        if now <= self.origin {
            return (self.base, false);
        }
        match now.checked_duration_since(self.origin) {
            Some(delta) if delta <= self.max_delta => match self.base.checked_add(delta) {
                Some(instant) => (instant, false),
                None => (self.ceiling, true),
            },
            _ => (self.ceiling, true),
        }
    }

    /// Map a [`MonoTime`] onto `quinn-proto`'s host [`Instant`] coordinate
    /// system, preserving relative offsets and saturating monotonically on
    /// multi-century synthetic jumps.
    #[inline]
    pub(crate) fn to_quinn(self, now: MonoTime) -> Instant {
        self.to_quinn_checked(now).0
    }

    /// Map a `quinn-proto` deadline [`Instant`] back onto the caller's
    /// [`MonoTime`] timeline, returning `None` if it lies beyond
    /// [`MonoTime::MAX`].
    #[inline]
    pub(crate) fn to_mono_checked(self, instant: Instant) -> Option<MonoTime> {
        self.origin
            .checked_add(instant.saturating_duration_since(self.base))
    }
}

/// Compute the largest [`Duration`] `d <= Duration::MAX` such that
/// `base.checked_add(d)` succeeds on the current platform.
#[inline]
fn max_representable_instant_span(base: Instant) -> Duration {
    if base.checked_add(Duration::MAX).is_some() {
        return Duration::MAX;
    }
    let mut lo = Duration::ZERO;
    let mut hi = Duration::MAX;
    for _ in 0..96 {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        if mid == lo {
            break;
        }
        if base.checked_add(mid).is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}
