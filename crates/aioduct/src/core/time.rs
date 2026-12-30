//! Explicit Sans-IO time value types (`MonoTime`, `UnixTime`) and the
//! driver-side [`Timeline`] boundary adapter.
//!
//! Pure state machines accept time values carried by events and never read
//! ambient clocks:
//! - [`MonoTime`] represents a point on a single monotonic timeline (deadlines,
//!   retry schedules, TTLs, cache residence, pacing). It supports checked
//!   arithmetic with [`Duration`] and ordered comparison within one timeline,
//!   and deliberately provides no `now()` or implicit `elapsed()`.
//! - [`UnixTime`] represents a UTC calendar instant on the Unix timeline (HTTP
//!   dates, `Retry-After` dates, `Expires`, cookies, `Last-Modified` skew
//!   checks). It allows clock jumps/rollbacks and cannot be compared with
//!   [`MonoTime`] or passed to monotonic timers.
//! - [`Timeline`] lives at the driver boundary to map between a runtime's
//!   platform [`Instant`] and a state machine's [`MonoTime`] anchored at one
//!   fixed origin.

#![forbid(unsafe_code)]

use std::num::NonZeroU32;
use std::time::{Duration, Instant, SystemTime};

const NANOS_PER_SEC: u32 = 1_000_000_000;
const NANOS_PER_SEC_U128: u128 = 1_000_000_000;
const UNIX_EPOCH_OFFSET_SECS: u64 = 1u64 << 63;

// Logical zero sits at `2^95` (`high = 1 << 31`, `low = 0`).
// `NonZeroU32::MIN.saturating_add((1u32 << 31) - 1)` avoids `unwrap`/`panic`
// under `#![deny(clippy::unwrap_used, clippy::panic)]`.
const MONO_ZERO_HIGH: NonZeroU32 = NonZeroU32::MIN.saturating_add((1u32 << 31) - 1);

/// Monotonic point on a single driver-owned timeline.
///
/// Stored as a 32-bit [`NonZeroU32`] upper word plus a 64-bit lower word of
/// nanoseconds with logical zero at `2^95`. This preserves `Option<MonoTime>`
/// niche optimization and matches `std::time::Duration` layout across 32-bit,
/// 64-bit, and WASI targets while accommodating both an external instant up to
/// `Duration::MAX` before the origin and an additional `Duration::MAX` budget
/// (for example a saturated `Retry-After` delay) on either side of zero.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct MonoTime {
    // Field order is load-bearing for derived `Ord` (high word first).
    high: NonZeroU32,
    low: u64,
}

impl std::fmt::Debug for MonoTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if *self >= Self::ZERO {
            let delta = self.saturating_duration_since(Self::ZERO);
            write!(f, "MonoTime(+{delta:?})")
        } else {
            let delta = Self::ZERO.saturating_duration_since(*self);
            write!(f, "MonoTime(-{delta:?})")
        }
    }
}

impl MonoTime {
    /// Logical origin of a timeline. Earlier instants remain representable.
    pub(crate) const ZERO: Self = Self {
        high: MONO_ZERO_HIGH,
        low: 0,
    };

    /// Minimum representable monotonic point (`2^64` raw nanos).
    pub(crate) const MIN: Self = Self {
        high: NonZeroU32::MIN,
        low: 0,
    };

    /// Maximum representable monotonic point (`2^96 - 1` raw nanos).
    pub(crate) const MAX: Self = Self {
        high: NonZeroU32::MAX,
        low: u64::MAX,
    };

    #[inline]
    const fn raw_nanos(self) -> u128 {
        ((self.high.get() as u128) << 64) | (self.low as u128)
    }

    #[inline]
    fn from_raw_nanos(raw: u128) -> Option<Self> {
        let high = u32::try_from(raw >> 64).ok().and_then(NonZeroU32::new)?;
        Some(Self {
            high,
            low: raw as u64,
        })
    }

    /// Return `self + duration`, or `None` if the 96-bit monotonic range would
    /// overflow.
    #[inline]
    pub(crate) fn checked_add(self, duration: Duration) -> Option<Self> {
        Self::from_raw_nanos(self.raw_nanos().checked_add(duration.as_nanos())?)
    }

    /// Return `self + duration`, saturating at [`Self::MAX`] on overflow.
    #[inline]
    pub(crate) fn saturating_add(self, duration: Duration) -> Self {
        self.checked_add(duration).unwrap_or(Self::MAX)
    }

    /// Return `self - duration`, or `None` if the 96-bit monotonic range would
    /// underflow below the minimum representable point (`2^64`).
    #[inline]
    pub(crate) fn checked_sub(self, duration: Duration) -> Option<Self> {
        Self::from_raw_nanos(self.raw_nanos().checked_sub(duration.as_nanos())?)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn plus(self, duration: Duration) -> Self {
        self.checked_add(duration)
            .expect("test MonoTime addition overflowed 96-bit range")
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn minus(self, duration: Duration) -> Self {
        self.checked_sub(duration)
            .expect("test MonoTime subtraction underflowed 96-bit range")
    }

    /// Return the non-negative duration elapsed from `earlier` to `self`, or
    /// `None` if `self < earlier` or the span exceeds [`Duration::MAX`].
    #[inline]
    pub(crate) fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        let diff = self.raw_nanos().checked_sub(earlier.raw_nanos())?;
        if let Ok(short) = u64::try_from(diff) {
            return Some(Duration::from_nanos(short));
        }
        let secs = u64::try_from(diff / NANOS_PER_SEC_U128).ok()?;
        let nanos = (diff % NANOS_PER_SEC_U128) as u32;
        Some(Duration::new(secs, nanos))
    }

    /// Return the duration elapsed from `earlier` to `self`, saturating at
    /// [`Duration::ZERO`] when `self < earlier` and [`Duration::MAX`] if the
    /// positive span exceeds [`Duration::MAX`].
    #[inline]
    pub(crate) fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.checked_duration_since(earlier).unwrap_or_else(|| {
            if self < earlier {
                Duration::ZERO
            } else {
                Duration::MAX
            }
        })
    }
}

/// UTC wall-clock point on the Unix timeline.
///
/// Anchors `1970-01-01T00:00:00Z` at `2^63` seconds inside a [`Duration`],
/// establishing a lossless bijection with floored signed `i64` seconds plus
/// non-negative subsecond nanoseconds in `0..1_000_000_000` (so 250 ms before
/// the epoch is represented as `(-1, 750_000_000)`). Because [`Duration`]
/// restricts `subsec_nanos` to `< 10^9`, `Option<UnixTime>` uses the niche and
/// matches `UnixTime`'s size.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct UnixTime(Duration);

impl std::fmt::Debug for UnixTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (secs, nanos) = self.parts();
        if nanos == 0 {
            write!(f, "UnixTime({secs}s)")
        } else {
            write!(f, "UnixTime({secs}s+{nanos:09}ns)")
        }
    }
}

impl UnixTime {
    /// `1970-01-01T00:00:00Z`.
    pub(crate) const UNIX_EPOCH: Self = Self(Duration::from_secs(UNIX_EPOCH_OFFSET_SECS));

    /// Minimum representable Unix time: `(i64::MIN, 0)`.
    pub(crate) const MIN: Self = Self(Duration::ZERO);

    /// Maximum representable Unix time: `(i64::MAX, 999_999_999)`.
    pub(crate) const MAX: Self = Self(Duration::MAX);

    /// Construct a [`UnixTime`] from floored Unix `seconds` and subsecond
    /// `nanos` (`0..1_000_000_000`). Returns `None` if `nanos >= 1_000_000_000`.
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn from_parts(seconds: i64, nanos: u32) -> Option<Self> {
        if nanos >= NANOS_PER_SEC {
            return None;
        }
        Some(Self(Duration::new(
            (seconds as u64) ^ UNIX_EPOCH_OFFSET_SECS,
            nanos,
        )))
    }

    /// Construct a [`UnixTime`] at an exact whole Unix second (`nanos == 0`).
    #[inline]
    pub(crate) const fn from_secs(seconds: i64) -> Self {
        Self(Duration::new((seconds as u64) ^ UNIX_EPOCH_OFFSET_SECS, 0))
    }

    /// Return `(seconds, nanos)` with floored signed seconds and subsecond
    /// nanoseconds in `0..1_000_000_000` (`self == seconds + nanos / 1e9`).
    #[inline]
    pub(crate) const fn parts(self) -> (i64, u32) {
        (
            (self.0.as_secs() ^ UNIX_EPOCH_OFFSET_SECS) as i64,
            self.0.subsec_nanos(),
        )
    }

    /// Return the floored signed Unix seconds component.
    #[inline]
    pub(crate) const fn seconds(self) -> i64 {
        (self.0.as_secs() ^ UNIX_EPOCH_OFFSET_SECS) as i64
    }

    /// Return the non-negative subsecond nanoseconds component (`0..1_000_000_000`).
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn subsec_nanos(self) -> u32 {
        self.0.subsec_nanos()
    }

    /// Return `self + duration`, or `None` on overflow past [`Self::MAX`].
    #[inline]
    pub(crate) fn checked_add(self, duration: Duration) -> Option<Self> {
        self.0.checked_add(duration).map(Self)
    }

    /// Return `self - duration`, or `None` on underflow below [`Self::MIN`].
    #[inline]
    pub(crate) fn checked_sub(self, duration: Duration) -> Option<Self> {
        self.0.checked_sub(duration).map(Self)
    }

    /// Return the non-negative duration from `earlier` to `self`, or `None` if
    /// `self < earlier`.
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0)
    }

    /// Return the duration from `earlier` to `self`, saturating at
    /// [`Duration::ZERO`] when `self < earlier`.
    #[inline]
    pub(crate) fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }

    /// Convert a platform [`SystemTime`] into a [`UnixTime`] without loss of
    /// precision. Returns `None` if `time` lies outside `[Self::MIN, Self::MAX]`.
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn from_system_time(time: SystemTime) -> Option<Self> {
        match time.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(delta) => Self::UNIX_EPOCH.checked_add(delta),
            Err(err) => Self::UNIX_EPOCH.checked_sub(err.duration()),
        }
    }

    /// Convert a platform [`SystemTime`] into a [`UnixTime`], saturating at
    /// [`Self::MIN`] / [`Self::MAX`] if the host platform can represent instants
    /// beyond signed 64-bit Unix seconds.
    #[inline]
    pub(crate) fn from_system_time_saturating(time: SystemTime) -> Self {
        match time.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(delta) => Self::UNIX_EPOCH.checked_add(delta).unwrap_or(Self::MAX),
            Err(err) => Self::UNIX_EPOCH
                .checked_sub(err.duration())
                .unwrap_or(Self::MIN),
        }
    }

    /// Convert back to a platform [`SystemTime`], returning `None` if the host
    /// platform cannot represent `self` or silently truncates its precision.
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn to_system_time(self) -> Option<SystemTime> {
        let sys = if self >= Self::UNIX_EPOCH {
            SystemTime::UNIX_EPOCH.checked_add(self.checked_duration_since(Self::UNIX_EPOCH)?)?
        } else {
            SystemTime::UNIX_EPOCH.checked_sub(Self::UNIX_EPOCH.checked_duration_since(self)?)?
        };
        (Self::from_system_time(sys) == Some(self)).then_some(sys)
    }
}

/// Driver-side monotonic timeline anchor converting between a runtime's
/// platform [`Instant`] and internal [`MonoTime`] values.
///
/// A state machine keeps one fixed [`Timeline`] from start to finish; callers
/// must only pass [`Instant`] values sampled from the same runtime clock that
/// produced `origin`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Timeline {
    origin: Instant,
}

impl Timeline {
    /// Anchor a new timeline at `origin`, which maps to [`MonoTime::ZERO`].
    #[inline]
    pub(crate) const fn new(origin: Instant) -> Self {
        Self { origin }
    }

    /// Return the platform [`Instant`] anchored at [`MonoTime::ZERO`].
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn origin(self) -> Instant {
        self.origin
    }

    /// Map a platform `instant` on the same clock onto this timeline.
    ///
    /// Instants earlier than `self.origin` map below [`MonoTime::ZERO`] without
    /// clamping. Branching on `Ord` first avoids Windows' QPC tolerance in
    /// `Instant::checked_duration_since`, which would otherwise clamp instants
    /// within ~100 ns before `origin` to [`MonoTime::ZERO`]. Because
    /// [`MonoTime::ZERO`] sits at `2^95` with more than `2 * Duration::MAX`
    /// headroom on both sides, every platform `Instant` maps infallibly.
    #[inline]
    pub(crate) fn at(self, instant: Instant) -> MonoTime {
        if instant >= self.origin {
            let delta = instant.saturating_duration_since(self.origin);
            MonoTime::ZERO.saturating_add(delta)
        } else {
            let delta = self.origin.saturating_duration_since(instant);
            MonoTime::ZERO.checked_sub(delta).unwrap_or(MonoTime::MIN)
        }
    }

    /// Map a [`MonoTime`] back to a platform [`Instant`] on this timeline.
    ///
    /// Returns `None` if the resulting instant exceeds the platform's
    /// representable [`Instant`] range; callers must keep the target deadline
    /// and wait in bounded segments rather than dropping the timeout.
    #[inline]
    pub(crate) fn to_instant(self, point: MonoTime) -> Option<Instant> {
        if point >= MonoTime::ZERO {
            self.origin
                .checked_add(point.checked_duration_since(MonoTime::ZERO)?)
        } else {
            self.origin
                .checked_sub(MonoTime::ZERO.checked_duration_since(point)?)
        }
    }

    /// Map a [`MonoTime`] back to a platform [`Instant`] on this timeline,
    /// clamping monotonically to the host's nearest representable bound if
    /// `point` lies outside the platform [`Instant`] range.
    ///
    /// Intended for public expiry metadata (such as DNS `valid_until`) where
    /// the boundary type requires a concrete [`Instant`]; never use this to
    /// arm timers (use segmented [`MonoTime`] timers instead).
    #[allow(dead_code)]
    pub(crate) fn to_instant_clamped(self, point: MonoTime) -> Instant {
        if let Some(exact) = self.to_instant(point) {
            return exact;
        }
        if point >= MonoTime::ZERO {
            let delta = point.saturating_duration_since(MonoTime::ZERO);
            saturating_step_instant(self.origin, delta, Instant::checked_add)
        } else {
            let delta = MonoTime::ZERO.saturating_duration_since(point);
            saturating_step_instant(self.origin, delta, Instant::checked_sub)
        }
    }
}

/// Binary-search the largest `d <= duration` for which `step(&base, d)` returns
/// `Some(inst)`, probing the full `Duration::new(secs, nanos)` in a single
/// step so platforms with non-integer-nanosecond ticks do not double-truncate.
fn saturating_step_instant(
    base: Instant,
    duration: Duration,
    step: impl Fn(&Instant, Duration) -> Option<Instant>,
) -> Instant {
    if let Some(exact) = step(&base, duration) {
        return exact;
    }
    let mut lo_secs = 0u64;
    let mut hi_secs = duration.as_secs();
    while lo_secs < hi_secs {
        let mid = lo_secs + (hi_secs - lo_secs).div_ceil(2);
        if step(&base, Duration::from_secs(mid)).is_some() {
            lo_secs = mid;
        } else {
            hi_secs = mid - 1;
        }
    }
    let max_nanos = if lo_secs == duration.as_secs() {
        duration.subsec_nanos()
    } else {
        NANOS_PER_SEC - 1
    };
    let mut lo_ns = 0u32;
    let mut hi_ns = max_nanos;
    while lo_ns < hi_ns {
        let mid = lo_ns + (hi_ns - lo_ns).div_ceil(2);
        if step(&base, Duration::new(lo_secs, mid)).is_some() {
            lo_ns = mid;
        } else {
            hi_ns = mid - 1;
        }
    }
    step(&base, Duration::new(lo_secs, lo_ns))
        .or_else(|| step(&base, Duration::from_secs(lo_secs)))
        .unwrap_or(base)
}

#[cfg(test)]
mod tests {
    use std::mem::{align_of, size_of};

    use super::*;

    #[test]
    fn layout_matches_platform_duration_and_uses_option_niche() {
        assert_eq!(size_of::<Option<MonoTime>>(), size_of::<MonoTime>());
        assert_eq!(size_of::<MonoTime>(), size_of::<Duration>());
        assert_eq!(align_of::<MonoTime>(), align_of::<Duration>());
        assert_eq!(size_of::<Option<UnixTime>>(), size_of::<UnixTime>());
        assert_eq!(size_of::<UnixTime>(), size_of::<Duration>());
        assert_eq!(align_of::<UnixTime>(), align_of::<Duration>());
        assert_eq!(MonoTime::ZERO.high.get(), 1u32 << 31);
        assert_eq!(MonoTime::ZERO.low, 0);
    }

    #[test]
    fn mono_time_boundaries_ordering_and_fast_vs_wide_diff() {
        let zero = MonoTime::ZERO;

        // Adjacent 1 ns around zero.
        let minus_1ns = zero.checked_sub(Duration::from_nanos(1)).unwrap();
        let plus_1ns = zero.checked_add(Duration::from_nanos(1)).unwrap();
        assert!(minus_1ns < zero && zero < plus_1ns);
        assert_eq!(
            plus_1ns.checked_duration_since(minus_1ns),
            Some(Duration::from_nanos(2))
        );
        assert_eq!(minus_1ns.checked_duration_since(plus_1ns), None);
        assert_eq!(
            minus_1ns.saturating_duration_since(plus_1ns),
            Duration::ZERO
        );

        // u64 nanosecond fast-path boundary (`u64::MAX` vs `u64::MAX + 1` ns).
        let max_u64_ns = Duration::from_nanos(u64::MAX);
        let at_u64 = zero.checked_add(max_u64_ns).unwrap();
        assert_eq!(at_u64.checked_duration_since(zero), Some(max_u64_ns));

        let wide_span = max_u64_ns + Duration::from_nanos(1);
        let past_u64 = zero.checked_add(wide_span).unwrap();
        assert_eq!(past_u64.checked_duration_since(zero), Some(wide_span));

        // Full `Duration::MAX` budget from zero and on top of an external offset.
        let at_max_budget = zero.checked_add(Duration::MAX).unwrap();
        assert_eq!(
            at_max_budget.checked_duration_since(zero),
            Some(Duration::MAX)
        );
        let far_past = zero.checked_sub(Duration::MAX).unwrap();
        assert_eq!(zero.checked_duration_since(far_past), Some(Duration::MAX));
        // Tightest failing span (`Duration::MAX + 1 ns`) returns `None` from
        // `checked_duration_since` and saturates to `Duration::MAX`.
        assert_eq!(at_max_budget.checked_duration_since(minus_1ns), None);
        assert_eq!(
            at_max_budget.saturating_duration_since(minus_1ns),
            Duration::MAX
        );
        // Span `2 * Duration::MAX` also returns `None` / saturates cleanly.
        assert_eq!(at_max_budget.checked_duration_since(far_past), None);
        assert_eq!(
            at_max_budget.saturating_duration_since(far_past),
            Duration::MAX
        );

        // External offset `Duration::MAX` + additional `Duration::MAX` fits on both sides.
        let double_max_pos = at_max_budget.checked_add(Duration::MAX).unwrap();
        assert_eq!(
            double_max_pos.checked_duration_since(at_max_budget),
            Some(Duration::MAX)
        );
        let double_max_neg = far_past.checked_sub(Duration::MAX).unwrap();
        assert_eq!(
            far_past.checked_duration_since(double_max_neg),
            Some(Duration::MAX)
        );

        // Further overflow/underflow beyond the 96-bit representation returns None.
        let extreme_high = MonoTime {
            high: NonZeroU32::MAX,
            low: u64::MAX,
        };
        assert_eq!(extreme_high.checked_add(Duration::from_nanos(1)), None);
        let extreme_low = MonoTime {
            high: NonZeroU32::MIN,
            low: 0,
        };
        assert_eq!(extreme_low.checked_sub(Duration::from_nanos(1)), None);
        assert_eq!(extreme_low.checked_sub(Duration::MAX), None);
    }

    #[test]
    fn mono_time_pairwise_grid_invariants() {
        let offsets = [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_nanos(999_999_999),
            Duration::from_secs(1),
            Duration::from_nanos(u64::MAX),
            Duration::from_nanos(u64::MAX) + Duration::from_nanos(1),
            Duration::new(1u64 << 63, 1),
            Duration::MAX,
        ];
        let mut points = Vec::new();
        for d in offsets {
            points.push(MonoTime::ZERO.checked_sub(d).unwrap());
            points.push(MonoTime::ZERO.checked_add(d).unwrap());
        }
        points.sort();
        points.dedup();

        for (i, &a) in points.iter().enumerate() {
            for (j, &b) in points.iter().enumerate() {
                assert_eq!(a.cmp(&b), i.cmp(&j));
                if a < b {
                    assert_eq!(a.checked_duration_since(b), None);
                    assert_eq!(a.saturating_duration_since(b), Duration::ZERO);
                } else if let Some(d) = a.checked_duration_since(b) {
                    assert_eq!(b.checked_add(d), Some(a));
                    assert_eq!(a.checked_sub(d), Some(b));
                    assert_eq!(a.saturating_duration_since(b), d);
                } else {
                    assert_eq!(a.saturating_duration_since(b), Duration::MAX);
                }
            }
        }
    }

    #[test]
    fn timeline_preserves_past_and_future_platform_instants() {
        let origin = Instant::now();
        let timeline = Timeline::new(origin);
        assert_eq!(timeline.origin(), origin);
        assert_eq!(timeline.at(origin), MonoTime::ZERO);
        assert_eq!(timeline.to_instant(MonoTime::ZERO), Some(origin));
        assert_eq!(format!("{:?}", MonoTime::ZERO), "MonoTime(+0ns)");
        assert_eq!(
            format!("{:?}", UnixTime::from_secs(1_700_000_000)),
            "UnixTime(1700000000s)"
        );

        for delta in [
            Duration::from_nanos(1),
            Duration::from_millis(250),
            Duration::from_secs(3600),
            Duration::new(1u64 << 63, 1),
        ] {
            if let Some(future) = origin.checked_add(delta) {
                let point = timeline.at(future);
                assert_eq!(point.checked_duration_since(MonoTime::ZERO), Some(delta));
                assert_eq!(timeline.to_instant(point), Some(future));
            }
            if let Some(past) = origin.checked_sub(delta) {
                let point = timeline.at(past);
                assert!(point < MonoTime::ZERO);
                assert_eq!(MonoTime::ZERO.checked_duration_since(point), Some(delta));
                assert_eq!(timeline.to_instant(point), Some(past));
            }
        }

        // Anchor a shifted timeline 2 hours ahead of `origin` so pre-origin
        // instants are unconditionally representable even on Miri or freshly
        // booted hosts with near-zero uptime.
        let shifted_origin = origin
            .checked_add(Duration::from_secs(7200))
            .expect("2h ahead of Instant::now() is representable");
        let shifted = Timeline::new(shifted_origin);
        for delta in [
            Duration::from_nanos(1),
            Duration::from_millis(250),
            Duration::from_secs(3600),
        ] {
            let past = shifted_origin
                .checked_sub(delta)
                .expect("shifted origin guarantees headroom for past delta");
            let point = shifted.at(past);
            assert!(point < MonoTime::ZERO);
            assert_eq!(MonoTime::ZERO.checked_duration_since(point), Some(delta));
            assert_eq!(shifted.to_instant(point), Some(past));
        }

        // Huge Retry-After budgets that cannot map back to a platform Instant
        // (positive, negative, or wider than `Duration::MAX` from `ZERO`) still
        // live cleanly in `MonoTime` and report `None` from `to_instant`.
        let unreachable_pos = MonoTime::ZERO.checked_add(Duration::MAX).unwrap();
        assert_eq!(timeline.to_instant(unreachable_pos), None);
        assert_eq!(
            unreachable_pos.checked_duration_since(MonoTime::ZERO),
            Some(Duration::MAX)
        );
        let unreachable_neg = MonoTime::ZERO.checked_sub(Duration::MAX).unwrap();
        assert_eq!(timeline.to_instant(unreachable_neg), None);
        assert_eq!(
            MonoTime::ZERO.checked_duration_since(unreachable_neg),
            Some(Duration::MAX)
        );
        let beyond_max_pos = unreachable_pos.checked_add(Duration::from_secs(1)).unwrap();
        assert_eq!(timeline.to_instant(beyond_max_pos), None);
        let beyond_max_neg = unreachable_neg.checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(timeline.to_instant(beyond_max_neg), None);

        // `saturating_add` clamps cleanly at `MonoTime::MAX`.
        assert_eq!(
            MonoTime::MAX.saturating_add(Duration::from_nanos(1)),
            MonoTime::MAX
        );

        // `to_instant_clamped` preserves exact representable instants and is
        // monotonic across the exact representable -> overflow boundary.
        let clamped_max = timeline.to_instant_clamped(MonoTime::MAX);
        let clamped_min = timeline.to_instant_clamped(MonoTime::MIN);
        assert!(clamped_max >= origin);
        assert!(clamped_min <= origin);
        let exact_max_mono = timeline.at(clamped_max);
        assert_eq!(timeline.to_instant(exact_max_mono), Some(clamped_max));
        assert_eq!(timeline.to_instant_clamped(exact_max_mono), clamped_max);
        let one_ns_over = exact_max_mono.saturating_add(Duration::from_nanos(1));
        assert_eq!(timeline.to_instant_clamped(one_ns_over), clamped_max);
        let exact_min_mono = timeline.at(clamped_min);
        assert_eq!(timeline.to_instant(exact_min_mono), Some(clamped_min));
        assert_eq!(timeline.to_instant_clamped(exact_min_mono), clamped_min);
        if let Some(one_ns_under) = exact_min_mono.checked_sub(Duration::from_nanos(1)) {
            assert_eq!(timeline.to_instant_clamped(one_ns_under), clamped_min);
        }
    }

    #[test]
    fn unix_time_parts_ordering_arithmetic_and_boundaries() {
        assert_eq!(UnixTime::UNIX_EPOCH.parts(), (0, 0));
        assert_eq!(UnixTime::UNIX_EPOCH.seconds(), 0);
        assert_eq!(UnixTime::UNIX_EPOCH.subsec_nanos(), 0);
        assert_eq!(UnixTime::MIN.parts(), (i64::MIN, 0));
        assert_eq!(UnixTime::MAX.parts(), (i64::MAX, 999_999_999));
        assert_eq!(UnixTime::from_parts(0, 1_000_000_000), None);
        assert_eq!(UnixTime::from_parts(0, u32::MAX), None);

        // 250 ms before epoch is `(-1, 750_000_000)`.
        let pre_250ms = UnixTime::UNIX_EPOCH
            .checked_sub(Duration::from_millis(250))
            .unwrap();
        assert_eq!(pre_250ms.parts(), (-1, 750_000_000));
        assert_eq!(UnixTime::from_parts(-1, 750_000_000), Some(pre_250ms));
        assert_eq!(
            UnixTime::UNIX_EPOCH.checked_duration_since(pre_250ms),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            UnixTime::UNIX_EPOCH.saturating_duration_since(pre_250ms),
            Duration::from_millis(250)
        );
        assert_eq!(pre_250ms.checked_duration_since(UnixTime::UNIX_EPOCH), None);
        assert_eq!(
            pre_250ms.saturating_duration_since(UnixTime::UNIX_EPOCH),
            Duration::ZERO
        );

        // `(i64::MIN, 1)` preserves the 1 ns above `MIN` without truncating to `(i64::MIN, 0)`.
        let min_plus_1ns = UnixTime::from_parts(i64::MIN, 1).unwrap();
        assert_eq!(min_plus_1ns.parts(), (i64::MIN, 1));
        assert_eq!(
            min_plus_1ns.checked_duration_since(UnixTime::MIN),
            Some(Duration::from_nanos(1))
        );

        // Full 55-point grid across signed i64 boundaries & HTTP max year 9999.
        let seconds = [
            i64::MIN,
            i64::MIN + 1,
            -11_644_473_600,
            -2,
            -1,
            0,
            1,
            2,
            253_402_300_799,
            i64::MAX - 1,
            i64::MAX,
        ];
        let nanos = [0, 1, 250_000_000, 750_000_000, 999_999_999];
        let mut prev: Option<UnixTime> = None;
        for &s in &seconds {
            for &n in &nanos {
                let t = UnixTime::from_parts(s, n).unwrap();
                assert_eq!(t.parts(), (s, n));
                if let Some(p) = prev {
                    assert!(p < t);
                    assert!(t.checked_duration_since(p).is_some());
                }
                prev = Some(t);
            }
        }
        assert_eq!(
            UnixTime::MAX.checked_duration_since(UnixTime::MIN),
            Some(Duration::MAX)
        );
        assert_eq!(UnixTime::MAX.checked_add(Duration::from_nanos(1)), None);
        assert_eq!(UnixTime::MIN.checked_sub(Duration::from_nanos(1)), None);

        // SystemTime round-trip for every point representable on the host platform.
        for &s in &seconds {
            for &n in &nanos {
                let t = UnixTime::from_parts(s, n).unwrap();
                if let Some(sys) = t.to_system_time() {
                    assert_eq!(UnixTime::from_system_time(sys), Some(t));
                    assert_eq!(UnixTime::from_system_time_saturating(sys), t);
                }
            }
        }
        // Standard HTTP dates must round-trip cleanly on every supported host.
        for &s in &[-2, -1, 0, 1, 1_700_000_000, 253_402_300_799] {
            let t = UnixTime::from_secs(s);
            let sys = t
                .to_system_time()
                .expect("standard HTTP date representable");
            assert_eq!(UnixTime::from_system_time(sys), Some(t));
        }
    }
}
