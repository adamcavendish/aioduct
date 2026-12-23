use std::fmt;
use std::ops::{Add, Sub};

/// Wrapping 32-bit TCP sequence number (RFC 9293 §3.4).
//= references/rfc/rfc9293.txt#section-3.4
//# Since the space is finite, all arithmetic dealing with sequence numbers
//# must be performed modulo 2^32.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeqNum(pub u32);

impl SeqNum {
    /// Return `true` if `self` precedes `other` in modular 32-bit sequence space.
    #[must_use]
    pub const fn lt(self, other: Self) -> bool {
        (self.0.wrapping_sub(other.0) as i32) < 0
    }

    /// Return `true` if `self` precedes or equals `other` in modular 32-bit sequence space.
    #[must_use]
    pub const fn le(self, other: Self) -> bool {
        (self.0.wrapping_sub(other.0) as i32) <= 0
    }

    /// Return `true` if `self` follows `other` in modular 32-bit sequence space.
    #[must_use]
    pub const fn gt(self, other: Self) -> bool {
        (self.0.wrapping_sub(other.0) as i32) > 0
    }

    /// Return `true` if `self` follows or equals `other` in modular 32-bit sequence space.
    #[must_use]
    pub const fn ge(self, other: Self) -> bool {
        (self.0.wrapping_sub(other.0) as i32) >= 0
    }

    /// Return the later of `self` and `other` in modular 32-bit sequence space.
    #[must_use]
    pub const fn max_seq(self, other: Self) -> Self {
        if self.ge(other) { self } else { other }
    }

    /// Return the earlier of `self` and `other` in modular 32-bit sequence space.
    #[must_use]
    pub const fn min_seq(self, other: Self) -> Self {
        if self.le(other) { self } else { other }
    }

    /// Non-negative forward distance from `self` to `other` (`0` if `other < self`).
    #[must_use]
    pub const fn distance_to(self, other: Self) -> u32 {
        if other.ge(self) {
            other.0.wrapping_sub(self.0)
        } else {
            0
        }
    }

    /// Return `true` when `self` lies in the half-open modular interval `[start, end)`.
    #[must_use]
    pub const fn in_range(self, start: Self, end: Self) -> bool {
        self.ge(start) && self.lt(end)
    }

    /// Advance this sequence number by `delta` bytes (wrapping mod 2^32).
    #[must_use]
    pub const fn wrapping_add(self, delta: u32) -> Self {
        Self(self.0.wrapping_add(delta))
    }

    /// Subtract `delta` bytes (wrapping mod 2^32).
    #[must_use]
    pub const fn wrapping_sub(self, delta: u32) -> Self {
        Self(self.0.wrapping_sub(delta))
    }
}

impl Add<u32> for SeqNum {
    type Output = Self;

    fn add(self, rhs: u32) -> Self::Output {
        self.wrapping_add(rhs)
    }
}

impl Sub<u32> for SeqNum {
    type Output = Self;

    fn sub(self, rhs: u32) -> Self::Output {
        self.wrapping_sub(rhs)
    }
}

impl fmt::Display for SeqNum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// RFC 7323 §5.2 wrapping 32-bit TCP timestamp less-than comparison (PAWS).
#[must_use]
pub const fn ts_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// Convert a monotonic nanosecond clock into a 1 ms TCP timestamp tick (RFC 7323).
#[must_use]
pub const fn now_ns_to_ts_ms(now_ns: u64) -> u32 {
    (now_ns / 1_000_000) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    //= references/rfc/rfc9293.txt#section-3.4
    //= type=test
    //# Since the space is finite, all arithmetic dealing with sequence numbers
    //# must be performed modulo 2^32.
    #[test]
    fn seq_num_handles_u32_wraparound_cleanly() {
        let a = SeqNum(u32::MAX - 10);
        let b = a + 20;
        assert_eq!(b, SeqNum(9));
        assert!(a.lt(b));
        assert!(b.gt(a));
        assert_eq!(a.distance_to(b), 20);
        assert_eq!(b.distance_to(a), 0);
        assert!(SeqNum(u32::MAX).in_range(a, b));
        assert!(SeqNum(0).in_range(a, b));
        assert!(!b.in_range(a, b));
        assert!(ts_lt(u32::MAX - 5, 5));
        assert!(!ts_lt(5, u32::MAX - 5));
    }
}
