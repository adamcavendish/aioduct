//! Pure deterministic PRNG primitives for Sans-IO protocol state machines,
//! unit tests, fuzz harnesses, and Miri verification.
//!
//! This module never accesses OS entropy, clocks, I/O, or locks. Production
//! drivers must inject cryptographic entropy at the driver boundary rather than
//! seeding [`SplitMix64`] for security-sensitive values.

#![forbid(unsafe_code)]

/// Pure-`std` deterministic SplitMix64 PRNG.
///
/// Not cryptographically secure; intended for reproducible tests, fuzz
/// harnesses, Miri runs, and non-cryptographic fallback mixing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Create a new deterministic generator seeded with `seed`.
    #[inline]
    pub(crate) const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Generate the next 64-bit pseudorandom word.
    #[inline]
    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Generate a 16-bit pseudorandom word from the high bits of
    /// [`Self::next_u64`].
    #[cfg(any(
        all(feature = "dns", not(target_arch = "wasm32")),
        feature = "__fuzz",
        test
    ))]
    #[inline]
    pub(crate) fn next_u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
    }

    /// Fill `dest` with deterministic little-endian bytes from successive
    /// [`Self::next_u64`] outputs.
    #[inline]
    pub(crate) fn fill_bytes(&mut self, dest: &mut [u8]) {
        let (chunks, remainder) = dest.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = self.next_u64().to_le_bytes();
        }
        if !remainder.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            remainder.copy_from_slice(&tail[..remainder.len()]);
        }
    }

    /// Generate a fixed-size array of deterministic bytes.
    #[cfg(any(test, feature = "__fuzz"))]
    #[inline]
    pub(crate) fn next_array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill_bytes(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_matches_reference_sequence_and_is_reproducible() {
        let mut a = SplitMix64::new(0);
        let mut b = SplitMix64::new(0);

        // Reference outputs for SplitMix64 seeded with 0.
        let expected = [
            0xe220_a839_7b1d_cdaf_u64,
            0x6e78_9e6a_a1b9_65f4_u64,
            0x06c4_5d18_8009_454f_u64,
            0xf88b_b8a8_724c_81ec_u64,
        ];
        for want in expected {
            assert_eq!(a.next_u64(), want);
            assert_eq!(b.next_u64(), want);
        }
        assert_eq!(a, b);
    }

    #[test]
    fn splitmix64_next_u16_uses_high_16_bits() {
        let mut a = SplitMix64::new(42);
        let mut b = SplitMix64::new(42);
        for _ in 0..16 {
            let word = a.next_u64();
            assert_eq!(b.next_u16(), (word >> 48) as u16);
        }
    }

    #[test]
    fn splitmix64_fill_bytes_and_next_array_cover_all_alignments() {
        for len in [0usize, 1, 3, 7, 8, 9, 15, 16, 17, 24, 31, 32] {
            let mut rng = SplitMix64::new(0x1234_5678_9abc_def0);
            let mut buf = vec![0xAAu8; len];
            rng.fill_bytes(&mut buf);

            let mut expected_rng = SplitMix64::new(0x1234_5678_9abc_def0);
            let mut expected = Vec::with_capacity(len);
            while expected.len() < len {
                let bytes = expected_rng.next_u64().to_le_bytes();
                let take = (len - expected.len()).min(8);
                expected.extend_from_slice(&bytes[..take]);
            }
            assert_eq!(buf, expected, "mismatch for length {len}");
            assert_eq!(rng, expected_rng, "state divergence for length {len}");
        }

        let mut arr_rng = SplitMix64::new(7);
        let arr: [u8; 16] = arr_rng.next_array();
        let mut slice_rng = SplitMix64::new(7);
        let mut slice = [0u8; 16];
        slice_rng.fill_bytes(&mut slice);
        assert_eq!(arr, slice);
    }

    #[test]
    fn distinct_seeds_diverge_immediately() {
        let mut r0 = SplitMix64::new(0);
        let mut r1 = SplitMix64::new(1);
        assert_ne!(r0.next_u64(), r1.next_u64());
        assert_ne!(r0.next_array::<16>(), r1.next_array::<16>());
    }
}
