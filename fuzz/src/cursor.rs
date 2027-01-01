//! Byte cursor and deterministic PRNG helpers for fuzz inputs.

/// Sequential reader over raw libFuzzer input bytes.
///
/// Zero-default methods return `0`/`false` once input is exhausted; `*_or`
/// methods return caller-supplied defaults.
#[derive(Clone, Debug)]
pub struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    pub fn u8(&mut self) -> u8 {
        self.u8_or(0)
    }

    pub fn u8_or(&mut self, default: u8) -> u8 {
        if let Some(&byte) = self.data.get(self.pos) {
            self.pos += 1;
            byte
        } else {
            default
        }
    }

    pub fn bool(&mut self) -> bool {
        self.bool_or(false)
    }

    pub fn bool_or(&mut self, default: bool) -> bool {
        (self.u8_or(u8::from(default)) & 1) != 0
    }

    pub fn u16(&mut self) -> u16 {
        self.u16_or(0)
    }

    pub fn u16_or(&mut self, default: u16) -> u16 {
        let mut buf = default.to_be_bytes();
        for slot in &mut buf {
            *slot = self.u8_or(*slot);
        }
        u16::from_be_bytes(buf)
    }

    pub fn u32(&mut self) -> u32 {
        self.u32_or(0)
    }

    pub fn u32_or(&mut self, default: u32) -> u32 {
        let mut buf = default.to_be_bytes();
        for slot in &mut buf {
            *slot = self.u8_or(*slot);
        }
        u32::from_be_bytes(buf)
    }

    pub fn u64(&mut self) -> u64 {
        self.u64_or(0)
    }

    pub fn u64_or(&mut self, default: u64) -> u64 {
        let mut buf = default.to_be_bytes();
        for slot in &mut buf {
            *slot = self.u8_or(*slot);
        }
        u64::from_be_bytes(buf)
    }

    pub fn usize_mod(&mut self, modulus: usize) -> usize {
        if modulus == 0 {
            return 0;
        }
        usize::from(self.u8()) % modulus
    }

    pub fn take_slice(&mut self, len: usize) -> &'a [u8] {
        let end = self.pos.saturating_add(len).min(self.data.len());
        let slice = self.data.get(self.pos..end).unwrap_or(&[]);
        self.pos = end;
        slice
    }

    pub fn bytes_padded(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for idx in 0..len {
            let fallback = (idx as u8).wrapping_mul(31).wrapping_add(7);
            out.push(self.u8_or(fallback));
        }
        out
    }
}

/// Deterministic SplitMix64 PRNG for reproducible fuzz scenarios.
#[derive(Clone, Debug)]
pub struct SeededRng {
    state: u64,
}

impl SeededRng {
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    pub fn next_u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
    }

    pub fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    pub fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    pub fn next_usize_mod(&mut self, modulus: usize) -> usize {
        if modulus == 0 {
            return 0;
        }
        (self.next_u64() as usize) % modulus
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_cursor_reads_and_falls_back_deterministically() {
        let mut cursor = ByteCursor::new(&[0x03, 0x12, 0x34, 0x56]);
        assert_eq!(cursor.remaining(), 4);
        assert!(cursor.bool());
        assert_eq!(cursor.u16(), 0x1234);
        assert_eq!(cursor.take_slice(4), &[0x56]);
        assert!(cursor.is_empty());
        assert_eq!(cursor.u32_or(0xDEAD_BEEF), 0xDEAD_BEEF);
        assert_eq!(cursor.bytes_padded(3), vec![7, 38, 69]);
        assert_eq!(cursor.usize_mod(0), 0);
    }

    #[test]
    fn seeded_rng_is_reproducible() {
        let mut a = SeededRng::new(42);
        let mut b = SeededRng::new(42);
        for _ in 0..16 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        assert_eq!(a.next_usize_mod(0), 0);
        assert!(a.next_usize_mod(7) < 7);
    }
}
