//! RFC 9000 §16 QUIC variable-length integer encoder and streaming decoder.

/// Maximum value representable in a 62-bit QUIC variable-length integer (`2^62 - 1`).
pub(crate) const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Returns the minimal byte width (1, 2, 4, or 8) needed to encode `value`,
/// or `None` if `value > MAX_VARINT`.
#[cfg(test)]
#[inline]
pub(crate) const fn encoded_len(value: u64) -> Option<usize> {
    if value < (1u64 << 6) {
        Some(1)
    } else if value < (1u64 << 14) {
        Some(2)
    } else if value < (1u64 << 30) {
        Some(4)
    } else if value <= MAX_VARINT {
        Some(8)
    } else {
        None
    }
}

/// Encodes `value` into a stack buffer and returns `(buf, len)`, or `None` if
/// `value > MAX_VARINT`.
#[inline]
pub(crate) fn encode_to_array(value: u64) -> Option<([u8; 8], usize)> {
    //= references/rfc/rfc9000.txt#section-16
    //# The QUIC variable-length integer encoding reserves the two most
    //# significant bits of the first byte to encode the base-2 logarithm of
    //# the integer encoding length in bytes.  The integer value is encoded
    //# on the remaining bits, in network byte order.
    //
    //= references/rfc/rfc9000.txt#section-16
    //# This means that integers are encoded on 1, 2, 4, or 8 bytes and can
    //# encode 6-, 14-, 30-, or 62-bit values, respectively.
    let mut out = [0u8; 8];
    if value < (1u64 << 6) {
        out[0] = value as u8;
        Some((out, 1))
    } else if value < (1u64 << 14) {
        let bytes = ((value as u16) | 0x4000).to_be_bytes();
        out[..2].copy_from_slice(&bytes);
        Some((out, 2))
    } else if value < (1u64 << 30) {
        let bytes = ((value as u32) | 0x8000_0000).to_be_bytes();
        out[..4].copy_from_slice(&bytes);
        Some((out, 4))
    } else if value <= MAX_VARINT {
        let bytes = (value | 0xc000_0000_0000_0000).to_be_bytes();
        out.copy_from_slice(&bytes);
        Some((out, 8))
    } else {
        None
    }
}

/// Appends the minimal QUIC varint encoding of `value` to `out`.
/// Returns `false` without mutating `out` if `value > MAX_VARINT`.
#[inline]
pub(crate) fn encode_vec(value: u64, out: &mut Vec<u8>) -> bool {
    let Some((bytes, len)) = encode_to_array(value) else {
        return false;
    };
    out.extend_from_slice(&bytes[..len]);
    true
}

/// Decodes a QUIC variable-length integer from the front of `buf`, returning
/// `(value, bytes_consumed)` or `None` if `buf` does not hold a complete integer.
///
/// Non-minimal encodings are accepted per RFC 9000 §16.
#[inline]
pub(crate) fn decode(buf: &[u8]) -> Option<(u64, usize)> {
    //= references/rfc/rfc9000.txt#section-16
    //# Values do not need to be encoded on the minimum number of bytes
    //# necessary, with the sole exception of the Frame Type field; see
    //# Section 12.4.
    let &first = buf.first()?;
    match first >> 6 {
        0 => Some((u64::from(first & 0x3f), 1)),
        1 => {
            let &[_, b1] = buf.get(..2)? else {
                return None;
            };
            Some((u64::from(u16::from_be_bytes([first & 0x3f, b1])), 2))
        }
        2 => {
            let &[_, b1, b2, b3] = buf.get(..4)? else {
                return None;
            };
            Some((u64::from(u32::from_be_bytes([first & 0x3f, b1, b2, b3])), 4))
        }
        _ => {
            let &[_, b1, b2, b3, b4, b5, b6, b7] = buf.get(..8)? else {
                return None;
            };
            Some((
                u64::from_be_bytes([first & 0x3f, b1, b2, b3, b4, b5, b6, b7]),
                8,
            ))
        }
    }
}

/// Incremental, zero-allocation streaming QUIC variable-length integer decoder.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct VarIntDecoder {
    buf: [u8; 8],
    len: u8,
}

impl VarIntDecoder {
    /// Create a fresh decoder awaiting the first byte of a varint.
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0; 8],
            len: 0,
        }
    }

    /// Returns `true` if at least one byte of an incomplete varint has been buffered.
    #[inline]
    pub(crate) const fn has_partial_bytes(&self) -> bool {
        self.len > 0
    }

    /// Feed bytes from `chunk`, returning `(Some(value), consumed)` once complete
    /// (and resetting the decoder for reuse), or `(None, chunk.len())` if more
    /// bytes are required.
    #[inline]
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> (Option<u64>, usize) {
        if chunk.is_empty() {
            return (None, 0);
        }
        // Fast path: no buffered bytes and the full varint lives in `chunk`.
        if self.len == 0
            && let Some((value, consumed)) = decode(chunk)
        {
            return (Some(value), consumed);
        }
        let cur_len = usize::from(self.len);
        let first = if cur_len == 0 { chunk[0] } else { self.buf[0] };
        let needed = 1usize << (first >> 6);
        let take = (needed - cur_len).min(chunk.len());
        self.buf[cur_len..cur_len + take].copy_from_slice(&chunk[..take]);
        let next_len = cur_len + take;
        if next_len < needed {
            self.len = next_len as u8;
            return (None, take);
        }
        let mut value = u64::from(self.buf[0] & 0x3f);
        for &byte in &self.buf[1..needed] {
            value = (value << 8) | u64::from(byte);
        }
        self.len = 0;
        (Some(value), take)
    }
}
