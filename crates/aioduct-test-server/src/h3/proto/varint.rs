//! RFC 9000 §16 QUIC variable-length integer codec.

pub(crate) const MAX_VARINT: u64 = (1u64 << 62) - 1;

#[inline]
pub(crate) fn encode_to_array(value: u64) -> Option<([u8; 8], usize)> {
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

#[inline]
pub(crate) fn decode(buf: &[u8]) -> Option<(u64, usize)> {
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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct VarIntDecoder {
    buf: [u8; 8],
    len: u8,
}

impl VarIntDecoder {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0; 8],
            len: 0,
        }
    }

    #[inline]
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> (Option<u64>, usize) {
        if chunk.is_empty() {
            return (None, 0);
        }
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
