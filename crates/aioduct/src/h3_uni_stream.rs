//! Pure QUIC variable-length stream-type sniffer for peer-initiated HTTP/3
//! unidirectional streams (RFC 9000 §16, RFC 9114 §4.6 / §6.2).

#![forbid(unsafe_code)]

/// RFC 9114 §6.2.1 HTTP/3 control stream type.
#[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
pub(crate) const H3_CONTROL_STREAM_TYPE: u64 = 0x00;

/// RFC 9114 §6.2.2 HTTP/3 push stream type.
pub(crate) const H3_PUSH_STREAM_TYPE: u64 = 0x01;

/// RFC 9204 §4.2 QPACK encoder stream type.
#[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
pub(crate) const H3_QPACK_ENCODER_STREAM_TYPE: u64 = 0x02;

/// RFC 9204 §4.2 QPACK decoder stream type.
#[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
pub(crate) const H3_QPACK_DECODER_STREAM_TYPE: u64 = 0x03;

/// Returns `true` if `stream_type` is an HTTP/3 push stream (`0x01`, RFC 9114 §6.2.2).
pub(crate) const fn is_push_stream_type(stream_type: u64) -> bool {
    stream_type == H3_PUSH_STREAM_TYPE
}

/// Peeks the leading QUIC variable-length stream type on peer-initiated
/// unidirectional streams without consuming bytes from `h3`.
pub(crate) enum UniStreamTypeSniffer {
    Off,
    Reading { buf: [u8; 8], len: usize },
    Done,
}

impl UniStreamTypeSniffer {
    /// Create a disabled sniffer (for bidirectional / request streams).
    #[cfg_attr(
        not(any(feature = "http3", test, feature = "__fuzz")),
        allow(dead_code)
    )]
    pub(crate) const fn off() -> Self {
        Self::Off
    }

    /// Create an active sniffer awaiting the leading QUIC variable-length stream type.
    #[cfg_attr(
        not(any(feature = "http3", test, feature = "__fuzz")),
        allow(dead_code)
    )]
    pub(crate) const fn reading() -> Self {
        Self::Reading {
            buf: [0; 8],
            len: 0,
        }
    }

    /// Returns `true` once the leading stream type has been decoded.
    #[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
    pub(crate) const fn is_done(&self) -> bool {
        matches!(self, Self::Done)
    }

    /// Feed the next received byte chunk, returning `Some(stream_type)` once
    /// the leading QUIC variable-length integer (RFC 9000 §16) completes.
    ///
    /// Subsequent chunks after decoding (or any chunks when disabled) return `None`.
    pub(crate) fn observe(&mut self, chunk: &[u8]) -> Option<u64> {
        let Self::Reading { buf, len } = self else {
            return None;
        };
        if chunk.is_empty() {
            return None;
        }
        let first = if *len == 0 { chunk[0] } else { buf[0] };
        //= references/rfc/rfc9000.txt#section-16
        //# The QUIC variable-length integer encoding reserves the two most
        //# significant bits of the first byte to encode the base-2 logarithm of
        //# the integer encoding length in bytes.  The integer value is encoded
        //# on the remaining bits, in network byte order.
        //= references/rfc/rfc9000.txt#section-16
        //# This means that integers are encoded on 1, 2, 4, or 8 bytes and can
        //# encode 6-, 14-, 30-, or 62-bit values, respectively.
        let needed = 1usize << (first >> 6);
        let take = (needed - *len).min(chunk.len());
        buf[*len..*len + take].copy_from_slice(&chunk[..take]);
        *len += take;
        if *len < needed {
            return None;
        }
        //= references/rfc/rfc9000.txt#section-16
        //# Values do not need to be encoded on the minimum number of bytes
        //# necessary, with the sole exception of the Frame Type field; see
        //# Section 12.4.
        let mut value = u64::from(buf[0] & 0x3f);
        for &byte in &buf[1..needed] {
            value = (value << 8) | u64::from(byte);
        }
        *self = Self::Done;
        Some(value)
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    pub const H3_CONTROL_STREAM_TYPE: u64 = super::H3_CONTROL_STREAM_TYPE;
    pub const H3_PUSH_STREAM_TYPE: u64 = super::H3_PUSH_STREAM_TYPE;
    pub const H3_QPACK_ENCODER_STREAM_TYPE: u64 = super::H3_QPACK_ENCODER_STREAM_TYPE;
    pub const H3_QPACK_DECODER_STREAM_TYPE: u64 = super::H3_QPACK_DECODER_STREAM_TYPE;

    pub const fn is_push_stream_type(stream_type: u64) -> bool {
        super::is_push_stream_type(stream_type)
    }

    pub struct FuzzUniStreamSniffer(super::UniStreamTypeSniffer);

    impl FuzzUniStreamSniffer {
        pub const fn off() -> Self {
            Self(super::UniStreamTypeSniffer::off())
        }

        pub const fn reading() -> Self {
            Self(super::UniStreamTypeSniffer::reading())
        }

        pub const fn is_done(&self) -> bool {
            self.0.is_done()
        }

        pub fn observe(&mut self, chunk: &[u8]) -> Option<u64> {
            self.0.observe(chunk)
        }
    }

    /// Feed `data` as one whole chunk versus split by `chunk_sizes` and assert
    /// exact chunk-boundary invariance, single-emission semantics, and `Off`
    /// sniffer silence.
    pub fn check_chunk_independence(
        data: &[u8],
        chunk_sizes: &[usize],
    ) -> Result<Option<u64>, String> {
        let mut whole = super::UniStreamTypeSniffer::reading();
        let whole_out = whole.observe(data);
        if whole_out.is_some() && whole.observe(data).is_some() {
            return Err("sniffer emitted a second stream type after whole-buffer feed".to_owned());
        }

        let mut split = super::UniStreamTypeSniffer::reading();
        let mut off = super::UniStreamTypeSniffer::off();
        let mut split_out: Option<u64> = None;
        let mut offset = 0usize;
        let mut idx = 0usize;
        while offset < data.len() {
            let size = chunk_sizes.get(idx).copied().unwrap_or(1);
            idx += 1;
            let end = offset.saturating_add(size).min(data.len());
            let slice = &data[offset..end];
            if off.observe(slice).is_some() {
                return Err("disabled sniffer unexpectedly emitted a stream type".to_owned());
            }
            if let Some(val) = split.observe(slice) {
                if split_out.is_some() {
                    return Err("split sniffer emitted stream type more than once".to_owned());
                }
                split_out = Some(val);
            }
            offset = end;
            // Ensure zero-size chunk specs cannot loop forever.
            if size == 0 && idx > chunk_sizes.len() {
                break;
            }
        }
        // Empty chunks after completion or EOF must never emit anything.
        if split.observe(&[]).is_some() || off.observe(&[]).is_some() {
            return Err("empty chunk emitted a stream type".to_owned());
        }
        if whole_out != split_out {
            return Err(format!(
                "chunk independence mismatch: whole={whole_out:?}, split={split_out:?}"
            ));
        }
        if whole.is_done() != split.is_done() {
            return Err(format!(
                "done state mismatch: whole={}, split={}",
                whole.is_done(),
                split.is_done()
            ));
        }
        if whole_out.is_some() != whole.is_done() {
            return Err("is_done() disagreed with decoded result".to_owned());
        }
        Ok(whole_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_all_quic_varint_widths_and_boundaries() {
        //= references/rfc/rfc9000.txt#section-16
        //= type=test
        //# The QUIC variable-length integer encoding reserves the two most
        //# significant bits of the first byte to encode the base-2 logarithm of
        //# the integer encoding length in bytes.  The integer value is encoded
        //# on the remaining bits, in network byte order.
        //= references/rfc/rfc9000.txt#section-16
        //= type=test
        //# This means that integers are encoded on 1, 2, 4, or 8 bytes and can
        //# encode 6-, 14-, 30-, or 62-bit values, respectively.
        let cases: &[(&[u8], u64)] = &[
            (&[0x00], 0),
            (&[0x01], 1),
            (&[0x02], 2),
            (&[0x03], 3),
            (&[0x3f], 63),
            (&[0x40, 0x00], 0),
            (&[0x40, 0x01], 1),
            (&[0x40, 0x40], 64),
            (&[0x7f, 0xff], 16_383),
            (&[0x80, 0x00, 0x00, 0x01], 1),
            (&[0x80, 0x00, 0x40, 0x00], 16_384),
            (&[0xbf, 0xff, 0xff, 0xff], 1_073_741_823),
            (&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01], 1),
            (
                &[0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00],
                1_073_741_824,
            ),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                (1u64 << 62) - 1,
            ),
            // RFC 9114 §6.2 GREASE stream type: 0x1f * 1 + 0x21 = 0x40 (2-byte varint).
            (&[0x40, 0x40], 0x40),
        ];

        for &(wire, expected) in cases {
            let mut single = UniStreamTypeSniffer::reading();
            assert_eq!(single.observe(wire), Some(expected));
            assert!(single.is_done());
            assert_eq!(single.observe(&[0x01]), None);

            // Byte-by-byte with empty chunks interspersed yields identical result.
            let mut split = UniStreamTypeSniffer::reading();
            let mut emitted = None;
            for &b in wire {
                assert_eq!(split.observe(&[]), None);
                if let Some(val) = split.observe(&[b]) {
                    assert!(emitted.is_none(), "emitted twice for {wire:x?}");
                    emitted = Some(val);
                }
            }
            assert_eq!(emitted, Some(expected));
            assert!(split.is_done());
        }
    }

    #[test]
    fn push_stream_detection_covers_minimal_and_non_minimal_encodings() {
        //= references/rfc/rfc9000.txt#section-16
        //= type=test
        //# Values do not need to be encoded on the minimum number of bytes
        //# necessary, with the sole exception of the Frame Type field; see
        //# Section 12.4.
        for wire in [
            &[0x01][..],
            &[0x40, 0x01][..],
            &[0x80, 0x00, 0x00, 0x01][..],
            &[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01][..],
        ] {
            let mut sniffer = UniStreamTypeSniffer::reading();
            let ty = sniffer.observe(wire).unwrap();
            assert!(is_push_stream_type(ty));
        }

        for non_push in [
            H3_CONTROL_STREAM_TYPE,
            H3_QPACK_ENCODER_STREAM_TYPE,
            H3_QPACK_DECODER_STREAM_TYPE,
            0x21,
            0x40,
            (1u64 << 62) - 1,
        ] {
            assert!(!is_push_stream_type(non_push));
        }
    }

    #[test]
    fn early_eof_and_off_state_never_emit() {
        for truncated in [
            &[][..],
            &[0x40][..],
            &[0x80, 0x00, 0x00][..],
            &[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00][..],
        ] {
            let mut sniffer = UniStreamTypeSniffer::reading();
            assert_eq!(sniffer.observe(truncated), None);
            assert!(!sniffer.is_done());
        }

        let mut off = UniStreamTypeSniffer::off();
        assert!(!off.is_done());
        assert_eq!(off.observe(&[0x01, 0x02, 0x03]), None);
        assert!(!off.is_done());
    }
}
