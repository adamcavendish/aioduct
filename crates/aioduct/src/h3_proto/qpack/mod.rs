//! RFC 9204 QPACK static-table field-section encoder/decoder and unidirectional
//! QPACK encoder/decoder stream validators.
//!
//! Operates in zero-dynamic-table mode (`SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`,
//! `SETTINGS_QPACK_BLOCKED_STREAMS = 0`), reusing `h2_proto::hpack::huffman`'s
//! RFC 7541 Appendix B Huffman encoder and 4-bit nibble DFA decoder.

pub(crate) mod static_table;

use std::borrow::Cow;

use crate::h2_proto::hpack::huffman;

use self::static_table::{STATIC_TABLE, STATIC_TABLE_LEN, StaticMatch};
use super::error::{H3ConnectionClose, H3StreamRejection};
use super::varint::MAX_VARINT;

/// Per-field RFC 9114 §4.2.2 accounting overhead (`name.len() + value.len() + 32`).
pub(crate) const FIELD_LINE_OVERHEAD: u64 = 32;

/// Maximum number of continuation bytes allowed in an RFC 9204 §4.1.1 / RFC
/// 7541 §5.1 prefixed integer (prevents CPU spin on long zero-padded chains
/// while supporting the full 62-bit QUIC integer range).
const MAX_PREFIX_INT_CONTINUATIONS: usize = 9;

/// Indexing / sensitivity instruction for an outgoing QPACK field line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Indexing {
    /// Permit static indexing or standard literal encoding (`N = 0`).
    Default,
    /// Mark as never-indexed (`N = 1`, RFC 9204 §§4.5.4, 4.5.6, 7.1.3) to
    /// prevent downstream intermediaries from compressing secrets into a shared
    /// dynamic table.
    NeverIndexed,
}

/// Encode an RFC 9204 §4.1.1 / RFC 7541 §5.1 prefixed integer into `out`.
#[inline]
pub(crate) fn encode_prefixed_int(out: &mut Vec<u8>, prefix_mask: u8, prefix_bits: u8, value: u64) {
    debug_assert!((1..=8).contains(&prefix_bits));
    let max_prefix = (1u64 << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    let mut rem = value - max_prefix;
    while rem >= 0x80 {
        out.push(((rem as u8) & 0x7f) | 0x80);
        rem >>= 7;
    }
    out.push(rem as u8);
}

/// Advance an RFC 9204 §4.1.1 prefixed integer by one 7-bit continuation byte,
/// returning `None` on shift or addition overflow.
#[inline]
fn step_prefixed_int_continuation(acc: u64, shift: u32, byte: u8) -> Option<u64> {
    let payload = u64::from(byte & 0x7f);
    let shifted = payload.checked_shl(shift)?;
    if (shifted >> shift) != payload {
        return None;
    }
    acc.checked_add(shifted)
}

/// Decode an RFC 9204 §4.1.1 prefixed integer from `buf[*offset..]`.
#[inline]
fn decode_prefixed_int(
    buf: &[u8],
    offset: &mut usize,
    prefix_bits: u8,
) -> Result<u64, H3ConnectionClose> {
    let Some(&first) = buf.get(*offset) else {
        return Err(H3ConnectionClose::qpack_decompression(
            "unexpected end of QPACK field section while decoding integer",
        ));
    };
    *offset += 1;
    let max_prefix = (1u64 << prefix_bits) - 1;
    let initial = u64::from(first) & max_prefix;
    if initial < max_prefix {
        return Ok(initial);
    }

    let mut value = initial;
    let mut shift: u32 = 0;
    for _ in 0..MAX_PREFIX_INT_CONTINUATIONS {
        let Some(&byte) = buf.get(*offset) else {
            return Err(H3ConnectionClose::qpack_decompression(
                "truncated QPACK prefixed integer",
            ));
        };
        *offset += 1;
        value = step_prefixed_int_continuation(value, shift, byte).ok_or_else(|| {
            H3ConnectionClose::qpack_decompression("QPACK prefixed integer overflow")
        })?;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }

    Err(H3ConnectionClose::qpack_decompression(
        "QPACK prefixed integer exceeded continuation limit",
    ))
}

/// Encode an RFC 9204 §4.1.2 string literal with a `prefix_bits`-wide length
/// integer (7 for standard strings, 3 for literal names in §4.5.6) and the
/// Huffman bit `h_bit` (`0x80` for 7-bit length, `0x08` for 3-bit length).
#[inline]
fn encode_string(out: &mut Vec<u8>, prefix_mask: u8, h_bit: u8, len_prefix_bits: u8, bytes: &[u8]) {
    let huff_len = huffman::encoded_len(bytes);
    if huff_len < bytes.len() {
        encode_prefixed_int(out, prefix_mask | h_bit, len_prefix_bits, huff_len as u64);
        huffman::encode(bytes, out);
    } else {
        encode_prefixed_int(out, prefix_mask, len_prefix_bits, bytes.len() as u64);
        out.extend_from_slice(bytes);
    }
}

/// Write the RFC 9204 §4.5.1 zero-dynamic-table field section prefix
/// (`Required Insert Count = 0`, `Sign = 0`, `Delta Base = 0`).
#[inline]
pub(crate) fn encode_empty_prefix(out: &mut Vec<u8>) {
    out.push(0x00);
    out.push(0x00);
}

/// Encode one `(name, value)` field line into `out` using static table matches
/// and RFC 9204 §4.5.4 / §4.5.6 never-indexed protection when requested.
pub(crate) fn encode_field_line(out: &mut Vec<u8>, name: &[u8], value: &[u8], indexing: Indexing) {
    let never_indexed = indexing == Indexing::NeverIndexed;
    match static_table::lookup(name, value) {
        StaticMatch::Exact(index) if !never_indexed => {
            // RFC 9204 §4.5.2 Indexed Field Line (Static: `1 | T=1 | Index(6+)`).
            encode_prefixed_int(out, 0xc0, 6, u64::from(index));
        }
        StaticMatch::Exact(index) | StaticMatch::NameOnly(index) => {
            // RFC 9204 §4.5.4 Literal Field Line with Name Reference
            // (`0 | 1 | N | T=1 | Name Index(4+)`).
            let mask = if never_indexed { 0x70 } else { 0x50 };
            encode_prefixed_int(out, mask, 4, u64::from(index));
            encode_string(out, 0x00, 0x80, 7, value);
        }
        StaticMatch::None => {
            // RFC 9204 §4.5.6 Literal Field Line with Literal Name
            // (`0 | 0 | 1 | N | H | NameLen(3+)`).
            let mask = if never_indexed { 0x30 } else { 0x20 };
            encode_string(out, mask, 0x08, 3, name);
            encode_string(out, 0x00, 0x80, 7, value);
        }
    }
}

enum DecodeStringRejection {
    Connection(H3ConnectionClose),
    TooLarge { min_decoded_len: u64 },
}

/// Decode an RFC 9204 §4.1.2 string literal into `scratch` (if Huffman-encoded)
/// or return a borrowed slice of `buf` (if raw), enforcing `remaining_budget`
/// before allocating or finishing Huffman decoding so peak memory stays
/// strictly bounded by `max_field_section_size`.
fn decode_string<'a>(
    buf: &'a [u8],
    offset: &mut usize,
    h_bit: u8,
    len_prefix_bits: u8,
    remaining_budget: u64,
    scratch: &'a mut Vec<u8>,
) -> Result<&'a [u8], DecodeStringRejection> {
    let Some(&first) = buf.get(*offset) else {
        return Err(DecodeStringRejection::Connection(
            H3ConnectionClose::qpack_decompression(
                "unexpected end of QPACK field section while decoding string",
            ),
        ));
    };
    let is_huffman = (first & h_bit) != 0;
    let wire_len = decode_prefixed_int(buf, offset, len_prefix_bits)
        .map_err(DecodeStringRejection::Connection)?;
    let wire_len_usize = usize::try_from(wire_len).map_err(|_| {
        DecodeStringRejection::Connection(H3ConnectionClose::qpack_decompression(
            "QPACK string length exceeds platform addressable range",
        ))
    })?;
    let end = offset.checked_add(wire_len_usize).ok_or_else(|| {
        DecodeStringRejection::Connection(H3ConnectionClose::qpack_decompression(
            "QPACK string length overflows buffer",
        ))
    })?;
    let Some(raw) = buf.get(*offset..end) else {
        return Err(DecodeStringRejection::Connection(
            H3ConnectionClose::qpack_decompression("truncated QPACK string literal"),
        ));
    };
    *offset = end;

    if is_huffman {
        let max_output = usize::try_from(remaining_budget).unwrap_or(usize::MAX);
        match huffman::decode_into_bounded(raw, scratch, max_output) {
            Ok(huffman::HuffmanDecodeStatus::Complete) => Ok(scratch.as_slice()),
            Ok(huffman::HuffmanDecodeStatus::LimitExceeded) => {
                Err(DecodeStringRejection::TooLarge {
                    min_decoded_len: remaining_budget.saturating_add(1),
                })
            }
            Err(_) => Err(DecodeStringRejection::Connection(
                H3ConnectionClose::qpack_decompression(
                    "invalid Huffman code in QPACK string literal",
                ),
            )),
        }
    } else if wire_len > remaining_budget {
        Err(DecodeStringRejection::TooLarge {
            min_decoded_len: wire_len,
        })
    } else {
        Ok(raw)
    }
}

fn map_string_failure<E>(
    err: DecodeStringRejection,
    base_size: u64,
    max_field_section_size: u64,
) -> DecodeSectionOutcome<E> {
    match err {
        DecodeStringRejection::Connection(close) => DecodeSectionOutcome::Connection(close),
        DecodeStringRejection::TooLarge { min_decoded_len } => DecodeSectionOutcome::TooLarge {
            actual_size: base_size.saturating_add(min_decoded_len),
            max_size: max_field_section_size,
        },
    }
}

/// Decode an entire QPACK-encoded field section (`HEADERS` frame payload) in
/// zero-dynamic-table mode, enforcing `max_field_section_size` incrementally
/// (RFC 9114 §4.2.2) and invoking `on_field(name, value, indexing)` for each
/// decoded field line.
pub(crate) fn decode_field_section<E>(
    payload: &[u8],
    max_field_section_size: u64,
    mut on_field: impl FnMut(&[u8], &[u8], Indexing) -> Result<(), E>,
) -> Result<(), DecodeSectionOutcome<E>> {
    let mut offset = 0usize;

    //= references/rfc/rfc9204.txt#section-4.5.1.1
    //# If the decoder encounters a value
    //# of EncodedInsertCount that could not have been produced by a
    //# conformant encoder, it MUST treat this as a connection error of type
    //# QPACK_DECOMPRESSION_FAILED.
    let encoded_insert_count =
        decode_prefixed_int(payload, &mut offset, 8).map_err(DecodeSectionOutcome::Connection)?;
    if encoded_insert_count != 0 {
        return Err(DecodeSectionOutcome::Connection(
            H3ConnectionClose::qpack_decompression(format!(
                "non-zero QPACK Required Insert Count ({encoded_insert_count}) with zero table capacity"
            )),
        ));
    }

    //= references/rfc/rfc9204.txt#section-4.5.1.2
    //# An endpoint MUST treat a field block
    //# with a Sign bit of 1 as invalid if the value of Required Insert Count
    //# is less than or equal to the value of Delta Base.
    let Some(&base_first) = payload.get(offset) else {
        return Err(DecodeSectionOutcome::Connection(
            H3ConnectionClose::qpack_decompression("missing QPACK Delta Base prefix"),
        ));
    };
    let sign = (base_first & 0x80) != 0;
    let _delta_base =
        decode_prefixed_int(payload, &mut offset, 7).map_err(DecodeSectionOutcome::Connection)?;
    if sign {
        return Err(DecodeSectionOutcome::Connection(
            H3ConnectionClose::qpack_decompression(
                "negative QPACK Base (Sign=1 with Required Insert Count=0)",
            ),
        ));
    }

    let mut total_size: u64 = 0;
    let mut name_scratch = Vec::new();
    let mut value_scratch = Vec::new();

    while offset < payload.len() {
        // RFC 9114 §4.2.2: reserve the 32-byte per-field overhead before
        // decoding name/value strings so Huffman scratch buffers stay capped.
        let line_base = total_size.saturating_add(FIELD_LINE_OVERHEAD);
        if line_base > max_field_section_size {
            return Err(DecodeSectionOutcome::TooLarge {
                actual_size: line_base,
                max_size: max_field_section_size,
            });
        }
        let line_budget = max_field_section_size - line_base;

        let first = payload[offset];
        let (name, value, indexing): (&[u8], &[u8], Indexing) = if (first & 0x80) != 0 {
            // RFC 9204 §4.5.2 Indexed Field Line: `1 | T | Index(6+)`
            let is_static = (first & 0x40) != 0;
            if !is_static {
                return Err(DecodeSectionOutcome::Connection(
                    H3ConnectionClose::qpack_decompression(
                        "QPACK dynamic table index referenced with zero table capacity",
                    ),
                ));
            }
            let idx = decode_prefixed_int(payload, &mut offset, 6)
                .map_err(DecodeSectionOutcome::Connection)?;
            let idx = usize::try_from(idx)
                .ok()
                .filter(|&i| i < STATIC_TABLE_LEN)
                .ok_or_else(|| {
                    DecodeSectionOutcome::Connection(H3ConnectionClose::qpack_decompression(
                        format!("QPACK static table index {idx} out of range"),
                    ))
                })?;
            let (n, v) = STATIC_TABLE[idx];
            (n, v, Indexing::Default)
        } else if (first & 0x40) != 0 {
            // RFC 9204 §4.5.4 Literal Field Line with Name Reference: `0 | 1 | N | T | NameIdx(4+)`
            let indexing = if (first & 0x20) != 0 {
                Indexing::NeverIndexed
            } else {
                Indexing::Default
            };
            let is_static = (first & 0x10) != 0;
            if !is_static {
                return Err(DecodeSectionOutcome::Connection(
                    H3ConnectionClose::qpack_decompression(
                        "QPACK dynamic table name reference with zero table capacity",
                    ),
                ));
            }
            let idx = decode_prefixed_int(payload, &mut offset, 4)
                .map_err(DecodeSectionOutcome::Connection)?;
            let idx = usize::try_from(idx)
                .ok()
                .filter(|&i| i < STATIC_TABLE_LEN)
                .ok_or_else(|| {
                    DecodeSectionOutcome::Connection(H3ConnectionClose::qpack_decompression(
                        format!("QPACK static table name index {idx} out of range"),
                    ))
                })?;
            let name = STATIC_TABLE[idx].0;
            let name_len = name.len() as u64;
            if name_len > line_budget {
                return Err(DecodeSectionOutcome::TooLarge {
                    actual_size: line_base.saturating_add(name_len),
                    max_size: max_field_section_size,
                });
            }
            let value_budget = line_budget - name_len;
            let value = decode_string(
                payload,
                &mut offset,
                0x80,
                7,
                value_budget,
                &mut value_scratch,
            )
            .map_err(|err| {
                map_string_failure(
                    err,
                    line_base.saturating_add(name_len),
                    max_field_section_size,
                )
            })?;
            (name, value, indexing)
        } else if (first & 0x20) != 0 {
            // RFC 9204 §4.5.6 Literal Field Line with Literal Name: `0 | 0 | 1 | N | H | NameLen(3+)`
            let indexing = if (first & 0x10) != 0 {
                Indexing::NeverIndexed
            } else {
                Indexing::Default
            };
            let name = decode_string(
                payload,
                &mut offset,
                0x08,
                3,
                line_budget,
                &mut name_scratch,
            )
            .map_err(|err| map_string_failure(err, line_base, max_field_section_size))?;
            let name_len = name.len() as u64;
            let value_budget = line_budget - name_len;
            let value = decode_string(
                payload,
                &mut offset,
                0x80,
                7,
                value_budget,
                &mut value_scratch,
            )
            .map_err(|err| {
                map_string_failure(
                    err,
                    line_base.saturating_add(name_len),
                    max_field_section_size,
                )
            })?;
            (name, value, indexing)
        } else {
            // `0001` (Post-Base Indexed, §4.5.3) or `0000` (Post-Base Name Ref, §4.5.5)
            // always reference the dynamic table, which has zero capacity.
            return Err(DecodeSectionOutcome::Connection(
                H3ConnectionClose::qpack_decompression(
                    "QPACK post-base dynamic table reference with zero table capacity",
                ),
            ));
        };

        // RFC 9114 §4.2.2: field section size is the sum of each field line's
        // uncompressed name length, value length, and 32 bytes of overhead.
        total_size = line_base
            .saturating_add(name.len() as u64)
            .saturating_add(value.len() as u64);
        if total_size > max_field_section_size {
            return Err(DecodeSectionOutcome::TooLarge {
                actual_size: total_size,
                max_size: max_field_section_size,
            });
        }

        on_field(name, value, indexing).map_err(DecodeSectionOutcome::Callback)?;
    }

    Ok(())
}

/// Control-flow rejection returned by [`decode_field_section`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DecodeSectionOutcome<E> {
    Connection(H3ConnectionClose),
    TooLarge { actual_size: u64, max_size: u64 },
    Callback(E),
}

impl DecodeSectionOutcome<Cow<'static, str>> {
    pub(crate) fn into_stream_rejection(self) -> H3StreamRejection {
        match self {
            Self::Connection(close) => H3StreamRejection::Connection(close),
            Self::TooLarge {
                actual_size,
                max_size,
            } => H3StreamRejection::HeaderTooLarge {
                actual_size,
                max_size,
            },
            Self::Callback(reason) => H3StreamRejection::message_error(reason),
        }
    }
}

/// Maximum redundant `Set Dynamic Table Capacity(0)` (`0x20`) instructions
/// tolerated on the peer's QPACK encoder stream before closing with
/// `H3_EXCESSIVE_LOAD` (RFC 9114 §10.5).
pub(crate) const MAX_REDUNDANT_CAPACITY_ZERO_INSTRUCTIONS: u32 = 64;

/// Streaming validator for the peer's QPACK encoder unidirectional stream
/// (`0x02`, RFC 9204 §4.3) when local `SETTINGS_QPACK_MAX_TABLE_CAPACITY == 0`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct EncoderStreamValidator {
    capacity_zero_instructions: u32,
}

impl EncoderStreamValidator {
    /// Feed bytes received on the peer's QPACK encoder stream.
    ///
    /// At zero dynamic table capacity, the only valid encoder instruction is
    /// `Set Dynamic Table Capacity(0)` (`0x20`, RFC 9204 §4.3.1). Any non-zero
    /// capacity or table insertion/duplication is a connection error of type
    /// `QPACK_ENCODER_STREAM_ERROR` (`0x201`). Flooding redundant `0x20`
    /// instructions is bounded with `H3_EXCESSIVE_LOAD` (RFC 9114 §10.5).
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<(), H3ConnectionClose> {
        //= references/rfc/rfc9204.txt#section-4.3.1
        //# The decoder MUST treat a new dynamic table capacity
        //# value that exceeds this limit as a connection error of type
        //# QPACK_ENCODER_STREAM_ERROR.
        for &byte in chunk {
            if byte != 0x20 {
                return Err(H3ConnectionClose::qpack_encoder_stream(
                    "peer sent QPACK encoder instruction incompatible with zero table capacity",
                ));
            }
            self.capacity_zero_instructions = self.capacity_zero_instructions.saturating_add(1);
            if self.capacity_zero_instructions > MAX_REDUNDANT_CAPACITY_ZERO_INSTRUCTIONS {
                return Err(H3ConnectionClose::excessive_load(
                    "peer flooded redundant QPACK Set Dynamic Table Capacity(0) instructions",
                ));
            }
        }
        Ok(())
    }

    /// Closure or reset of the peer's QPACK encoder stream is always a
    /// critical-stream connection error (RFC 9204 §4.2).
    pub(crate) fn on_eof(&self) -> H3ConnectionClose {
        H3ConnectionClose::closed_critical_stream("peer closed QPACK encoder stream")
    }
}

/// Maximum unprompted `Stream Cancellation` instructions tolerated on the
/// peer's QPACK decoder stream above the number of client-opened request
/// streams before closing with `H3_EXCESSIVE_LOAD` (RFC 9114 §10.5; RFC 9204
/// §2.2.2.2).
pub(crate) const MAX_UNPROMPTED_DECODER_CANCELLATIONS: u64 = 64;

/// Streaming validator for the peer's QPACK decoder unidirectional stream
/// (`0x03`, RFC 9204 §4.4) when the client encoder never inserts dynamic table
/// entries (`insert_count == 0`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DecoderStreamValidator {
    /// When `Some((value, seen, shift))`, we are mid-way through a multi-byte
    /// `Stream Cancellation` 6-bit prefixed integer (RFC 9000 §2.1: stream IDs
    /// are 62-bit integers `<= MAX_VARINT`).
    in_cancel_int: Option<(u64, usize, u32)>,
    cancellations: u64,
}

impl DecoderStreamValidator {
    /// Feed bytes received on the peer's QPACK decoder stream with zero
    /// additional opened-stream allowance (convenience wrapper for unit tests
    /// and fuzzing).
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<(), H3ConnectionClose> {
        self.feed_with_opened_streams(chunk, 0)
    }

    /// Feed bytes received on the peer's QPACK decoder stream, allowing up to
    /// `MAX_UNPROMPTED_DECODER_CANCELLATIONS + opened_request_streams`
    /// `Stream Cancellation` instructions before closing with
    /// `H3_EXCESSIVE_LOAD` (RFC 9114 §10.5).
    pub(crate) fn feed_with_opened_streams(
        &mut self,
        chunk: &[u8],
        opened_request_streams: u64,
    ) -> Result<(), H3ConnectionClose> {
        let cancel_budget =
            MAX_UNPROMPTED_DECODER_CANCELLATIONS.saturating_add(opened_request_streams);
        for &byte in chunk {
            if let Some((acc, seen, shift)) = self.in_cancel_int {
                if seen >= MAX_PREFIX_INT_CONTINUATIONS {
                    return Err(H3ConnectionClose::qpack_decoder_stream(
                        "QPACK Stream Cancellation integer overflow",
                    ));
                }
                let next_val =
                    step_prefixed_int_continuation(acc, shift, byte).ok_or_else(|| {
                        H3ConnectionClose::qpack_decoder_stream(
                            "QPACK Stream Cancellation integer overflow",
                        )
                    })?;
                if next_val > MAX_VARINT {
                    return Err(H3ConnectionClose::qpack_decoder_stream(
                        "QPACK Stream Cancellation stream ID exceeds 62-bit QUIC limit",
                    ));
                }
                if (byte & 0x80) == 0 {
                    self.in_cancel_int = None;
                } else {
                    let next_seen = seen + 1;
                    if next_seen >= MAX_PREFIX_INT_CONTINUATIONS {
                        return Err(H3ConnectionClose::qpack_decoder_stream(
                            "QPACK Stream Cancellation integer exceeded continuation limit",
                        ));
                    }
                    self.in_cancel_int = Some((next_val, next_seen, shift + 7));
                }
                continue;
            }

            if (byte & 0x80) != 0 {
                //= references/rfc/rfc9204.txt#section-4.4.1
                //# If an encoder receives a Section Acknowledgment instruction referring
                //# to a stream on which every encoded field section with a non-zero
                //# Required Insert Count has already been acknowledged, this MUST be
                //# treated as a connection error of type QPACK_DECODER_STREAM_ERROR.
                return Err(H3ConnectionClose::qpack_decoder_stream(
                    "unexpected QPACK Section Acknowledgment with zero dynamic table inserts",
                ));
            }
            if (byte & 0xc0) == 0x00 {
                //= references/rfc/rfc9204.txt#section-4.4.3
                //# An encoder that receives an Increment field equal to zero, or one
                //# that increases the Known Received Count beyond what the encoder has
                //# sent, MUST treat this as a connection error of type
                //# QPACK_DECODER_STREAM_ERROR.
                return Err(H3ConnectionClose::qpack_decoder_stream(
                    "invalid QPACK Insert Count Increment with zero dynamic table inserts",
                ));
            }
            // `01xxxxxx`: Stream Cancellation (RFC 9204 §4.4.2) — bounded no-op.
            self.cancellations = self.cancellations.saturating_add(1);
            if self.cancellations > cancel_budget {
                return Err(H3ConnectionClose::excessive_load(
                    "peer flooded QPACK Stream Cancellation instructions",
                ));
            }
            if (byte & 0x3f) == 0x3f {
                self.in_cancel_int = Some((63, 0, 0));
            }
        }
        Ok(())
    }

    /// Closure or reset of the peer's QPACK decoder stream is always a
    /// critical-stream connection error (RFC 9204 §4.2).
    pub(crate) fn on_eof(&self) -> H3ConnectionClose {
        H3ConnectionClose::closed_critical_stream("peer closed QPACK decoder stream")
    }
}
