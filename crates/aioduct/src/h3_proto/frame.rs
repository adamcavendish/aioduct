//! RFC 9114 §7 streaming HTTP/3 frame decoder and zero-copy frame encoders.
//!
//! Key guarantees:
//! - Zero-copy `DATA` frame streaming (slices directly from incoming `Bytes`).
//! - Zero-allocation streaming skip for unknown / GREASE extension frames of
//!   arbitrary 62-bit length (including `0x41` / `0x54` when extensions are not
//!   negotiated, per RFC 9114 §9).
//! - Valid 0-length `DATA` frames are handled without terminating the stream or
//!   killing the connection.
//! - Truncated frame headers or payloads at clean stream FIN always produce
//!   `H3_FRAME_ERROR` (`0x106`) instead of panicking.
//! - Bounded payload buffering for `HEADERS`, `SETTINGS`, `GOAWAY`, and other
//!   buffered frames prevents pre-decode memory DoS.

use bytes::{Bytes, BytesMut};

use super::error::H3ConnectionClose;
use super::varint::{self, VarIntDecoder};

/// RFC 9114 §6.2.1 HTTP/3 control unidirectional stream type.
pub(crate) const CONTROL_STREAM_TYPE: u64 = 0x00;
/// RFC 9114 §6.2.2 HTTP/3 push unidirectional stream type.
pub(crate) const PUSH_STREAM_TYPE: u64 = 0x01;
/// RFC 9204 §4.2 QPACK encoder unidirectional stream type.
pub(crate) const QPACK_ENCODER_STREAM_TYPE: u64 = 0x02;
/// RFC 9204 §4.2 QPACK decoder unidirectional stream type.
pub(crate) const QPACK_DECODER_STREAM_TYPE: u64 = 0x03;

/// RFC 9114 §7.2.1 `DATA` frame type.
pub(crate) const FRAME_DATA: u64 = 0x00;
/// RFC 9114 §7.2.2 `HEADERS` frame type.
pub(crate) const FRAME_HEADERS: u64 = 0x01;
/// RFC 9114 §7.2.3 `CANCEL_PUSH` frame type.
pub(crate) const FRAME_CANCEL_PUSH: u64 = 0x03;
/// RFC 9114 §7.2.4 `SETTINGS` frame type.
pub(crate) const FRAME_SETTINGS: u64 = 0x04;
/// RFC 9114 §7.2.5 `PUSH_PROMISE` frame type.
pub(crate) const FRAME_PUSH_PROMISE: u64 = 0x05;
/// RFC 9114 §7.2.6 `GOAWAY` frame type.
pub(crate) const FRAME_GOAWAY: u64 = 0x07;
/// RFC 9114 §7.2.7 `MAX_PUSH_ID` frame type.
pub(crate) const FRAME_MAX_PUSH_ID: u64 = 0x0d;

/// Returns `true` for HTTP/2 frame types reserved by RFC 9114 §7.2.8 / §11.2.1
/// (`PRIORITY = 0x02`, `PING = 0x06`, `WINDOW_UPDATE = 0x08`, `CONTINUATION = 0x09`).
/// Receipt on ANY stream MUST trigger `H3_FRAME_UNEXPECTED`.
#[inline]
pub(crate) const fn is_reserved_h2_frame(frame_type: u64) -> bool {
    matches!(frame_type, 0x02 | 0x06 | 0x08 | 0x09)
}

/// Encode a `DATA` frame header (`0x00` + payload length varint) into a stack
/// buffer, returning `(buf, len)` with zero heap allocation.
#[inline]
pub(crate) fn encode_data_header(payload_len: u64) -> Option<([u8; 9], usize)> {
    let (len_bytes, len_width) = varint::encode_to_array(payload_len)?;
    let mut out = [0u8; 9];
    out[0] = FRAME_DATA as u8;
    out[1..1 + len_width].copy_from_slice(&len_bytes[..len_width]);
    Some((out, 1 + len_width))
}

/// Wrap an already-encoded QPACK field section into a single contiguous
/// `HEADERS` frame (`0x01` + length varint + payload).
pub(crate) fn encode_headers_frame(qpack_payload: &[u8]) -> Option<Bytes> {
    let (len_bytes, len_width) = varint::encode_to_array(qpack_payload.len() as u64)?;
    let mut out = Vec::with_capacity(1 + len_width + qpack_payload.len());
    out.push(FRAME_HEADERS as u8);
    out.extend_from_slice(&len_bytes[..len_width]);
    out.extend_from_slice(qpack_payload);
    Some(Bytes::from(out))
}

/// Encode a client `GOAWAY` frame (`0x07` + length + push_id varint) per RFC
/// 9114 §7.2.6.
#[cfg(test)]
pub(crate) fn encode_goaway_frame(id: u64) -> Option<Bytes> {
    let (id_bytes, id_width) = varint::encode_to_array(id)?;
    let mut out = Vec::with_capacity(2 + id_width);
    out.push(FRAME_GOAWAY as u8);
    out.push(id_width as u8);
    out.extend_from_slice(&id_bytes[..id_width]);
    Some(Bytes::from(out))
}

/// Decode a single-varint control frame payload (`GOAWAY`, `CANCEL_PUSH`,
/// `MAX_PUSH_ID`), rejecting empty, truncated, or trailing-byte payloads with
/// `H3_FRAME_ERROR` (RFC 9114 §7.1 / §10.8).
pub(crate) fn decode_single_varint_payload(
    payload: &[u8],
    frame_name: &'static str,
) -> Result<u64, H3ConnectionClose> {
    let Some((value, consumed)) = varint::decode(payload) else {
        return Err(H3ConnectionClose::frame_error(format!(
            "truncated {frame_name} frame payload"
        )));
    };
    if consumed != payload.len() {
        return Err(H3ConnectionClose::frame_error(format!(
            "trailing bytes in {frame_name} frame payload"
        )));
    }
    Ok(value)
}

/// Instruction returned by the caller's frame-header policy callback when a
/// new HTTP/3 frame header `(frame_type, length)` is decoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FrameAction {
    /// Stream payload chunks directly via [`FrameItem::Data`] without buffering.
    StreamData,
    /// Buffer the complete payload (of the validated `usize` byte length) and
    /// deliver it via [`FrameItem::Buffered`].
    Buffer(usize),
    /// Discard `length` payload bytes in place with zero heap allocation.
    Skip,
}

/// Decoded item emitted by [`FrameDecoder::decode_next`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FrameItem {
    /// A non-empty chunk of a `DATA` frame payload (zero-copy slice of input).
    Data(Bytes),
    /// A zero-length `DATA` frame completed cleanly (RFC 9114 §7.2.1).
    EmptyData,
    /// A complete buffered frame payload (for example `HEADERS`, `SETTINGS`, `GOAWAY`).
    Buffered { frame_type: u64, payload: Bytes },
}

enum DecoderState {
    ReadingType(VarIntDecoder),
    ReadingLen {
        frame_type: u64,
        len_decoder: VarIntDecoder,
    },
    StreamingData {
        remaining: u64,
    },
    Buffering {
        frame_type: u64,
        remaining: usize,
        buf: BytesMut,
    },
    Skipping {
        remaining: u64,
    },
}

/// Incremental, zero-copy streaming HTTP/3 frame decoder shared by control and
/// request streams.
pub(crate) struct FrameDecoder {
    state: DecoderState,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    pub(crate) const fn new() -> Self {
        Self {
            state: DecoderState::ReadingType(VarIntDecoder::new()),
        }
    }

    /// Advance decoding from `input`, consuming bytes from the front of `input`.
    ///
    /// Returns:
    /// - `Ok(Some(item))` when a frame item is ready (`input` may still hold
    ///   additional unconsumed bytes — keep calling until `Ok(None)`).
    /// - `Ok(None)` when `input` has been fully consumed and more stream bytes
    ///   are needed.
    /// - `Err(err)` when `on_header` rejects the frame header.
    pub(crate) fn decode_next<E>(
        &mut self,
        input: &mut Bytes,
        mut on_header: impl FnMut(u64, u64) -> Result<FrameAction, E>,
    ) -> Result<Option<FrameItem>, E> {
        loop {
            match &mut self.state {
                DecoderState::ReadingType(varint) => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    let (decoded, consumed) = varint.feed(input);
                    let _ = input.split_to(consumed);
                    if let Some(frame_type) = decoded {
                        self.state = DecoderState::ReadingLen {
                            frame_type,
                            len_decoder: VarIntDecoder::new(),
                        };
                    }
                }
                DecoderState::ReadingLen {
                    frame_type,
                    len_decoder,
                } => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    let (decoded, consumed) = len_decoder.feed(input);
                    let _ = input.split_to(consumed);
                    let Some(length) = decoded else {
                        continue;
                    };
                    let ft = *frame_type;
                    // Reset state before invoking `on_header` so a rejected
                    // header never leaves stale `ReadingLen` decoder state.
                    self.state = DecoderState::ReadingType(VarIntDecoder::new());
                    match on_header(ft, length)? {
                        FrameAction::StreamData => {
                            if length == 0 {
                                return Ok(Some(FrameItem::EmptyData));
                            }
                            self.state = DecoderState::StreamingData { remaining: length };
                        }
                        FrameAction::Buffer(remaining) => {
                            if remaining == 0 {
                                return Ok(Some(FrameItem::Buffered {
                                    frame_type: ft,
                                    payload: Bytes::new(),
                                }));
                            }
                            // Grow lazily from incoming chunks rather than blindly
                            // pre-allocating large peer-declared lengths (capped at 4 KiB
                            // initial reservation).
                            let initial_cap = remaining.min(4096);
                            self.state = DecoderState::Buffering {
                                frame_type: ft,
                                remaining,
                                buf: BytesMut::with_capacity(initial_cap),
                            };
                        }
                        FrameAction::Skip => {
                            if length > 0 {
                                self.state = DecoderState::Skipping { remaining: length };
                            }
                        }
                    }
                }
                DecoderState::StreamingData { remaining } => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    let take = usize::try_from(*remaining)
                        .unwrap_or(usize::MAX)
                        .min(input.len());
                    let chunk = input.split_to(take);
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        self.state = DecoderState::ReadingType(VarIntDecoder::new());
                    }
                    return Ok(Some(FrameItem::Data(chunk)));
                }
                DecoderState::Buffering {
                    frame_type,
                    remaining,
                    buf,
                } => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    let take = (*remaining).min(input.len());
                    let chunk = input.split_to(take);
                    buf.extend_from_slice(&chunk);
                    *remaining -= take;
                    if *remaining == 0 {
                        let ft = *frame_type;
                        let payload = buf.split().freeze();
                        self.state = DecoderState::ReadingType(VarIntDecoder::new());
                        return Ok(Some(FrameItem::Buffered {
                            frame_type: ft,
                            payload,
                        }));
                    }
                }
                DecoderState::Skipping { remaining } => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    let take = usize::try_from(*remaining)
                        .unwrap_or(usize::MAX)
                        .min(input.len());
                    let _ = input.split_to(take);
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        self.state = DecoderState::ReadingType(VarIntDecoder::new());
                    }
                }
            }
        }
    }

    /// Check for truncated frame state on clean stream FIN (RFC 9114 §7.1).
    ///
    /// Returns `Err(H3_FRAME_ERROR)` whenever FIN arrives inside a partial
    /// frame header or incomplete frame payload (including `DATA`, `HEADERS`,
    /// `SETTINGS`, `GOAWAY`, or skipped extension frames).
    pub(crate) fn on_eof(&self) -> Result<(), H3ConnectionClose> {
        //= references/rfc/rfc9114.txt#section-7.1
        //# A frame payload that contains additional bytes
        //# after the identified fields or a frame payload that terminates before
        //# the end of the identified fields MUST be treated as a connection
        //# error of type H3_FRAME_ERROR.
        match &self.state {
            DecoderState::ReadingType(varint) if !varint.has_partial_bytes() => Ok(()),
            _ => Err(H3ConnectionClose::frame_error(
                "stream ended with truncated HTTP/3 frame",
            )),
        }
    }
}
