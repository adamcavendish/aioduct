//! RFC 9114 §7 HTTP/3 frame codec for the test/probe server.

use bytes::{Bytes, BytesMut};

use super::varint::{self, VarIntDecoder};

pub(crate) const CONTROL_STREAM_TYPE: u64 = 0x00;
pub(crate) const QPACK_ENCODER_STREAM_TYPE: u64 = 0x02;
pub(crate) const QPACK_DECODER_STREAM_TYPE: u64 = 0x03;

pub(crate) const FRAME_DATA: u64 = 0x00;
pub(crate) const FRAME_HEADERS: u64 = 0x01;
pub(crate) const FRAME_SETTINGS: u64 = 0x04;
pub(crate) const FRAME_GOAWAY: u64 = 0x07;

pub(crate) fn encode_data_header(payload_len: u64) -> Option<([u8; 9], usize)> {
    let (len_bytes, len_width) = varint::encode_to_array(payload_len)?;
    let mut out = [0u8; 9];
    out[0] = FRAME_DATA as u8;
    out[1..1 + len_width].copy_from_slice(&len_bytes[..len_width]);
    Some((out, 1 + len_width))
}

pub(crate) fn encode_headers_frame(qpack_payload: &[u8]) -> Option<Vec<u8>> {
    let (len_bytes, len_width) = varint::encode_to_array(qpack_payload.len() as u64)?;
    let mut out = Vec::with_capacity(1 + len_width + qpack_payload.len());
    out.push(FRAME_HEADERS as u8);
    out.extend_from_slice(&len_bytes[..len_width]);
    out.extend_from_slice(qpack_payload);
    Some(out)
}

pub(crate) fn encode_goaway_frame(stream_id: u64) -> Option<Vec<u8>> {
    let (id_bytes, id_width) = varint::encode_to_array(stream_id)?;
    let mut out = Vec::with_capacity(2 + id_width);
    out.push(FRAME_GOAWAY as u8);
    out.push(id_width as u8);
    out.extend_from_slice(&id_bytes[..id_width]);
    Some(out)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FrameAction {
    StreamData,
    Buffer(usize),
    Skip,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FrameItem {
    Data(Bytes),
    EmptyData,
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

pub(crate) struct FrameDecoder {
    state: DecoderState,
}

impl FrameDecoder {
    pub(crate) const fn new() -> Self {
        Self {
            state: DecoderState::ReadingType(VarIntDecoder::new()),
        }
    }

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
                            self.state = DecoderState::Buffering {
                                frame_type: ft,
                                remaining,
                                buf: BytesMut::with_capacity(remaining.min(4096)),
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
}
