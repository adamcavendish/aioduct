//! RFC 9113 §§4, 6 HTTP/2 frame codec and strict wire validation.

use std::ops::Range;

use bytes::{BufMut, Bytes, BytesMut};

use crate::http2::Http2Config;

/// Length of an HTTP/2 frame header in octets (RFC 9113 §4.1).
pub(crate) const FRAME_HEADER_LEN: usize = 9;

/// Length of a single `SETTINGS` parameter entry in octets (RFC 9113 §6.5.1).
pub(crate) const SETTING_ENTRY_LEN: usize = 6;

/// Client HTTP/2 connection preface magic string (RFC 9113 §3.4).
pub(crate) const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Maximum HTTP/2 stream identifier (`2^31 - 1`, RFC 9113 §5.1.1).
pub(crate) const MAX_STREAM_ID: u32 = 0x7fff_ffff;

/// Maximum debug data bytes retained from a remote `GOAWAY` frame for diagnostics.
const MAX_RETAINED_GOAWAY_DEBUG: usize = 256;

// Frame types (RFC 9113 §6).
pub(crate) const TYPE_DATA: u8 = 0x00;
pub(crate) const TYPE_HEADERS: u8 = 0x01;
pub(crate) const TYPE_PRIORITY: u8 = 0x02;
pub(crate) const TYPE_RST_STREAM: u8 = 0x03;
pub(crate) const TYPE_SETTINGS: u8 = 0x04;
pub(crate) const TYPE_PUSH_PROMISE: u8 = 0x05;
pub(crate) const TYPE_PING: u8 = 0x06;
pub(crate) const TYPE_GOAWAY: u8 = 0x07;
pub(crate) const TYPE_WINDOW_UPDATE: u8 = 0x08;
pub(crate) const TYPE_CONTINUATION: u8 = 0x09;

// Frame flags (RFC 9113 §6).
pub(crate) const FLAG_END_STREAM: u8 = 0x01;
pub(crate) const FLAG_ACK: u8 = 0x01;
pub(crate) const FLAG_END_HEADERS: u8 = 0x04;
pub(crate) const FLAG_PADDED: u8 = 0x08;
pub(crate) const FLAG_PRIORITY: u8 = 0x20;

/// RFC 9113 §7 HTTP/2 error codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code, reason = "full RFC 9113 §7 error code registry")]
#[repr(u32)]
pub(crate) enum Reason {
    NoError = 0x0,
    ProtocolError = 0x1,
    InternalError = 0x2,
    FlowControlError = 0x3,
    SettingsTimeout = 0x4,
    StreamClosed = 0x5,
    FrameSizeError = 0x6,
    RefusedStream = 0x7,
    Cancel = 0x8,
    CompressionError = 0x9,
    ConnectError = 0xa,
    EnhanceYourCalm = 0xb,
    InadequateSecurity = 0xc,
    Http11Required = 0xd,
}

impl Reason {
    pub(crate) const fn code(self) -> u32 {
        self as u32
    }
}

/// Decoded 9-byte HTTP/2 frame header (RFC 9113 §4.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FrameHeader {
    pub(crate) length: u32,
    pub(crate) frame_type: u8,
    pub(crate) flags: u8,
    pub(crate) stream_id: u32,
}

impl FrameHeader {
    #[inline]
    pub(crate) fn parse(raw: &[u8; FRAME_HEADER_LEN]) -> Self {
        let length = u32::from_be_bytes([0, raw[0], raw[1], raw[2]]);
        let frame_type = raw[3];
        let flags = raw[4];
        //= references/rfc/rfc9113.txt#section-4.1
        //# Reserved:  A reserved 1-bit field.  The semantics of this bit are
        //#    undefined, and the bit MUST remain unset (0x00) when sending and
        //#    MUST be ignored when receiving.
        let stream_id = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]) & MAX_STREAM_ID;
        Self {
            length,
            frame_type,
            flags,
            stream_id,
        }
    }

    #[inline]
    pub(crate) fn encode(self, out: &mut BytesMut) {
        debug_assert!(self.length <= Http2Config::MAX_MAX_FRAME_SIZE);
        debug_assert!(self.stream_id <= MAX_STREAM_ID);
        let len = self.length.to_be_bytes();
        let id = (self.stream_id & MAX_STREAM_ID).to_be_bytes();
        out.put_slice(&[
            len[1],
            len[2],
            len[3],
            self.frame_type,
            self.flags,
            id[0],
            id[1],
            id[2],
            id[3],
        ]);
    }
}

/// Wire-level frame decoding rejection separating connection-wide faults from
/// stream-scoped faults per RFC 9113 §5.4.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FrameRejection {
    Connection {
        reason: Reason,
        message: &'static str,
    },
    Stream {
        stream_id: u32,
        reason: Reason,
        message: &'static str,
    },
}

/// Parsed incoming HTTP/2 frame with owned payload buffers.
#[cfg(any(test, feature = "__fuzz"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Frame {
    Data {
        stream_id: u32,
        end_stream: bool,
        /// Total wire payload length (including padding), charged to RFC 9113 §6.9.1
        /// flow-control windows.
        flow_controlled_len: u32,
        data: Bytes,
    },
    Headers {
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        fragment: Bytes,
    },
    Priority {
        stream_id: u32,
    },
    RstStream {
        stream_id: u32,
        error_code: u32,
    },
    Settings {
        ack: bool,
        entries: Vec<(u16, u32)>,
    },
    Ping {
        ack: bool,
        payload: [u8; 8],
    },
    GoAway {
        last_stream_id: u32,
        error_code: u32,
        debug_data: Bytes,
    },
    WindowUpdate {
        stream_id: u32,
        increment: u32,
    },
    Continuation {
        stream_id: u32,
        end_headers: bool,
        fragment: Bytes,
    },
    Unknown {
        frame_type: u8,
        stream_id: u32,
    },
}

/// Decoded incoming non-`DATA` frame borrowing its payload slice directly from
/// the connection read buffer (zero `BytesMut::split_to` / `KIND_ARC` promotion).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BorrowedFrame<'a> {
    Headers {
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        fragment: &'a [u8],
    },
    Priority {
        stream_id: u32,
    },
    RstStream {
        stream_id: u32,
        error_code: u32,
    },
    Settings {
        ack: bool,
        raw_entries: &'a [[u8; SETTING_ENTRY_LEN]],
    },
    Ping {
        ack: bool,
        payload: [u8; 8],
    },
    GoAway {
        last_stream_id: u32,
        error_code: u32,
        debug_data: &'a [u8],
    },
    WindowUpdate {
        stream_id: u32,
        increment: u32,
    },
    Continuation {
        stream_id: u32,
        end_headers: bool,
        fragment: &'a [u8],
    },
    Unknown {
        frame_type: u8,
        stream_id: u32,
    },
}

/// Decoded incoming `DATA` frame payload with owned zero-copy [`Bytes`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DecodedDataFrame {
    pub(crate) stream_id: u32,
    pub(crate) end_stream: bool,
    pub(crate) flow_controlled_len: u32,
    pub(crate) data: Bytes,
}

/// Parse one complete non-`DATA` HTTP/2 frame payload directly from a borrowed
/// slice whose length has already been validated against `local_max_frame_size`.
pub(crate) fn decode_borrowed_frame<'a>(
    header: FrameHeader,
    payload: &'a [u8],
) -> Result<BorrowedFrame<'a>, FrameRejection> {
    debug_assert_eq!(payload.len(), header.length as usize);
    debug_assert_ne!(header.frame_type, TYPE_DATA);

    match header.frame_type {
        TYPE_HEADERS => decode_headers_slice(header, payload),
        TYPE_PRIORITY => decode_priority_borrowed(header),
        TYPE_RST_STREAM => decode_rst_stream_borrowed(header, payload),
        TYPE_SETTINGS => decode_settings_borrowed(header, payload),
        TYPE_PUSH_PROMISE => {
            //= references/rfc/rfc9113.txt#section-6.5.2
            //# A client that has both set this parameter to 0 and
            //# had it acknowledged MUST treat the receipt of a PUSH_PROMISE frame
            //# as a connection error (Section 5.4.1) of type PROTOCOL_ERROR.
            Err(FrameRejection::Connection {
                reason: Reason::ProtocolError,
                message: "server sent PUSH_PROMISE despite SETTINGS_ENABLE_PUSH=0",
            })
        }
        TYPE_PING => decode_ping_borrowed(header, payload),
        TYPE_GOAWAY => decode_goaway_borrowed(header, payload),
        TYPE_WINDOW_UPDATE => decode_window_update_borrowed(header, payload),
        TYPE_CONTINUATION => decode_continuation_borrowed(header, payload),
        other => Ok(BorrowedFrame::Unknown {
            frame_type: other,
            stream_id: header.stream_id,
        }),
    }
}

/// Validate RFC 9113 §6.1 `DATA` frame framing/padding and return the unpadded
/// payload byte range within `payload`.
fn extract_data_payload_range(
    header: FrameHeader,
    payload: &[u8],
) -> Result<Range<usize>, FrameRejection> {
    //= references/rfc/rfc9113.txt#section-6.1
    //# If a DATA frame is received whose Stream Identifier field is 0x00,
    //# the recipient MUST respond with a connection error (Section 5.4.1) of
    //# type PROTOCOL_ERROR.
    if header.stream_id == 0 {
        return Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            message: "DATA frame on stream 0",
        });
    }
    if (header.flags & FLAG_PADDED) != 0 {
        let Some(&pad_len) = payload.first() else {
            return Err(FrameRejection::Connection {
                reason: Reason::FrameSizeError,
                message: "padded DATA frame missing pad length",
            });
        };
        let pad_len = usize::from(pad_len);
        //= references/rfc/rfc9113.txt#section-6.1
        //# If the length of the padding is the length of the frame payload or
        //# greater, the recipient MUST treat this as a connection error
        //# (Section 5.4.1) of type PROTOCOL_ERROR.
        if 1 + pad_len > payload.len() {
            return Err(FrameRejection::Connection {
                reason: Reason::ProtocolError,
                message: "DATA frame padding exceeds payload length",
            });
        }
        return Ok(1..(payload.len() - pad_len));
    }
    Ok(0..payload.len())
}

/// Parse an empty (`header.length == 0`) `DATA` frame header without slicing `in_buf`.
pub(crate) fn decode_empty_data_header(
    header: FrameHeader,
) -> Result<DecodedDataFrame, FrameRejection> {
    debug_assert_eq!(header.frame_type, TYPE_DATA);
    debug_assert_eq!(header.length, 0);
    let _ = extract_data_payload_range(header, &[])?;
    Ok(DecodedDataFrame {
        stream_id: header.stream_id,
        end_stream: (header.flags & FLAG_END_STREAM) != 0,
        flow_controlled_len: 0,
        data: Bytes::new(),
    })
}

/// Parse a `DATA` frame directly from a borrowed slice, allocating an exact-sized
/// [`Bytes`] copy of the unpadded payload without promoting an input `BytesMut`.
pub(crate) fn decode_data_slice(
    header: FrameHeader,
    payload: &[u8],
) -> Result<DecodedDataFrame, FrameRejection> {
    let range = extract_data_payload_range(header, payload)?;
    let data_slice = &payload[range];
    let data = if data_slice.is_empty() {
        Bytes::new()
    } else {
        Bytes::copy_from_slice(data_slice)
    };
    Ok(DecodedDataFrame {
        stream_id: header.stream_id,
        end_stream: (header.flags & FLAG_END_STREAM) != 0,
        flow_controlled_len: header.length,
        data,
    })
}

/// Parse a `DATA` frame with an owned payload [`Bytes`] slice.
pub(crate) fn decode_data_frame(
    header: FrameHeader,
    payload: Bytes,
) -> Result<DecodedDataFrame, FrameRejection> {
    let range = extract_data_payload_range(header, &payload)?;
    let data = if range.start == 0 && range.end == payload.len() {
        payload
    } else {
        payload.slice(range)
    };
    Ok(DecodedDataFrame {
        stream_id: header.stream_id,
        end_stream: (header.flags & FLAG_END_STREAM) != 0,
        flow_controlled_len: header.length,
        data,
    })
}

/// Parse one complete HTTP/2 frame payload whose length has already been
/// validated against `local_max_frame_size`.
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) fn decode_frame(header: FrameHeader, payload: Bytes) -> Result<Frame, FrameRejection> {
    debug_assert_eq!(payload.len(), header.length as usize);

    if header.frame_type == TYPE_DATA {
        let data = decode_data_frame(header, payload)?;
        return Ok(Frame::Data {
            stream_id: data.stream_id,
            end_stream: data.end_stream,
            flow_controlled_len: data.flow_controlled_len,
            data: data.data,
        });
    }

    match decode_borrowed_frame(header, &payload)? {
        BorrowedFrame::Headers {
            stream_id,
            end_stream,
            end_headers,
            fragment,
        } => {
            let start = fragment.as_ptr() as usize - payload.as_ptr() as usize;
            let end = start + fragment.len();
            Ok(Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                fragment: payload.slice(start..end),
            })
        }
        BorrowedFrame::Priority { stream_id } => Ok(Frame::Priority { stream_id }),
        BorrowedFrame::RstStream {
            stream_id,
            error_code,
        } => Ok(Frame::RstStream {
            stream_id,
            error_code,
        }),
        BorrowedFrame::Settings { ack, raw_entries } => {
            let entries = raw_entries
                .iter()
                .map(|chunk| {
                    let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                    let value = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                    (id, value)
                })
                .collect();
            Ok(Frame::Settings { ack, entries })
        }
        BorrowedFrame::Ping { ack, payload } => Ok(Frame::Ping { ack, payload }),
        BorrowedFrame::GoAway {
            last_stream_id,
            error_code,
            debug_data,
        } => Ok(Frame::GoAway {
            last_stream_id,
            error_code,
            debug_data: Bytes::copy_from_slice(debug_data),
        }),
        BorrowedFrame::WindowUpdate {
            stream_id,
            increment,
        } => Ok(Frame::WindowUpdate {
            stream_id,
            increment,
        }),
        BorrowedFrame::Continuation {
            stream_id,
            end_headers,
            fragment: _,
        } => Ok(Frame::Continuation {
            stream_id,
            end_headers,
            fragment: payload,
        }),
        BorrowedFrame::Unknown {
            frame_type,
            stream_id,
        } => Ok(Frame::Unknown {
            frame_type,
            stream_id,
        }),
    }
}

fn decode_headers_slice<'a>(
    header: FrameHeader,
    payload: &'a [u8],
) -> Result<BorrowedFrame<'a>, FrameRejection> {
    //= references/rfc/rfc9113.txt#section-6.2
    //# If a HEADERS frame is received whose Stream Identifier field is 0x00,
    //# the recipient MUST respond with a connection error (Section 5.4.1) of
    //# type PROTOCOL_ERROR.
    if header.stream_id == 0 {
        return Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            message: "HEADERS frame on stream 0",
        });
    }
    let end_stream = (header.flags & FLAG_END_STREAM) != 0;
    let end_headers = (header.flags & FLAG_END_HEADERS) != 0;
    let padded = (header.flags & FLAG_PADDED) != 0;
    let has_priority = (header.flags & FLAG_PRIORITY) != 0;

    let mut start: usize = 0;
    let pad_len = if padded {
        let Some(&pad) = payload.first() else {
            return Err(FrameRejection::Connection {
                reason: Reason::FrameSizeError,
                message: "padded HEADERS frame missing pad length",
            });
        };
        start = 1;
        usize::from(pad)
    } else {
        0
    };

    if has_priority {
        if payload.len().saturating_sub(start) < 5 {
            return Err(FrameRejection::Connection {
                reason: Reason::FrameSizeError,
                message: "HEADERS frame with PRIORITY flag shorter than 5 octets",
            });
        }
        start += 5;
    }

    //= references/rfc/rfc9113.txt#section-6.2
    //# The total number of padding octets is determined by the value of the
    //# Pad Length field.  If the length of the padding is the length of the
    //# frame payload or greater, the recipient MUST treat this as a
    //# connection error (Section 5.4.1) of type PROTOCOL_ERROR.
    if start + pad_len > payload.len() {
        return Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            message: "HEADERS frame padding exceeds remaining payload",
        });
    }
    let end = payload.len() - pad_len;
    Ok(BorrowedFrame::Headers {
        stream_id: header.stream_id,
        end_stream,
        end_headers,
        fragment: &payload[start..end],
    })
}

fn decode_priority_borrowed(header: FrameHeader) -> Result<BorrowedFrame<'static>, FrameRejection> {
    //= references/rfc/rfc9113.txt#section-6.3
    //# If a PRIORITY frame is received with a stream identifier of 0x00, the
    //# recipient MUST respond with a connection error (Section 5.4.1) of
    //# type PROTOCOL_ERROR.
    if header.stream_id == 0 {
        return Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            message: "PRIORITY frame on stream 0",
        });
    }
    //= references/rfc/rfc9113.txt#section-6.3
    //# A PRIORITY frame with a length other than 5 octets MUST be treated as
    //# a stream error (Section 5.4.2) of type FRAME_SIZE_ERROR.
    if header.length != 5 {
        return Err(FrameRejection::Stream {
            stream_id: header.stream_id,
            reason: Reason::FrameSizeError,
            message: "PRIORITY frame length must be 5 octets",
        });
    }
    Ok(BorrowedFrame::Priority {
        stream_id: header.stream_id,
    })
}

fn decode_rst_stream_borrowed(
    header: FrameHeader,
    payload: &[u8],
) -> Result<BorrowedFrame<'static>, FrameRejection> {
    //= references/rfc/rfc9113.txt#section-6.4
    //# If a RST_STREAM frame is received with a stream identifier of 0x00,
    //# the recipient MUST treat this as a connection error (Section 5.4.1)
    //# of type PROTOCOL_ERROR.
    if header.stream_id == 0 {
        return Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            message: "RST_STREAM frame on stream 0",
        });
    }
    //= references/rfc/rfc9113.txt#section-6.4
    //# A RST_STREAM frame with a length other than 4 octets MUST be treated
    //# as a connection error (Section 5.4.1) of type FRAME_SIZE_ERROR.
    if payload.len() != 4 {
        return Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            message: "RST_STREAM frame length must be 4 octets",
        });
    }
    let error_code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    Ok(BorrowedFrame::RstStream {
        stream_id: header.stream_id,
        error_code,
    })
}

fn decode_settings_borrowed<'a>(
    header: FrameHeader,
    payload: &'a [u8],
) -> Result<BorrowedFrame<'a>, FrameRejection> {
    //= references/rfc/rfc9113.txt#section-6.5
    //# If an endpoint receives a SETTINGS frame whose Stream Identifier
    //# field is anything other than 0x00, the endpoint MUST respond with a
    //# connection error (Section 5.4.1) of type PROTOCOL_ERROR.
    if header.stream_id != 0 {
        return Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            message: "SETTINGS frame on non-zero stream",
        });
    }
    let ack = (header.flags & FLAG_ACK) != 0;
    if ack {
        //= references/rfc/rfc9113.txt#section-6.5
        //# Receipt of a SETTINGS frame with the ACK flag set and a length field
        //# value other than 0 MUST be treated as a connection error
        //# (Section 5.4.1) of type FRAME_SIZE_ERROR.
        if !payload.is_empty() {
            return Err(FrameRejection::Connection {
                reason: Reason::FrameSizeError,
                message: "SETTINGS ACK frame must be empty",
            });
        }
        return Ok(BorrowedFrame::Settings {
            ack: true,
            raw_entries: &[],
        });
    }
    //= references/rfc/rfc9113.txt#section-6.5
    //# A SETTINGS frame with a length other than a multiple of 6 octets MUST
    //# be treated as a connection error (Section 5.4.1) of type
    //# FRAME_SIZE_ERROR.
    let (chunks, rem) = payload.as_chunks::<SETTING_ENTRY_LEN>();
    if !rem.is_empty() {
        return Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            message: "SETTINGS frame length must be a multiple of 6 octets",
        });
    }
    Ok(BorrowedFrame::Settings {
        ack: false,
        raw_entries: chunks,
    })
}

fn decode_ping_borrowed(
    header: FrameHeader,
    payload: &[u8],
) -> Result<BorrowedFrame<'static>, FrameRejection> {
    //= references/rfc/rfc9113.txt#section-6.7
    //# If a PING frame is received with a Stream Identifier field value
    //# other than 0x00, the recipient MUST respond with a connection error
    //# (Section 5.4.1) of type PROTOCOL_ERROR.
    if header.stream_id != 0 {
        return Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            message: "PING frame on non-zero stream",
        });
    }
    //= references/rfc/rfc9113.txt#section-6.7
    //# Receipt of a PING frame with a length field value other than 8 MUST
    //# be treated as a connection error (Section 5.4.1) of type
    //# FRAME_SIZE_ERROR.
    if payload.len() != 8 {
        return Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            message: "PING frame length must be 8 octets",
        });
    }
    let mut opaque = [0u8; 8];
    opaque.copy_from_slice(payload);
    Ok(BorrowedFrame::Ping {
        ack: (header.flags & FLAG_ACK) != 0,
        payload: opaque,
    })
}

fn decode_goaway_borrowed<'a>(
    header: FrameHeader,
    payload: &'a [u8],
) -> Result<BorrowedFrame<'a>, FrameRejection> {
    //= references/rfc/rfc9113.txt#section-6.8
    //# An endpoint MUST treat a GOAWAY frame with a stream identifier other
    //# than 0x00 as a connection error (Section 5.4.1) of type
    //# PROTOCOL_ERROR.
    if header.stream_id != 0 {
        return Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            message: "GOAWAY frame on non-zero stream",
        });
    }
    if payload.len() < 8 {
        return Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            message: "GOAWAY frame shorter than 8 octets",
        });
    }
    let last_stream_id =
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & MAX_STREAM_ID;
    let error_code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let debug_end = payload.len().min(8 + MAX_RETAINED_GOAWAY_DEBUG);
    Ok(BorrowedFrame::GoAway {
        last_stream_id,
        error_code,
        debug_data: &payload[8..debug_end],
    })
}

fn decode_window_update_borrowed(
    header: FrameHeader,
    payload: &[u8],
) -> Result<BorrowedFrame<'static>, FrameRejection> {
    //= references/rfc/rfc9113.txt#section-6.9
    //# A WINDOW_UPDATE frame with a length other than 4 octets MUST be
    //# treated as a connection error (Section 5.4.1) of type
    //# FRAME_SIZE_ERROR.
    if payload.len() != 4 {
        return Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            message: "WINDOW_UPDATE frame length must be 4 octets",
        });
    }
    let increment =
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & MAX_STREAM_ID;
    //= references/rfc/rfc9113.txt#section-6.9
    //# A receiver MUST treat the receipt of a WINDOW_UPDATE frame with a
    //# flow-control window increment of 0 as a stream error (Section 5.4.2)
    //# of type PROTOCOL_ERROR; errors on the connection flow-control window
    //# MUST be treated as a connection error (Section 5.4.1).
    if increment == 0 {
        if header.stream_id == 0 {
            return Err(FrameRejection::Connection {
                reason: Reason::ProtocolError,
                message: "connection WINDOW_UPDATE increment must be non-zero",
            });
        }
        return Err(FrameRejection::Stream {
            stream_id: header.stream_id,
            reason: Reason::ProtocolError,
            message: "stream WINDOW_UPDATE increment must be non-zero",
        });
    }
    Ok(BorrowedFrame::WindowUpdate {
        stream_id: header.stream_id,
        increment,
    })
}

fn decode_continuation_borrowed<'a>(
    header: FrameHeader,
    payload: &'a [u8],
) -> Result<BorrowedFrame<'a>, FrameRejection> {
    //= references/rfc/rfc9113.txt#section-6.10
    //# CONTINUATION frames MUST be associated with a stream.  If a
    //# CONTINUATION frame is received with a Stream Identifier field of
    //# 0x00, the recipient MUST respond with a connection error
    //# (Section 5.4.1) of type PROTOCOL_ERROR.
    if header.stream_id == 0 {
        return Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            message: "CONTINUATION frame on stream 0",
        });
    }
    Ok(BorrowedFrame::Continuation {
        stream_id: header.stream_id,
        end_headers: (header.flags & FLAG_END_HEADERS) != 0,
        fragment: payload,
    })
}

// ── Frame encoders ───────────────────────────────────────────────────────────

/// Encode a `SETTINGS` frame into `out`.
pub(crate) fn encode_settings(entries: &[(u16, u32)], out: &mut BytesMut) {
    let length = (entries.len() * SETTING_ENTRY_LEN) as u32;
    FrameHeader {
        length,
        frame_type: TYPE_SETTINGS,
        flags: 0,
        stream_id: 0,
    }
    .encode(out);
    for &(id, value) in entries {
        out.put_u16(id);
        out.put_u32(value);
    }
}

/// Encode an empty `SETTINGS` ACK frame into `out`.
pub(crate) fn encode_settings_ack(out: &mut BytesMut) {
    FrameHeader {
        length: 0,
        frame_type: TYPE_SETTINGS,
        flags: FLAG_ACK,
        stream_id: 0,
    }
    .encode(out);
}

/// Encode a `HEADERS` frame followed by zero or more `CONTINUATION` frames,
/// splitting `header_block` at `max_frame_size`.
pub(crate) fn encode_headers_block(
    stream_id: u32,
    header_block: &[u8],
    end_stream: bool,
    max_frame_size: usize,
    out: &mut BytesMut,
) {
    debug_assert!(stream_id > 0 && stream_id <= MAX_STREAM_ID);
    let max_chunk = max_frame_size.max(Http2Config::DEFAULT_MAX_FRAME_SIZE);
    if header_block.len() <= max_chunk {
        let mut flags = FLAG_END_HEADERS;
        if end_stream {
            flags |= FLAG_END_STREAM;
        }
        FrameHeader {
            length: header_block.len() as u32,
            frame_type: TYPE_HEADERS,
            flags,
            stream_id,
        }
        .encode(out);
        out.put_slice(header_block);
        return;
    }

    let (first, mut rest) = header_block.split_at(max_chunk);
    FrameHeader {
        length: first.len() as u32,
        frame_type: TYPE_HEADERS,
        flags: if end_stream { FLAG_END_STREAM } else { 0 },
        stream_id,
    }
    .encode(out);
    out.put_slice(first);

    while !rest.is_empty() {
        let take = rest.len().min(max_chunk);
        let (chunk, next) = rest.split_at(take);
        rest = next;
        FrameHeader {
            length: chunk.len() as u32,
            frame_type: TYPE_CONTINUATION,
            flags: if rest.is_empty() { FLAG_END_HEADERS } else { 0 },
            stream_id,
        }
        .encode(out);
        out.put_slice(chunk);
    }
}

/// Encode one `DATA` frame (already bounded by `max_frame_size` and flow-control).
pub(crate) fn encode_data(stream_id: u32, data: &[u8], end_stream: bool, out: &mut BytesMut) {
    debug_assert!(stream_id > 0 && stream_id <= MAX_STREAM_ID);
    FrameHeader {
        length: data.len() as u32,
        frame_type: TYPE_DATA,
        flags: if end_stream { FLAG_END_STREAM } else { 0 },
        stream_id,
    }
    .encode(out);
    out.put_slice(data);
}

/// Encode a `RST_STREAM` frame.
pub(crate) fn encode_rst_stream(stream_id: u32, reason: Reason, out: &mut BytesMut) {
    debug_assert!(stream_id > 0 && stream_id <= MAX_STREAM_ID);
    FrameHeader {
        length: 4,
        frame_type: TYPE_RST_STREAM,
        flags: 0,
        stream_id,
    }
    .encode(out);
    out.put_u32(reason.code());
}

/// Encode a `PING` or `PING ACK` frame.
pub(crate) fn encode_ping(ack: bool, payload: [u8; 8], out: &mut BytesMut) {
    FrameHeader {
        length: 8,
        frame_type: TYPE_PING,
        flags: if ack { FLAG_ACK } else { 0 },
        stream_id: 0,
    }
    .encode(out);
    out.put_slice(&payload);
}

/// Encode a `WINDOW_UPDATE` frame for connection (`stream_id == 0`) or a stream.
pub(crate) fn encode_window_update(stream_id: u32, increment: u32, out: &mut BytesMut) {
    debug_assert!(increment > 0 && increment <= MAX_STREAM_ID);
    FrameHeader {
        length: 4,
        frame_type: TYPE_WINDOW_UPDATE,
        flags: 0,
        stream_id,
    }
    .encode(out);
    out.put_u32(increment & MAX_STREAM_ID);
}

/// Encode a `GOAWAY` frame.
pub(crate) fn encode_goaway(last_stream_id: u32, reason: Reason, out: &mut BytesMut) {
    FrameHeader {
        length: 8,
        frame_type: TYPE_GOAWAY,
        flags: 0,
        stream_id: 0,
    }
    .encode(out);
    out.put_u32(last_stream_id & MAX_STREAM_ID);
    out.put_u32(reason.code());
}
