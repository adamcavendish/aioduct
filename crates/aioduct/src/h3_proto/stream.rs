//! Pure Sans-IO RFC 9114 §4.1 HTTP/3 client response stream state machine.

use bytes::Bytes;
use http::{HeaderMap, Method, Response, StatusCode};

use crate::message_framing::BodyLengthValidator;

use super::error::{H3ConnectionClose, H3StreamRejection};
use super::frame::{
    FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID,
    FRAME_PUSH_PROMISE, FRAME_SETTINGS, FrameAction, FrameDecoder, FrameItem, is_reserved_h2_frame,
};
use super::headers::{decode_response_headers, decode_response_trailers};

/// Maximum consecutive `1xx` interim responses tolerated before a final
/// response (matches `h2_proto` to bound malicious `1xx` loops).
pub(crate) const MAX_INTERIM_RESPONSES: usize = 16;

/// Maximum consecutive non-productive request-stream frames (0-length `DATA`
/// or unknown/GREASE frames) tolerated without a productive frame before
/// closing with `H3_EXCESSIVE_LOAD` (RFC 9114 §10.5).
pub(crate) const MAX_NON_PRODUCTIVE_STREAM_FRAMES: u32 = 64;

/// Maximum consecutive skipped payload bytes in unknown/GREASE request-stream
/// frames tolerated without a productive frame before closing with
/// `H3_EXCESSIVE_LOAD` (RFC 9114 §10.5).
pub(crate) const MAX_NON_PRODUCTIVE_STREAM_BYTES: u64 = 64 * 1024;

/// Extra wire headroom factor & constant added to `max_field_section_size`
/// before rejecting an oversized `HEADERS` frame at the frame header.
///
/// RFC 7541 Appendix B Huffman codes are at most 30 bits (3.75× expansion per
/// octet), so `4 * max_field_section_size + 64` accepts every valid RFC 9204
/// field section whose uncompressed size is `<= max_field_section_size` while
/// keeping raw pre-decode buffering strictly `O(max_field_section_size)`.
const HEADERS_WIRE_EXPANSION_FACTOR: u64 = 4;
const HEADERS_WIRE_OVERHEAD_CAP: u64 = 64;

/// Decoded HTTP/3 response stream event emitted by [`ResponseStream::decode_next`].
#[derive(Clone, Debug)]
pub(crate) enum ResponseEvent {
    /// Interim `1xx` response head (RFC 9114 §4.1); caller continues polling
    /// for the final response.
    Interim(#[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))] StatusCode),
    /// Final non-`1xx` response head (`2xx`–`5xx`).
    Head(Response<()>),
    /// Non-empty response body chunk (zero-copy `Bytes`).
    Data(Bytes),
    /// Validated trailing `HEADERS` section (RFC 9114 §4.1).
    Trailers(HeaderMap),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MessagePhase {
    AwaitingFinalHeaders { interim_count: usize },
    ReceivingBody { status: StatusCode },
    TunnelActive,
    AwaitingEnd,
    Finished,
}

/// Pure Sans-IO per-stream HTTP/3 response frame decoder and message state
/// machine.
pub(crate) struct ResponseStream {
    method: Method,
    max_field_section_size: u64,
    decoder: FrameDecoder,
    phase: MessagePhase,
    body_length: BodyLengthValidator,
    #[cfg(any(test, feature = "__fuzz"))]
    saw_interim: bool,
    non_productive_frames: u32,
    non_productive_bytes: u64,
}

impl ResponseStream {
    /// Create a new response stream decoder for a request sent with `method`.
    pub(crate) fn new(method: Method, max_field_section_size: u64) -> Self {
        Self {
            method,
            max_field_section_size,
            decoder: FrameDecoder::new(),
            phase: MessagePhase::AwaitingFinalHeaders { interim_count: 0 },
            body_length: BodyLengthValidator::from_expected(None),
            #[cfg(any(test, feature = "__fuzz"))]
            saw_interim: false,
            non_productive_frames: 0,
            non_productive_bytes: 0,
        }
    }

    /// Returns `true` if at least one `1xx` interim response was received on
    /// this stream (RFC 9114 §4.1.1 replay-safety tracking).
    #[cfg(any(test, feature = "__fuzz"))]
    #[inline]
    pub(crate) const fn saw_interim(&self) -> bool {
        self.saw_interim
    }

    /// Returns `true` once final headers have been delivered.
    #[cfg(any(test, feature = "__fuzz"))]
    #[inline]
    pub(crate) const fn has_final_headers(&self) -> bool {
        !matches!(self.phase, MessagePhase::AwaitingFinalHeaders { .. })
    }

    /// Returns `true` once a `2xx` response to `CONNECT` transitioned this
    /// stream into active tunnel mode (RFC 9114 §4.4 / RFC 9220 §3).
    #[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
    #[inline]
    pub(crate) const fn is_tunnel_active(&self) -> bool {
        matches!(self.phase, MessagePhase::TunnelActive)
    }

    /// Remaining declared response body bytes, if known from final headers
    /// (`Some(0)` once trailers or EOF have been reached).
    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    pub(crate) const fn remaining_body_len(&self) -> Option<u64> {
        match self.phase {
            MessagePhase::AwaitingFinalHeaders { .. } | MessagePhase::TunnelActive => None,
            MessagePhase::ReceivingBody { .. } => self.body_length.remaining(),
            MessagePhase::AwaitingEnd | MessagePhase::Finished => Some(0),
        }
    }

    /// Returns `true` when the final response expects zero body bytes
    /// (`HEAD`, `204`, `205`, `304`, `Content-Length: 0`, or already finished).
    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    pub(crate) const fn expects_no_body(&self) -> bool {
        match self.phase {
            MessagePhase::AwaitingFinalHeaders { .. } | MessagePhase::TunnelActive => false,
            MessagePhase::ReceivingBody { .. } => matches!(self.body_length.expected(), Some(0)),
            MessagePhase::AwaitingEnd | MessagePhase::Finished => true,
        }
    }

    /// Returns `true` when RFC 9110 / RFC 9114 forbid both response body and
    /// trailer sections (`HEAD`, `204`, `205`, or `304`).
    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    pub(crate) fn forbids_body_and_trailers(&self) -> bool {
        matches!(
            self.phase,
            MessagePhase::ReceivingBody { status }
                if self.method == Method::HEAD
                    || matches!(
                        status,
                        StatusCode::NO_CONTENT
                            | StatusCode::RESET_CONTENT
                            | StatusCode::NOT_MODIFIED
                    )
        )
    }

    /// Decode the next [`ResponseEvent`] from `input`, consuming bytes from the
    /// front of `input`.
    ///
    /// Returns `Ok(None)` when `input` has been fully consumed and more QUIC
    /// stream bytes are needed (valid 0-length `DATA` frames and unknown/GREASE
    /// extension frames are skipped transparently without returning `None`
    /// prematurely while more bytes remain in `input`).
    pub(crate) fn decode_next(
        &mut self,
        input: &mut Bytes,
    ) -> Result<Option<ResponseEvent>, H3StreamRejection> {
        loop {
            if self.phase == MessagePhase::Finished {
                return Ok(None);
            }
            if input.is_empty() {
                return Ok(None);
            }

            let phase = self.phase;
            let max_headers = self.max_field_section_size;
            let non_productive_frames = &mut self.non_productive_frames;
            let non_productive_bytes = &mut self.non_productive_bytes;
            let Some(item) = self.decoder.decode_next(input, |frame_type, length| {
                classify_request_stream_frame(
                    frame_type,
                    length,
                    phase,
                    max_headers,
                    non_productive_frames,
                    non_productive_bytes,
                )
            })?
            else {
                return Ok(None);
            };

            match item {
                FrameItem::EmptyData => {
                    // RFC 9114 §7.2.1: a 0-length DATA frame is valid and does
                    // not terminate the response body or advance to trailers,
                    // subject to RFC 9114 §10.5 non-productive flood bounds.
                    self.non_productive_frames = self.non_productive_frames.saturating_add(1);
                    if self.non_productive_frames > MAX_NON_PRODUCTIVE_STREAM_FRAMES {
                        return Err(H3ConnectionClose::excessive_load(
                            "peer flooded empty HTTP/3 DATA frames",
                        )
                        .into());
                    }
                    continue;
                }
                FrameItem::Data(chunk) => match self.phase {
                    MessagePhase::ReceivingBody { .. } => {
                        self.non_productive_frames = 0;
                        self.non_productive_bytes = 0;
                        self.body_length
                            .record(chunk.len(), "HTTP/3 response")
                            .map_err(H3StreamRejection::body_framing)?;
                        return Ok(Some(ResponseEvent::Data(chunk)));
                    }
                    MessagePhase::TunnelActive => {
                        self.non_productive_frames = 0;
                        self.non_productive_bytes = 0;
                        return Ok(Some(ResponseEvent::Data(chunk)));
                    }
                    MessagePhase::AwaitingFinalHeaders { .. }
                    | MessagePhase::AwaitingEnd
                    | MessagePhase::Finished => {
                        return Err(H3ConnectionClose::frame_unexpected(
                            "DATA frame received outside HTTP/3 response body phase",
                        )
                        .into());
                    }
                },
                FrameItem::Buffered {
                    frame_type: FRAME_HEADERS,
                    payload,
                } => match self.phase {
                    MessagePhase::AwaitingFinalHeaders { interim_count } => {
                        let decoded = decode_response_headers(
                            &payload,
                            &self.method,
                            self.max_field_section_size,
                        )?;
                        self.non_productive_frames = 0;
                        self.non_productive_bytes = 0;
                        let status = decoded.response.status();
                        if status.is_informational() {
                            #[cfg(any(test, feature = "__fuzz"))]
                            {
                                self.saw_interim = true;
                            }
                            let next_count = interim_count + 1;
                            if next_count > MAX_INTERIM_RESPONSES {
                                return Err(H3StreamRejection::message_error(format!(
                                    "HTTP/3 response exceeded maximum of {MAX_INTERIM_RESPONSES} interim 1xx responses"
                                )));
                            }
                            self.phase = MessagePhase::AwaitingFinalHeaders {
                                interim_count: next_count,
                            };
                            return Ok(Some(ResponseEvent::Interim(status)));
                        }
                        if self.method == Method::CONNECT && status.is_success() {
                            self.body_length = BodyLengthValidator::from_expected(None);
                            self.phase = MessagePhase::TunnelActive;
                        } else {
                            self.body_length =
                                BodyLengthValidator::from_expected(decoded.expected_body_len);
                            self.phase = MessagePhase::ReceivingBody { status };
                        }
                        return Ok(Some(ResponseEvent::Head(decoded.response)));
                    }
                    MessagePhase::ReceivingBody { status } => {
                        // Validate declared Content-Length before accepting trailers.
                        self.body_length
                            .finish("HTTP/3 response")
                            .map_err(H3StreamRejection::body_framing)?;
                        let trailers = decode_response_trailers(
                            &payload,
                            &self.method,
                            status,
                            self.max_field_section_size,
                        )?;
                        self.non_productive_frames = 0;
                        self.non_productive_bytes = 0;
                        self.phase = MessagePhase::AwaitingEnd;
                        return Ok(Some(ResponseEvent::Trailers(trailers)));
                    }
                    MessagePhase::TunnelActive => {
                        return Err(H3ConnectionClose::frame_unexpected(
                            "unexpected HEADERS frame on active HTTP/3 CONNECT tunnel",
                        )
                        .into());
                    }
                    MessagePhase::AwaitingEnd | MessagePhase::Finished => {
                        return Err(H3ConnectionClose::frame_unexpected(
                            "unexpected HEADERS frame after HTTP/3 response trailers",
                        )
                        .into());
                    }
                },
                FrameItem::Buffered { frame_type, .. } => {
                    return Err(H3ConnectionClose::frame_unexpected(format!(
                        "unexpected frame type 0x{frame_type:x} on HTTP/3 request stream"
                    ))
                    .into());
                }
            }
        }
    }

    /// Finalize the response stream on clean QUIC stream FIN (RFC 9114 §§4.1,
    /// 4.1.2, 7.1).
    ///
    /// - Any truncated frame header or payload -> `H3_FRAME_ERROR` (connection error).
    /// - FIN before receiving final response headers -> `H3_MESSAGE_ERROR` (stream error).
    /// - FIN with fewer body bytes than `Content-Length` -> `H3_MESSAGE_ERROR` (stream error).
    pub(crate) fn finish(&mut self) -> Result<(), H3StreamRejection> {
        // Check truncated frame state FIRST so truncated DATA/HEADERS/unknown
        // frames always surface as RFC 9114 §7.1 H3_FRAME_ERROR.
        self.decoder.on_eof()?;
        match self.phase {
            MessagePhase::AwaitingFinalHeaders { .. } => {
                self.phase = MessagePhase::Finished;
                //= references/rfc/rfc9114.txt#section-4.1.2
                //# Malformed requests or responses that are
                //# detected MUST be treated as a stream error of type H3_MESSAGE_ERROR.
                Err(H3StreamRejection::message_error(
                    "HTTP/3 response stream ended before final headers",
                ))
            }
            MessagePhase::ReceivingBody { .. } => {
                self.phase = MessagePhase::Finished;
                self.body_length
                    .finish("HTTP/3 response")
                    .map_err(H3StreamRejection::body_framing)
            }
            MessagePhase::TunnelActive | MessagePhase::AwaitingEnd | MessagePhase::Finished => {
                self.phase = MessagePhase::Finished;
                Ok(())
            }
        }
    }
}

fn classify_request_stream_frame(
    frame_type: u64,
    length: u64,
    phase: MessagePhase,
    max_field_section_size: u64,
    non_productive_frames: &mut u32,
    non_productive_bytes: &mut u64,
) -> Result<FrameAction, H3StreamRejection> {
    if is_reserved_h2_frame(frame_type) {
        return Err(H3ConnectionClose::frame_unexpected(format!(
            "received reserved HTTP/2 frame type 0x{frame_type:x} on request stream"
        ))
        .into());
    }

    match frame_type {
        FRAME_DATA => match phase {
            MessagePhase::ReceivingBody { .. } | MessagePhase::TunnelActive => {
                Ok(FrameAction::StreamData)
            }
            MessagePhase::AwaitingFinalHeaders { .. } => Err(H3ConnectionClose::frame_unexpected(
                "DATA frame received before HTTP/3 response HEADERS",
            )
            .into()),
            MessagePhase::AwaitingEnd | MessagePhase::Finished => {
                //= references/rfc/rfc9114.txt#section-4.1
                //# Receipt of an invalid sequence of frames MUST be treated as a
                //# connection error of type H3_FRAME_UNEXPECTED.  In particular, a DATA
                //# frame before any HEADERS frame, or a HEADERS or DATA frame after the
                //# trailing HEADERS frame, is considered invalid.
                Err(H3ConnectionClose::frame_unexpected(
                    "DATA frame received after HTTP/3 response trailers",
                )
                .into())
            }
        },
        FRAME_HEADERS => match phase {
            MessagePhase::AwaitingFinalHeaders { .. } | MessagePhase::ReceivingBody { .. } => {
                // Bound raw wire buffering strictly by `4 * max_field_section_size + 64`
                // (and platform `usize::MAX`) BEFORE allocating a buffer, covering
                // worst-case RFC 7541 Huffman expansion (30 bits/octet = 3.75×)
                // without false positives while incremental QPACK decoding bounds
                // uncompressed size to `max_field_section_size`.
                let effective_max = max_field_section_size.min(usize::MAX as u64);
                let wire_cap = effective_max
                    .saturating_mul(HEADERS_WIRE_EXPANSION_FACTOR)
                    .saturating_add(HEADERS_WIRE_OVERHEAD_CAP)
                    .min(usize::MAX as u64);
                if length > wire_cap {
                    return Err(H3StreamRejection::HeaderTooLarge {
                        actual_size: length,
                        max_size: effective_max,
                    });
                }
                Ok(FrameAction::Buffer(length as usize))
            }
            MessagePhase::TunnelActive => {
                //= references/rfc/rfc9114.txt#section-4.4
                //# Once the CONNECT method has completed, only DATA frames are permitted
                //# to be sent on the stream.  Extension frames MAY be used if
                //# specifically permitted by the definition of the extension.  Receipt
                //# of any other known frame type MUST be treated as a connection error
                //# of type H3_FRAME_UNEXPECTED.
                Err(H3ConnectionClose::frame_unexpected(
                    "HEADERS frame is not permitted on active HTTP/3 CONNECT tunnel",
                )
                .into())
            }
            MessagePhase::AwaitingEnd | MessagePhase::Finished => {
                Err(H3ConnectionClose::frame_unexpected(
                    "HEADERS frame received after HTTP/3 response trailers",
                )
                .into())
            }
        },
        // RFC 9114 §4.4: once CONNECT has completed (2xx), only DATA (and
        // permitted extension) frames are valid on the stream; any other known
        // HTTP/3 frame type (including PUSH_PROMISE) MUST trigger
        // H3_FRAME_UNEXPECTED.
        FRAME_PUSH_PROMISE if phase == MessagePhase::TunnelActive => {
            Err(H3ConnectionClose::frame_unexpected(
                "PUSH_PROMISE frame is not permitted on active HTTP/3 CONNECT tunnel",
            )
            .into())
        }
        // RFC 9114 §7.1 / §7.2.5: PUSH_PROMISE requires a leading Push ID
        // varint (so a 0-byte payload is H3_FRAME_ERROR); otherwise, since the
        // client never sent MAX_PUSH_ID, any PUSH_PROMISE is H3_ID_ERROR.
        FRAME_PUSH_PROMISE if length == 0 => Err(H3ConnectionClose::frame_error(
            "empty PUSH_PROMISE frame payload missing Push ID",
        )
        .into()),
        FRAME_PUSH_PROMISE => Err(H3ConnectionClose::id_error(
            "received PUSH_PROMISE on request stream without client MAX_PUSH_ID",
        )
        .into()),
        // Control-only frames on a request stream -> H3_FRAME_UNEXPECTED.
        FRAME_SETTINGS | FRAME_GOAWAY | FRAME_CANCEL_PUSH | FRAME_MAX_PUSH_ID => {
            Err(H3ConnectionClose::frame_unexpected(format!(
                "control frame 0x{frame_type:x} is not permitted on HTTP/3 request stream"
            ))
            .into())
        }
        // RFC 9114 §7.2.8 / §9: unknown and GREASE frames MUST be ignored,
        // subject to RFC 9114 §10.5 non-productive frame-count and skipped-byte
        // flood protection.
        _ => {
            *non_productive_frames = non_productive_frames.saturating_add(1);
            *non_productive_bytes = non_productive_bytes.saturating_add(length);
            if *non_productive_frames > MAX_NON_PRODUCTIVE_STREAM_FRAMES
                || *non_productive_bytes > MAX_NON_PRODUCTIVE_STREAM_BYTES
            {
                return Err(H3ConnectionClose::excessive_load(
                    "peer flooded unknown or GREASE HTTP/3 request-stream frames",
                )
                .into());
            }
            Ok(FrameAction::Skip)
        }
    }
}
