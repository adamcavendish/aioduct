//! Pure Sans-IO RFC 8484 DNS-over-HTTP/3 (RFC 9114 + RFC 9204) protocol
//! codec, response stream validator, and peer control/QPACK unidirectional
//! stream state machine.
//!
//! Runtime-free, socket-free, `quinn-proto`-free, and `#![forbid(unsafe_code)]`
//! so every HTTP/3 frame boundary, QPACK static-table encoding/decoding rule,
//! RFC 8484 header/body validation check, `GOAWAY` monotonicity check, and
//! critical-stream invariant is deterministically verifiable under unit tests,
//! fuzzers, and Miri.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};

#[cfg(test)]
use super::doh::MAX_DOH_RESPONSE_BYTES;
use super::doh::{
    DOH_MEDIA_TYPE, DohExchangeReply, DohRequestPhase, append_bounded_dns_chunk,
    finalize_doh_reply, validate_doh_query_packet_len, validate_doh_response_head,
};
use super::{ConnReuse, QUIC_TRANSPORT_NO_ERROR, RetryDisposition, is_retryable_reused_io_kind};
use crate::dns::DnsQuicKind;
#[cfg(test)]
use crate::dns::DnsWireKind;
use crate::dns::config::ValidatedDohEndpoint;
use crate::dns::{DnsError, DnsHttpKind};
use crate::error::http_protocol::format_h3_code;
#[cfg(any(feature = "doh3", test))]
use crate::error::http_protocol::is_recognized_h3_failure_code;
use crate::h3_proto::control::{
    ControlEvent, ControlStreamState, PeerUniStreams, UniStreamDecision, UniStreamHeaderDecoder,
};
use crate::h3_proto::error::{H3ConnectionClose, H3ErrorCode, H3StreamRejection};
use crate::h3_proto::frame::encode_data_header;
use crate::h3_proto::headers::{encode_validated_request_headers, validate_h3_request_head};
use crate::h3_proto::qpack::{DecoderStreamValidator, EncoderStreamValidator};
use crate::h3_proto::settings::LocalSettings;
use crate::h3_proto::stream::{ResponseEvent, ResponseStream};

/// ALPN protocol token identifying HTTP/3 / DNS-over-HTTP/3 (RFC 9114 §3.2).
//= references/rfc/rfc9114.txt#section-3.2
//# During connection establishment, HTTP/3 support is indicated by
//# selecting the ALPN token "h3" in the TLS handshake.
#[cfg(any(feature = "doh3", test))]
pub(crate) const DOH3_ALPN: &[u8] = b"h3";

/// Encode the local client HTTP/3 unidirectional control stream preface
/// (`CONTROL_STREAM_TYPE = 0x00` + `SETTINGS` with 16 KiB
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` and zero QPACK dynamic table).
#[cfg(any(feature = "doh3", test))]
pub(crate) fn encode_doh3_control_preface() -> Bytes {
    LocalSettings::default().encode_control_stream_preface()
}

/// Classify whether a DoH3 connection-level failure on an in-flight stream
/// permits one transparent retry on a fresh QUIC + HTTP/3 connection.
///
/// Unprocessed `GOAWAY` (`stream_id >= last_stream_id`, RFC 9114 §5.2) and
/// `RESET_STREAM(H3_REQUEST_REJECTED = 0x010b)` (RFC 9114 §8.1) are marked
/// [`RetryDisposition::Retryable`] directly at the event site regardless of
/// [`ConnReuse`].
pub(crate) fn classify_doh3_connection_retry(
    error: &DnsError,
    reuse: ConnReuse,
) -> RetryDisposition {
    if reuse != ConnReuse::Reused {
        return RetryDisposition::Terminal;
    }
    match error {
        DnsError::UnexpectedEof => RetryDisposition::Retryable,
        DnsError::Io { kind, .. } if is_retryable_reused_io_kind(*kind) => {
            RetryDisposition::Retryable
        }
        DnsError::Quic { kind, .. } => match kind {
            DnsQuicKind::TimedOut
            | DnsQuicKind::StatelessReset
            | DnsQuicKind::Closed
            | DnsQuicKind::Transport {
                code: QUIC_TRANSPORT_NO_ERROR,
            } => RetryDisposition::Retryable,
            DnsQuicKind::Protocol
            | DnsQuicKind::VersionMismatch
            | DnsQuicKind::StreamReset { .. }
            | DnsQuicKind::StreamStopped { .. }
            | DnsQuicKind::ApplicationClose { .. }
            | DnsQuicKind::Transport { .. } => RetryDisposition::Terminal,
        },
        DnsError::Http { kind, .. } => match kind {
            // Includes graceful peer `CONNECTION_CLOSE(H3_NO_ERROR)`, HTTP
            // transport timeouts, and RFC 9114 §8 unknown/GREASE closes racing
            // a reused DoH3 request.
            DnsHttpKind::TimedOut | DnsHttpKind::Transport => RetryDisposition::Retryable,
            DnsHttpKind::UnexpectedStatus { .. }
            | DnsHttpKind::InvalidContentType
            | DnsHttpKind::UnsupportedContentEncoding
            | DnsHttpKind::InvalidContentLength
            | DnsHttpKind::ResponseTooLarge { .. }
            | DnsHttpKind::EmptyResponseBody
            | DnsHttpKind::RequestBuild
            | DnsHttpKind::GoAway { .. }
            | DnsHttpKind::StreamReset { .. }
            | DnsHttpKind::Canceled
            | DnsHttpKind::Protocol => RetryDisposition::Terminal,
        },
        DnsError::NoNameServers
        | DnsError::TimedOut
        | DnsError::Entropy { .. }
        | DnsError::InvalidServerTarget { .. }
        | DnsError::ForbiddenPlaintextPort { .. }
        | DnsError::Wire(_)
        | DnsError::MalformedResponse(_)
        | DnsError::ResponseMismatch(_)
        | DnsError::ServerRcode { .. }
        | DnsError::TruncatedTcpResponse
        | DnsError::Connect { .. }
        | DnsError::Io { .. }
        | DnsError::Framing(_)
        | DnsError::Tls { .. }
        | DnsError::DnssecValidation(_)
        | DnsError::UnsupportedTransport
        | DnsError::AllServersFailed { .. } => RetryDisposition::Terminal,
    }
}

/// RFC 9114 §8.1 `H3_REQUEST_REJECTED` raw application error code (`0x010b`)
/// exposed solely for fuzz targets.
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub const FUZZ_H3_REQUEST_REJECTED_CODE: u64 = H3ErrorCode::H3_REQUEST_REJECTED.value();

/// Classify whether a peer QUIC `RESET_STREAM` on a DoH3 request stream
/// permits one transparent retry on a fresh or existing HTTP/3 connection
/// (RFC 9114 §§4.1.1, 8.1).
///
/// `H3_REQUEST_REJECTED` (`0x010b`) received before any response headers
/// guarantees the server performed no application processing, so one retry is
/// safe regardless of [`ConnReuse`]; all other stream resets remain terminal.
pub fn classify_doh3_stream_reset_retry(raw_code: u64, phase: DohRequestPhase) -> RetryDisposition {
    //= references/rfc/rfc9114.txt#section-4.1.1
    //# When the server cancels a request without performing any application
    //# processing, the request is considered "rejected".  The server SHOULD
    //# abort its response stream with the error code H3_REQUEST_REJECTED.
    //# In this context, "processed" means that some data from the stream was
    //# passed to some higher layer of software that might have taken some
    //# action as a result.  The client can treat requests rejected by the
    //# server as though they had never been sent at all, thereby allowing
    //# them to be retried later.
    if raw_code == H3ErrorCode::H3_REQUEST_REJECTED.value()
        && phase == DohRequestPhase::BeforeHeaders
    {
        RetryDisposition::Retryable
    } else {
        RetryDisposition::Terminal
    }
}

/// Convert a connection-fatal [`H3ConnectionClose`] into a structured
/// [`DnsError::Http`].
pub(crate) fn map_h3_connection_close_to_dns_error(close: &H3ConnectionClose) -> DnsError {
    DnsError::Http {
        kind: DnsHttpKind::Protocol,
        message: format!(
            "DoH3 HTTP/3 connection error {}: {}",
            format_h3_code(close.code.value()),
            close.reason
        ),
    }
}

/// Construct a structured [`DnsError::Http`] for a peer QUIC `RESET_STREAM`
/// carrying HTTP/3 application error code `code` (RFC 9114 §8.1).
#[cfg(any(feature = "doh3", test))]
pub(crate) fn h3_stream_reset_error(code: u64) -> DnsError {
    DnsError::Http {
        kind: DnsHttpKind::StreamReset { reason: Some(code) },
        message: format!(
            "DoH3 server reset request stream with {} (RFC 9114 §8.1)",
            format_h3_code(code)
        ),
    }
}

/// Construct a structured [`DnsError::Http`] for a peer HTTP/3 `GOAWAY` frame
/// rejecting a request stream (`stream_id >= last_stream_id`, RFC 9114 §5.2).
#[cfg(any(feature = "doh3", test))]
pub(crate) fn h3_goaway_error(last_stream_id: u64) -> DnsError {
    DnsError::Http {
        kind: DnsHttpKind::GoAway { reason: None },
        message: format!("DoH3 server sent HTTP/3 GOAWAY (last_stream_id {last_stream_id})"),
    }
}

/// Reclassify a QUIC connection error emitted by `dns::driver::quic` for a
/// DoH3 session:
/// - QUIC application closes (`ApplicationClose { code }`) carry HTTP/3
///   application error codes: `H3_NO_ERROR` and unknown/GREASE codes
///   (`!is_recognized_h3_failure_code(code)`, RFC 9114 §§8, 8.1) map to
///   `DnsHttpKind::Transport`; recognized HTTP/3 failure codes map to
///   `DnsHttpKind::Protocol`.
/// - QUIC transport errors (`TimedOut`, `StatelessReset`, `VersionMismatch`,
///   `Transport { code }`, `Closed`), TLS errors (`DnsError::Tls`), and I/O
///   errors pass through unchanged.
#[cfg(any(feature = "doh3", test))]
pub(crate) fn map_doh3_quic_error(err: DnsError) -> DnsError {
    let DnsError::Quic {
        kind: DnsQuicKind::ApplicationClose { code },
        message,
    } = err
    else {
        return err;
    };
    let kind = if !is_recognized_h3_failure_code(code) {
        DnsHttpKind::Transport
    } else {
        DnsHttpKind::Protocol
    };
    DnsError::Http {
        kind,
        message: format!(
            "DoH3 server closed connection with {}: {message}",
            format_h3_code(code)
        ),
    }
}

/// Validate and encode an outbound RFC 8484 DNS-over-HTTP/3 `POST` request
/// (`HEADERS` frame + `DATA` frame) as a single contiguous wire buffer
/// (RFC 8484 §§4.1, 5.4, 6, 8.2; RFC 9114 §§4.1, 4.2.2, 4.3.1).
///
/// Enforces:
/// - DNS wire query length `<= 65_535` octets (`MAX_DOH_RESPONSE_BYTES`).
/// - `:method = POST`, `:scheme = https`, `:authority` and `:path` from
///   `endpoint.http2_uri`, `content-type: application/dns-message`,
///   `accept: application/dns-message`, `content-length: <len>`, and zero
///   cookies or tracking headers (RFC 8484 §8.2).
/// - Peer `SETTINGS_MAX_FIELD_SECTION_SIZE` check before opening a QUIC
///   request stream (RFC 9114 §4.2.2).
pub(crate) fn encode_doh3_request(
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    peer_max_field_section_size: Option<u64>,
) -> Result<Bytes, DnsError> {
    validate_doh_query_packet_len(packet)?;

    //= references/rfc/rfc8484.txt#section-4.1
    //# When using the POST method, the DNS query is included as the message
    //# body of the HTTP request, and the Content-Type request header field
    //# indicates the media type of the message.
    //= references/rfc/rfc8484.txt#section-4.1
    //# The DoH client SHOULD include an HTTP Accept request header field to
    //# indicate what type of content can be understood in response.
    //= references/rfc/rfc8484.txt#section-6
    //# When using the POST method, the data payload for this media type MUST
    //# NOT be encoded and is used directly as the HTTP message body.
    let mut headers = HeaderMap::with_capacity(3);
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(DOH_MEDIA_TYPE),
    );
    headers.insert(
        http::header::ACCEPT,
        HeaderValue::from_static(DOH_MEDIA_TYPE),
    );
    headers.insert(
        http::header::CONTENT_LENGTH,
        HeaderValue::from(packet.len()),
    );

    let exact_len = packet.len() as u64;
    let _ = validate_h3_request_head(
        &Method::POST,
        &endpoint.http2_uri,
        &headers,
        None,
        Some(exact_len),
    )
    .map_err(|err| DnsError::Http {
        kind: DnsHttpKind::RequestBuild,
        message: format!("failed to validate DoH3 request head: {err}"),
    })?;

    let headers_frame = encode_validated_request_headers(
        &Method::POST,
        &endpoint.http2_uri,
        &headers,
        None,
        peer_max_field_section_size,
    )
    .map_err(|err| DnsError::Http {
        kind: DnsHttpKind::RequestBuild,
        message: format!("failed to encode DoH3 request headers: {err}"),
    })?;

    if packet.is_empty() {
        return Ok(headers_frame);
    }

    let Some((data_hdr, data_hdr_len)) = encode_data_header(exact_len) else {
        return Err(DnsError::Http {
            kind: DnsHttpKind::RequestBuild,
            message: "DoH3 DATA frame length exceeds QUIC varint limit".to_owned(),
        });
    };

    let mut out = Vec::with_capacity(headers_frame.len() + data_hdr_len + packet.len());
    out.extend_from_slice(&headers_frame);
    out.extend_from_slice(&data_hdr[..data_hdr_len]);
    out.extend_from_slice(packet);
    Ok(Bytes::from(out))
}

/// Rejection classification emitted by [`Doh3ResponseDecoder`], distinguishing
/// stream-local rejections from connection-fatal HTTP/3 protocol errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Doh3StreamRejection {
    /// Stream-local rejection: the driver stops reading this stream with
    /// `stop_code` (and resets any unfinished request send half with
    /// `H3_REQUEST_CANCELLED`) while keeping the pooled QUIC connection open.
    Stream {
        stop_code: H3ErrorCode,
        error: DnsError,
    },
    /// Connection-fatal HTTP/3 protocol violation: the driver MUST close the
    /// QUIC connection with `CONNECTION_CLOSE(close.code, close.reason)`.
    Connection {
        close: H3ConnectionClose,
        error: DnsError,
    },
}

fn map_stream_rejection(rejection: H3StreamRejection) -> Doh3StreamRejection {
    match rejection {
        H3StreamRejection::Connection(close) => {
            let error = map_h3_connection_close_to_dns_error(&close);
            Doh3StreamRejection::Connection { close, error }
        }
        H3StreamRejection::Stream { code, reason } => Doh3StreamRejection::Stream {
            stop_code: code,
            error: DnsError::Http {
                kind: DnsHttpKind::Protocol,
                message: format!(
                    "DoH3 HTTP/3 stream error {}: {reason}",
                    format_h3_code(code.value())
                ),
            },
        },
        H3StreamRejection::BodyFraming(message) => Doh3StreamRejection::Stream {
            stop_code: H3ErrorCode::H3_MESSAGE_ERROR,
            error: DnsError::Http {
                kind: DnsHttpKind::InvalidContentLength,
                message,
            },
        },
        H3StreamRejection::HeaderTooLarge {
            actual_size,
            max_size,
        } => Doh3StreamRejection::Stream {
            stop_code: H3ErrorCode::H3_REQUEST_CANCELLED,
            error: DnsError::Http {
                kind: DnsHttpKind::Protocol,
                message: format!(
                    "DoH3 response header section size {actual_size} exceeds maximum {max_size}"
                ),
            },
        },
    }
}

/// Pure Sans-IO incremental decoder for one RFC 8484 DNS-over-HTTP/3 response
/// stream (RFC 9114 §4.1 + RFC 8484 §§4.2, 5.1, 5.4, 6, 8.2).
pub(crate) struct Doh3ResponseDecoder {
    stream: ResponseStream,
    #[cfg(any(
        all(
            feature = "doh3",
            any(feature = "tokio", feature = "smol", feature = "compio")
        ),
        feature = "__fuzz",
        test
    ))]
    received_response_head: bool,
    age_secs: Option<u32>,
    wire: Vec<u8>,
}

impl Doh3ResponseDecoder {
    /// Create a fresh response decoder enforcing the local default
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` (16 KiB) and RFC 8484's 65,535-byte
    /// DNS message ceiling.
    pub(crate) fn new() -> Self {
        Self {
            stream: ResponseStream::new(
                Method::POST,
                LocalSettings::default().max_field_section_size,
            ),
            #[cfg(any(
                all(
                    feature = "doh3",
                    any(feature = "tokio", feature = "smol", feature = "compio")
                ),
                feature = "__fuzz",
                test
            ))]
            received_response_head: false,
            age_secs: None,
            wire: Vec::new(),
        }
    }

    /// Return `true` once any interim (`1xx`) or final response header section
    /// has been decoded from the server (RFC 9114 §4.1.1: proves partial or
    /// complete server processing so automatic stream retries are forbidden).
    #[cfg(any(
        all(
            feature = "doh3",
            any(feature = "tokio", feature = "smol", feature = "compio")
        ),
        feature = "__fuzz",
        test
    ))]
    pub(crate) const fn received_response_head(&self) -> bool {
        self.received_response_head
    }

    /// Feed ordered bytes received from the QUIC response stream.
    pub(crate) fn push(&mut self, mut chunk: Bytes) -> Result<(), Doh3StreamRejection> {
        while let Some(event) = self
            .stream
            .decode_next(&mut chunk)
            .map_err(map_stream_rejection)?
        {
            match event {
                ResponseEvent::Interim(_status) => {
                    // RFC 9114 §4.1: ignore 1xx informational responses and
                    // keep reading until final response headers arrive, while
                    // recording that the server has started processing.
                    #[cfg(any(
                        all(
                            feature = "doh3",
                            any(feature = "tokio", feature = "smol", feature = "compio")
                        ),
                        feature = "__fuzz",
                        test
                    ))]
                    {
                        self.received_response_head = true;
                    }
                }
                ResponseEvent::Head(resp) => {
                    #[cfg(any(
                        all(
                            feature = "doh3",
                            any(feature = "tokio", feature = "smol", feature = "compio")
                        ),
                        feature = "__fuzz",
                        test
                    ))]
                    {
                        self.received_response_head = true;
                    }
                    let age_secs = validate_doh_response_head(resp.status(), resp.headers())
                        .map_err(|error| Doh3StreamRejection::Stream {
                            stop_code: H3ErrorCode::H3_REQUEST_CANCELLED,
                            error,
                        })?;
                    self.age_secs = Some(age_secs);
                }
                ResponseEvent::Data(data) => {
                    append_bounded_dns_chunk(&mut self.wire, &data).map_err(|error| {
                        Doh3StreamRejection::Stream {
                            stop_code: H3ErrorCode::H3_REQUEST_CANCELLED,
                            error,
                        }
                    })?;
                }
                ResponseEvent::Trailers(_trailers) => {
                    // Validated by `ResponseStream`; RFC 8484 carries no DNS
                    // semantics in HTTP trailers.
                }
            }
        }
        Ok(())
    }

    /// Finalize the response stream on clean QUIC `STREAM FIN`.
    pub(crate) fn finish(mut self) -> Result<DohExchangeReply, Doh3StreamRejection> {
        self.stream.finish().map_err(map_stream_rejection)?;
        let Some(age_secs) = self.age_secs else {
            return Err(Doh3StreamRejection::Stream {
                stop_code: H3ErrorCode::H3_MESSAGE_ERROR,
                error: DnsError::Http {
                    kind: DnsHttpKind::Protocol,
                    message: "DoH3 response stream ended without final HTTP headers".to_owned(),
                },
            });
        };
        finalize_doh_reply(self.wire, age_secs).map_err(|error| Doh3StreamRejection::Stream {
            stop_code: H3ErrorCode::H3_NO_ERROR,
            error,
        })
    }
}

/// Action required by the QUIC driver after feeding bytes or EOF/reset from a
/// peer-initiated unidirectional HTTP/3 stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Doh3UniStreamEffect {
    /// Whether the QUIC driver should send
    /// `STOP_SENDING(H3_STREAM_CREATION_ERROR)` on this unknown/GREASE
    /// unidirectional stream (RFC 9114 §6.2).
    pub(crate) stop_ignored_stream: bool,
    /// Validated `GOAWAY(last_stream_id)` frames observed on the peer's
    /// control stream during this feed.
    pub(crate) goaway_last_stream_id: Option<u64>,
}

enum PeerUniStreamState {
    ReadingHeader(UniStreamHeaderDecoder),
    Control,
    QpackEncoder,
    QpackDecoder,
}

/// Pure Sans-IO tracker for all peer-initiated unidirectional streams on one
/// DoH3 connection (`Control`, `QpackEncoder`, `QpackDecoder`, `Push`
/// rejection, and bounded unknown/GREASE ignoring).
pub(crate) struct Doh3ConnectionState {
    uni_registry: PeerUniStreams,
    uni_streams: BTreeMap<u64, PeerUniStreamState>,
    control: ControlStreamState,
    qpack_encoder: EncoderStreamValidator,
    qpack_decoder: DecoderStreamValidator,
    opened_request_streams: u64,
    control_events_scratch: Vec<ControlEvent>,
}

impl Default for Doh3ConnectionState {
    fn default() -> Self {
        Self::new()
    }
}

impl Doh3ConnectionState {
    pub(crate) fn new() -> Self {
        Self {
            uni_registry: PeerUniStreams::default(),
            uni_streams: BTreeMap::new(),
            control: ControlStreamState::new(),
            qpack_encoder: EncoderStreamValidator::default(),
            qpack_decoder: DecoderStreamValidator::default(),
            opened_request_streams: 0,
            control_events_scratch: Vec::new(),
        }
    }

    /// Record one client-initiated bidirectional request stream opened on this
    /// connection (used to bound QPACK decoder `Stream Cancellation` floods).
    pub(crate) fn record_opened_request_stream(&mut self) {
        self.opened_request_streams = self.opened_request_streams.saturating_add(1);
    }

    /// Return the peer's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE`, if any.
    #[cfg(any(feature = "doh3", test))]
    pub(crate) fn peer_max_field_section_size(&self) -> Option<u64> {
        self.control
            .peer_settings()
            .and_then(|s| s.max_field_section_size)
    }

    /// Return the lowest validated `GOAWAY` client bidirectional stream ID
    /// received so far, if any.
    #[cfg(any(feature = "doh3", test))]
    pub(crate) fn goaway_id(&self) -> Option<u64> {
        self.control.goaway_id()
    }

    /// Register a newly accepted peer-initiated unidirectional QUIC stream ID.
    pub(crate) fn on_peer_uni_opened(&mut self, stream_id: u64) {
        self.uni_streams
            .entry(stream_id)
            .or_insert_with(|| PeerUniStreamState::ReadingHeader(UniStreamHeaderDecoder::new()));
    }

    /// Returns `true` if `stream_id` is currently tracked as a peer-initiated
    /// unidirectional stream.
    #[cfg(any(feature = "doh3", test))]
    pub(crate) fn is_tracked_peer_uni(&self, stream_id: u64) -> bool {
        self.uni_streams.contains_key(&stream_id)
    }

    /// Populate `out` with all currently tracked peer-initiated unidirectional
    /// stream IDs (bounded to at most 3 critical streams plus pending headers)
    /// without per-poll heap allocation so drivers can drain buffered
    /// control/QPACK frames before classifying request resets or closes
    /// (RFC 9114 §§5.2, 6).
    #[cfg(any(feature = "doh3", test))]
    pub(crate) fn copy_tracked_peer_uni_ids(&self, out: &mut Vec<u64>) {
        out.clear();
        out.extend(self.uni_streams.keys().copied());
    }

    /// Feed ordered bytes received on peer unidirectional stream `stream_id`.
    pub(crate) fn on_peer_uni_bytes(
        &mut self,
        stream_id: u64,
        mut chunk: Bytes,
    ) -> Result<Doh3UniStreamEffect, H3ConnectionClose> {
        let mut effect = Doh3UniStreamEffect::default();
        if chunk.is_empty() {
            return Ok(effect);
        }

        let Some(state) = self.uni_streams.get_mut(&stream_id) else {
            return Ok(effect);
        };

        if let PeerUniStreamState::ReadingHeader(hdr) = state {
            let Some(kind) = hdr.decode(&mut chunk) else {
                return Ok(effect);
            };
            match self.uni_registry.accept(kind)? {
                UniStreamDecision::Control => *state = PeerUniStreamState::Control,
                UniStreamDecision::QpackEncoder => *state = PeerUniStreamState::QpackEncoder,
                UniStreamDecision::QpackDecoder => *state = PeerUniStreamState::QpackDecoder,
                UniStreamDecision::Ignore => {
                    self.uni_streams.remove(&stream_id);
                    effect.stop_ignored_stream = true;
                    return Ok(effect);
                }
            }
        }

        if chunk.is_empty() {
            return Ok(effect);
        }

        match self.uni_streams.get(&stream_id) {
            Some(PeerUniStreamState::Control) => {
                self.control_events_scratch.clear();
                self.control.feed(chunk, &mut self.control_events_scratch)?;
                for ev in self.control_events_scratch.drain(..) {
                    if let ControlEvent::GoAway { last_stream_id } = ev {
                        effect.goaway_last_stream_id = Some(last_stream_id);
                    }
                }
            }
            Some(PeerUniStreamState::QpackEncoder) => {
                self.qpack_encoder.feed(&chunk)?;
            }
            Some(PeerUniStreamState::QpackDecoder) => {
                self.qpack_decoder
                    .feed_with_opened_streams(&chunk, self.opened_request_streams)?;
            }
            Some(PeerUniStreamState::ReadingHeader(_)) | None => {}
        }

        Ok(effect)
    }

    /// Handle QUIC `STREAM FIN` or `RESET_STREAM` on peer unidirectional
    /// stream `stream_id`.
    ///
    /// - Closing/resetting any critical stream (`Control`, `QpackEncoder`,
    ///   `QpackDecoder`) returns `H3_CLOSED_CRITICAL_STREAM` (RFC 9114 §6.2.1;
    ///   RFC 9204 §4.2).
    /// - Closing/resetting before the stream type header completes is tolerated
    ///   up to `MAX_IGNORED_UNI_STREAMS`, then returns `H3_EXCESSIVE_LOAD`
    ///   (RFC 9114 §§6.2, 10.5).
    pub(crate) fn on_peer_uni_eof_or_reset(
        &mut self,
        stream_id: u64,
    ) -> Result<(), H3ConnectionClose> {
        let Some(state) = self.uni_streams.remove(&stream_id) else {
            return Ok(());
        };
        match state {
            PeerUniStreamState::ReadingHeader(_) => self.uni_registry.record_aborted_before_type(),
            PeerUniStreamState::Control => Err(self.control.on_eof()),
            PeerUniStreamState::QpackEncoder => Err(self.qpack_encoder.on_eof()),
            PeerUniStreamState::QpackDecoder => Err(self.qpack_decoder.on_eof()),
        }
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use bytes::Bytes;

    use super::super::doh::DohExchangeReply;
    use super::{
        Doh3ConnectionState, Doh3ResponseDecoder, Doh3StreamRejection, encode_doh3_request,
    };
    use crate::dns::config::parse_doh_endpoint_url;

    /// Fuzz RFC 8484 DoH3 request encoding, chunk-invariant HTTP/3 response
    /// decoding, and peer unidirectional control/QPACK stream state transitions
    /// without panics or unbounded allocations.
    pub fn check_doh3_proto(data: &[u8]) -> Result<bool, String> {
        let endpoint = parse_doh_endpoint_url("https://dns.fuzz.test/dns-query")
            .map_err(|err| format!("static fuzz endpoint failed: {err}"))?;

        // 1. Exercise request encoding under full and constrained peer settings.
        let _ = encode_doh3_request(&endpoint, data, None);
        let _ = encode_doh3_request(&endpoint, data, Some(256));

        // 2. Compare whole-buffer vs 1-byte/variable-chunk response decoding
        //    for strict chunk invariance (including `received_response_head`).
        let (whole, whole_head) = decode_all_chunks(data, data.len().max(1));
        let split_size = data.first().map_or(1, |&b| (usize::from(b) % 7) + 1);
        let (chunked, chunked_head) = decode_all_chunks(data, split_size);
        let whole_ok = whole.as_ref().ok().map(|r| (&r.packet, r.age_secs));
        let chunked_ok = chunked.as_ref().ok().map(|r| (&r.packet, r.age_secs));
        if whole_ok != chunked_ok || whole_head != chunked_head {
            return Err("DoH3 response decoder violated chunk invariance".to_owned());
        }
        if whole.is_ok() && !whole_head {
            return Err(
                "DoH3 response succeeded without marking received_response_head".to_owned(),
            );
        }
        if let (Err(w), Err(c)) = (&whole, &chunked) {
            let same_class = matches!(
                (w, c),
                (
                    Doh3StreamRejection::Connection { .. },
                    Doh3StreamRejection::Connection { .. }
                ) | (
                    Doh3StreamRejection::Stream { .. },
                    Doh3StreamRejection::Stream { .. }
                )
            );
            if !same_class {
                return Err("DoH3 response failure class varied across chunk splits".to_owned());
            }
        }

        // 3. Drive peer unidirectional stream state machine with arbitrary
        //    stream IDs, byte slices, and early FIN/reset transitions.
        let mut conn = Doh3ConnectionState::new();
        conn.record_opened_request_stream();
        let mut cursor = data;
        let mut stream_idx = 0u64;
        while !cursor.is_empty() && stream_idx < 16 {
            let op = cursor[0];
            cursor = &cursor[1..];
            let sid = 3 + (u64::from(op & 0x07) * 4);
            let len = usize::from((op >> 3) & 0x0f).min(cursor.len());
            let (slice, rest) = cursor.split_at(len);
            cursor = rest;
            conn.on_peer_uni_opened(sid);
            if (op & 0x80) != 0 {
                let _ = conn.on_peer_uni_eof_or_reset(sid);
            } else if conn
                .on_peer_uni_bytes(sid, Bytes::copy_from_slice(slice))
                .is_err()
            {
                break;
            }
            stream_idx += 1;
        }
        Ok(whole_head)
    }

    fn decode_all_chunks(
        data: &[u8],
        chunk_size: usize,
    ) -> (Result<DohExchangeReply, Doh3StreamRejection>, bool) {
        let mut decoder = Doh3ResponseDecoder::new();
        for piece in data.chunks(chunk_size.max(1)) {
            if let Err(err) = decoder.push(Bytes::copy_from_slice(piece)) {
                return (Err(err), decoder.received_response_head());
            }
        }
        let received_head = decoder.received_response_head();
        (decoder.finish(), received_head)
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http::StatusCode;

    use super::*;
    use crate::dns::config::parse_doh_endpoint_url;
    use crate::h3_proto::control::{MAX_IGNORED_UNI_STREAMS, MAX_NON_PRODUCTIVE_CONTROL_FRAMES};
    use crate::h3_proto::frame::{
        CONTROL_STREAM_TYPE, FRAME_DATA, FRAME_HEADERS, FRAME_SETTINGS, PUSH_STREAM_TYPE,
        QPACK_DECODER_STREAM_TYPE, QPACK_ENCODER_STREAM_TYPE, encode_goaway_frame,
        encode_headers_frame,
    };
    use crate::h3_proto::qpack::{Indexing, encode_empty_prefix, encode_field_line};
    use crate::h3_proto::varint;

    fn encode_response_headers_frame(status: StatusCode, headers: &[(&str, &str)]) -> Bytes {
        let mut qpack = Vec::new();
        encode_empty_prefix(&mut qpack);
        encode_field_line(
            &mut qpack,
            b":status",
            status.as_str().as_bytes(),
            Indexing::Default,
        );
        for (name, value) in headers {
            encode_field_line(
                &mut qpack,
                name.as_bytes(),
                value.as_bytes(),
                Indexing::Default,
            );
        }
        encode_headers_frame(&qpack).unwrap()
    }

    fn encode_data_frame(body: &[u8]) -> Vec<u8> {
        let (hdr, hdr_len) = encode_data_header(body.len() as u64).unwrap();
        let mut out = Vec::with_capacity(hdr_len + body.len());
        out.extend_from_slice(&hdr[..hdr_len]);
        out.extend_from_slice(body);
        out
    }

    fn encode_raw_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = varint::encode_vec(frame_type, &mut out);
        let _ = varint::encode_vec(payload.len() as u64, &mut out);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn encode_doh3_request_produces_valid_rfc8484_post_frames_and_enforces_limits() {
        let ep = parse_doh_endpoint_url("https://dns.example.test:8443/dns-query?k=v").unwrap();
        let dns_query = vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let encoded = encode_doh3_request(&ep, &dns_query, Some(4096)).unwrap();

        // First frame must be HEADERS (0x01), followed by DATA (0x00) carrying exact DNS wire bytes.
        assert_eq!(encoded[0], FRAME_HEADERS as u8);
        let (hdr_len, hdr_len_width) = varint::decode(&encoded[1..]).unwrap();
        let data_offset = 1 + hdr_len_width + (hdr_len as usize);
        assert_eq!(encoded[data_offset], FRAME_DATA as u8);
        let (data_len, data_len_width) = varint::decode(&encoded[data_offset + 1..]).unwrap();
        assert_eq!(data_len as usize, dns_query.len());
        assert_eq!(
            &encoded[data_offset + 1 + data_len_width..],
            dns_query.as_slice()
        );

        // Verify peer SETTINGS_MAX_FIELD_SECTION_SIZE rejects oversized header sections pre-stream.
        let err = encode_doh3_request(&ep, &dns_query, Some(32)).unwrap_err();
        assert_eq!(err.http_kind(), Some(DnsHttpKind::RequestBuild));

        // Verify >65535-byte query fails with Wire(MessageTooLarge).
        let huge = vec![0u8; MAX_DOH_RESPONSE_BYTES + 1];
        let err = encode_doh3_request(&ep, &huge, None).unwrap_err();
        assert!(matches!(
            err,
            DnsError::Wire(DnsWireKind::MessageTooLarge { .. })
        ));
    }

    #[test]
    fn doh3_response_decoder_handles_interim_data_trailers_age_set_cookie_and_chunk_splits() {
        let mut wire = Vec::new();
        // 103 Early Hints interim response
        wire.extend_from_slice(&encode_response_headers_frame(
            StatusCode::EARLY_HINTS,
            &[("link", "</dns-query>; rel=preload")],
        ));
        // Final 200 OK with Age, mixed-case Content-Type, Set-Cookie (ignored), and Content-Length.
        let dns_body = vec![0x00, 0x00, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0xab, 0xcd];
        let cl = dns_body.len().to_string();
        wire.extend_from_slice(&encode_response_headers_frame(
            StatusCode::OK,
            &[
                ("content-type", "Application/DNS-Message; charset=binary"),
                ("content-length", &cl),
                ("age", "42"),
                ("set-cookie", "track=1; Path=/"),
            ],
        ));
        // Unknown GREASE frame + empty DATA frame + split DATA frames + trailing HEADERS.
        wire.extend_from_slice(&encode_raw_frame(0x21, b"grease"));
        wire.extend_from_slice(&encode_data_frame(&[]));
        wire.extend_from_slice(&encode_data_frame(&dns_body[..5]));
        wire.extend_from_slice(&encode_data_frame(&dns_body[5..]));
        let mut trailer_qpack = Vec::new();
        encode_empty_prefix(&mut trailer_qpack);
        encode_field_line(&mut trailer_qpack, b"x-dns-trace", b"ok", Indexing::Default);
        wire.extend_from_slice(&encode_headers_frame(&trailer_qpack).unwrap());

        // 1xx interim alone flips `received_response_head()` to true immediately.
        let mut interim_only = Doh3ResponseDecoder::new();
        assert!(!interim_only.received_response_head());
        interim_only
            .push(encode_response_headers_frame(StatusCode::EARLY_HINTS, &[]))
            .unwrap();
        assert!(interim_only.received_response_head());

        for chunk_size in [1, 2, 3, 7, 19, wire.len()] {
            let mut dec = Doh3ResponseDecoder::new();
            assert!(!dec.received_response_head());
            for chunk in wire.chunks(chunk_size) {
                dec.push(Bytes::copy_from_slice(chunk)).unwrap();
            }
            assert!(dec.received_response_head());
            let reply = dec.finish().unwrap();
            assert_eq!(reply.packet, dns_body);
            assert_eq!(reply.age_secs, 42);
        }
    }

    #[test]
    fn doh3_response_decoder_rejects_semantic_framing_and_protocol_violations() {
        // Non-200 status -> stream error UnexpectedStatus
        let bad_status = encode_response_headers_frame(
            StatusCode::SERVICE_UNAVAILABLE,
            &[("content-type", DOH_MEDIA_TYPE)],
        );
        let mut dec = Doh3ResponseDecoder::new();
        match dec.push(bad_status).unwrap_err() {
            Doh3StreamRejection::Stream { stop_code, error } => {
                assert_eq!(stop_code, H3ErrorCode::H3_REQUEST_CANCELLED);
                assert_eq!(error.http_status(), Some(503));
            }
            other => panic!("expected stream error, got {other:?}"),
        }

        // Wrong Content-Type -> stream error InvalidContentType
        let bad_ct =
            encode_response_headers_frame(StatusCode::OK, &[("content-type", "application/json")]);
        let mut dec = Doh3ResponseDecoder::new();
        match dec.push(bad_ct).unwrap_err() {
            Doh3StreamRejection::Stream { error, .. } => {
                assert_eq!(error.http_kind(), Some(DnsHttpKind::InvalidContentType));
            }
            other => panic!("expected stream error, got {other:?}"),
        }

        // Unsupported Content-Encoding -> stream error UnsupportedContentEncoding
        let bad_ce = encode_response_headers_frame(
            StatusCode::OK,
            &[
                ("content-type", DOH_MEDIA_TYPE),
                ("content-encoding", "gzip"),
            ],
        );
        let mut dec = Doh3ResponseDecoder::new();
        match dec.push(bad_ce).unwrap_err() {
            Doh3StreamRejection::Stream { error, .. } => {
                assert_eq!(
                    error.http_kind(),
                    Some(DnsHttpKind::UnsupportedContentEncoding)
                );
            }
            other => panic!("expected stream error, got {other:?}"),
        }

        // Body exceeding 65,535 bytes -> stream error ResponseTooLarge
        let ok_hdr =
            encode_response_headers_frame(StatusCode::OK, &[("content-type", DOH_MEDIA_TYPE)]);
        let mut dec = Doh3ResponseDecoder::new();
        dec.push(ok_hdr).unwrap();
        let big = vec![0xaa; MAX_DOH_RESPONSE_BYTES + 1];
        match dec.push(Bytes::from(encode_data_frame(&big))).unwrap_err() {
            Doh3StreamRejection::Stream { stop_code, error } => {
                assert_eq!(stop_code, H3ErrorCode::H3_REQUEST_CANCELLED);
                assert_eq!(
                    error.http_kind(),
                    Some(DnsHttpKind::ResponseTooLarge {
                        max: MAX_DOH_RESPONSE_BYTES
                    })
                );
            }
            other => panic!("expected ResponseTooLarge stream error, got {other:?}"),
        }

        // Empty response body -> stream error EmptyResponseBody
        let ok_hdr =
            encode_response_headers_frame(StatusCode::OK, &[("content-type", DOH_MEDIA_TYPE)]);
        let mut dec = Doh3ResponseDecoder::new();
        dec.push(ok_hdr).unwrap();
        match dec.finish().unwrap_err() {
            Doh3StreamRejection::Stream { error, .. } => {
                assert_eq!(error.http_kind(), Some(DnsHttpKind::EmptyResponseBody));
            }
            other => panic!("expected EmptyResponseBody, got {other:?}"),
        }

        // Truncated DATA frame at EOF -> connection-fatal H3_FRAME_ERROR
        let ok_hdr =
            encode_response_headers_frame(StatusCode::OK, &[("content-type", DOH_MEDIA_TYPE)]);
        let mut dec = Doh3ResponseDecoder::new();
        dec.push(ok_hdr).unwrap();
        dec.push(Bytes::from_static(&[FRAME_DATA as u8, 10, 1, 2]))
            .unwrap();
        match dec.finish().unwrap_err() {
            Doh3StreamRejection::Connection { close, error } => {
                assert_eq!(close.code, H3ErrorCode::H3_FRAME_ERROR);
                assert_eq!(error.http_kind(), Some(DnsHttpKind::Protocol));
            }
            other => panic!("expected H3_FRAME_ERROR connection close, got {other:?}"),
        }

        // EOF before any headers -> stream-local H3_MESSAGE_ERROR
        let dec = Doh3ResponseDecoder::new();
        match dec.finish().unwrap_err() {
            Doh3StreamRejection::Stream { stop_code, error } => {
                assert_eq!(stop_code, H3ErrorCode::H3_MESSAGE_ERROR);
                assert_eq!(error.http_kind(), Some(DnsHttpKind::Protocol));
            }
            other => panic!("expected H3_MESSAGE_ERROR, got {other:?}"),
        }

        // DATA frame before HEADERS -> connection-fatal H3_FRAME_UNEXPECTED
        let mut dec = Doh3ResponseDecoder::new();
        match dec
            .push(Bytes::from(encode_data_frame(b"nope")))
            .unwrap_err()
        {
            Doh3StreamRejection::Connection { close, .. } => {
                assert_eq!(close.code, H3ErrorCode::H3_FRAME_UNEXPECTED);
            }
            other => panic!("expected H3_FRAME_UNEXPECTED, got {other:?}"),
        }

        // Short body vs Content-Length -> stream-local H3_MESSAGE_ERROR (InvalidContentLength)
        let ok_cl = encode_response_headers_frame(
            StatusCode::OK,
            &[("content-type", DOH_MEDIA_TYPE), ("content-length", "20")],
        );
        let mut dec = Doh3ResponseDecoder::new();
        dec.push(ok_cl).unwrap();
        dec.push(Bytes::from(encode_data_frame(&[0u8; 12])))
            .unwrap();
        match dec.finish().unwrap_err() {
            Doh3StreamRejection::Stream { stop_code, error } => {
                assert_eq!(stop_code, H3ErrorCode::H3_MESSAGE_ERROR);
                assert_eq!(error.http_kind(), Some(DnsHttpKind::InvalidContentLength));
            }
            other => panic!("expected InvalidContentLength, got {other:?}"),
        }
    }

    #[test]
    fn doh3_connection_state_validates_control_qpack_push_grease_and_goaway() {
        let mut conn = Doh3ConnectionState::new();

        // Peer control stream with SETTINGS (max_field_section_size = 8192) + GOAWAY(8) + GOAWAY(4)
        conn.on_peer_uni_opened(3);
        let mut ctrl = Vec::new();
        let _ = varint::encode_vec(CONTROL_STREAM_TYPE, &mut ctrl);
        let mut settings_payload = Vec::new();
        let _ = varint::encode_vec(0x06, &mut settings_payload);
        let _ = varint::encode_vec(8192, &mut settings_payload);
        ctrl.extend_from_slice(&encode_raw_frame(FRAME_SETTINGS, &settings_payload));
        ctrl.extend_from_slice(&encode_goaway_frame(8).unwrap());
        let effect = conn.on_peer_uni_bytes(3, Bytes::from(ctrl)).unwrap();
        assert!(!effect.stop_ignored_stream);
        assert_eq!(effect.goaway_last_stream_id, Some(8));
        assert_eq!(conn.peer_max_field_section_size(), Some(8192));
        assert_eq!(conn.goaway_id(), Some(8));

        let effect2 = conn
            .on_peer_uni_bytes(3, encode_goaway_frame(4).unwrap())
            .unwrap();
        assert_eq!(effect2.goaway_last_stream_id, Some(4));
        assert_eq!(conn.goaway_id(), Some(4));

        // Increasing GOAWAY stream ID -> H3_ID_ERROR
        let err = conn
            .on_peer_uni_bytes(3, encode_goaway_frame(8).unwrap())
            .unwrap_err();
        assert_eq!(err.code, H3ErrorCode::H3_ID_ERROR);

        // Unknown/GREASE uni stream -> stop_ignored_stream = true (not connection error)
        let mut grease_bytes = Vec::new();
        let _ = varint::encode_vec(0x21, &mut grease_bytes);
        conn.on_peer_uni_opened(7);
        let eff = conn
            .on_peer_uni_bytes(7, Bytes::from(grease_bytes))
            .unwrap();
        assert!(eff.stop_ignored_stream);
        assert!(!conn.is_tracked_peer_uni(7));
        let mut tracked = Vec::new();
        conn.copy_tracked_peer_uni_ids(&mut tracked);
        assert_eq!(tracked, vec![3]);

        // Early EOF before type varint completes -> tolerated (RFC 9114 §6.2)
        conn.on_peer_uni_opened(11);
        conn.on_peer_uni_eof_or_reset(11).unwrap();

        // Push stream -> H3_ID_ERROR
        let mut conn_push = Doh3ConnectionState::new();
        conn_push.on_peer_uni_opened(3);
        let err = conn_push
            .on_peer_uni_bytes(3, Bytes::from_static(&[PUSH_STREAM_TYPE as u8]))
            .unwrap_err();
        assert_eq!(err.code, H3ErrorCode::H3_ID_ERROR);

        // Duplicate control stream -> H3_STREAM_CREATION_ERROR
        let mut conn_dup = Doh3ConnectionState::new();
        conn_dup.on_peer_uni_opened(3);
        conn_dup
            .on_peer_uni_bytes(3, Bytes::from_static(&[CONTROL_STREAM_TYPE as u8]))
            .unwrap();
        conn_dup.on_peer_uni_opened(7);
        let err = conn_dup
            .on_peer_uni_bytes(7, Bytes::from_static(&[CONTROL_STREAM_TYPE as u8]))
            .unwrap_err();
        assert_eq!(err.code, H3ErrorCode::H3_STREAM_CREATION_ERROR);

        // Closing peer control stream -> H3_CLOSED_CRITICAL_STREAM
        let err = conn_dup.on_peer_uni_eof_or_reset(3).unwrap_err();
        assert_eq!(err.code, H3ErrorCode::H3_CLOSED_CRITICAL_STREAM);

        // Peer QPACK encoder stream rejecting non-zero dynamic table instruction + EOF close
        let mut conn_qpack = Doh3ConnectionState::new();
        conn_qpack.on_peer_uni_opened(7);
        conn_qpack
            .on_peer_uni_bytes(
                7,
                Bytes::from_static(&[QPACK_ENCODER_STREAM_TYPE as u8, 0x20]),
            )
            .unwrap();
        let err = conn_qpack
            .on_peer_uni_bytes(7, Bytes::from_static(&[0x21]))
            .unwrap_err();
        assert_eq!(err.code, H3ErrorCode::QPACK_ENCODER_STREAM_ERROR);
        let err = conn_qpack.on_peer_uni_eof_or_reset(7).unwrap_err();
        assert_eq!(err.code, H3ErrorCode::H3_CLOSED_CRITICAL_STREAM);

        // Peer QPACK decoder stream accepts Stream Cancellation for an opened
        // request stream (stream 0) and rejects Section Ack when insert_count == 0.
        conn_qpack.record_opened_request_stream();
        conn_qpack.on_peer_uni_opened(11);
        conn_qpack
            .on_peer_uni_bytes(
                11,
                Bytes::from_static(&[QPACK_DECODER_STREAM_TYPE as u8, 0x40]),
            )
            .unwrap();
        let err = conn_qpack
            .on_peer_uni_bytes(11, Bytes::from_static(&[0x80]))
            .unwrap_err();
        assert_eq!(err.code, H3ErrorCode::QPACK_DECODER_STREAM_ERROR);

        // Flood of ignored unknown uni streams -> H3_EXCESSIVE_LOAD
        let mut conn_flood = Doh3ConnectionState::new();
        let mut last_err = None;
        for i in 0..=(MAX_IGNORED_UNI_STREAMS + 1) {
            let sid = 3 + u64::from(i) * 4;
            conn_flood.on_peer_uni_opened(sid);
            if let Err(err) = conn_flood.on_peer_uni_bytes(sid, Bytes::from_static(&[0x21])) {
                last_err = Some(err);
                break;
            }
        }
        assert_eq!(last_err.unwrap().code, H3ErrorCode::H3_EXCESSIVE_LOAD);

        // Control preface + ALPN + flood of unknown control frames -> H3_EXCESSIVE_LOAD.
        assert_eq!(DOH3_ALPN, b"h3");
        let preface = encode_doh3_control_preface();
        assert_eq!(preface[0], CONTROL_STREAM_TYPE as u8);
        assert_eq!(preface[1], FRAME_SETTINGS as u8);

        let mut conn_ctrl_flood = Doh3ConnectionState::new();
        conn_ctrl_flood.on_peer_uni_opened(3);
        let mut prefix = vec![CONTROL_STREAM_TYPE as u8];
        prefix.extend_from_slice(&encode_raw_frame(FRAME_SETTINGS, &[]));
        conn_ctrl_flood
            .on_peer_uni_bytes(3, Bytes::from(prefix))
            .unwrap();
        let mut ctrl_err = None;
        for _ in 0..=(MAX_NON_PRODUCTIVE_CONTROL_FRAMES + 1) {
            if let Err(err) =
                conn_ctrl_flood.on_peer_uni_bytes(3, Bytes::from(encode_raw_frame(0x21, &[])))
            {
                ctrl_err = Some(err);
                break;
            }
        }
        assert_eq!(ctrl_err.unwrap().code, H3ErrorCode::H3_EXCESSIVE_LOAD);
    }

    #[test]
    fn map_doh3_quic_error_routes_app_closes_to_http_and_preserves_quic_and_tls() {
        let h3_no_err = map_doh3_quic_error(DnsError::Quic {
            kind: DnsQuicKind::ApplicationClose {
                code: H3ErrorCode::H3_NO_ERROR.value(),
            },
            message: "idle".to_owned(),
        });
        assert_eq!(h3_no_err.http_kind(), Some(DnsHttpKind::Transport));

        // RFC 9114 §§8, 8.1: unknown and GREASE (0x1f * N + 0x21) codes MUST be
        // treated as equivalent to H3_NO_ERROR (`DnsHttpKind::Transport`).
        for unknown_or_grease in [0x21u64, 0x40, 0x5f, 0x1_0000] {
            let mapped = map_doh3_quic_error(DnsError::Quic {
                kind: DnsQuicKind::ApplicationClose {
                    code: unknown_or_grease,
                },
                message: "grease idle close".to_owned(),
            });
            assert_eq!(
                mapped.http_kind(),
                Some(DnsHttpKind::Transport),
                "unknown/GREASE H3 close code 0x{unknown_or_grease:x} must map to Transport"
            );
        }

        let h3_internal = map_doh3_quic_error(DnsError::Quic {
            kind: DnsQuicKind::ApplicationClose {
                code: H3ErrorCode::H3_INTERNAL_ERROR.value(),
            },
            message: "boom".to_owned(),
        });
        assert_eq!(h3_internal.http_kind(), Some(DnsHttpKind::Protocol));

        let quic_timeout = map_doh3_quic_error(DnsError::Quic {
            kind: DnsQuicKind::TimedOut,
            message: "timeout".to_owned(),
        });
        assert_eq!(quic_timeout.quic_kind(), Some(DnsQuicKind::TimedOut));
        assert!(quic_timeout.is_timeout());

        let reset_rejected = h3_stream_reset_error(H3ErrorCode::H3_REQUEST_REJECTED.value());
        assert_eq!(
            reset_rejected.http_kind(),
            Some(DnsHttpKind::StreamReset {
                reason: Some(H3ErrorCode::H3_REQUEST_REJECTED.value())
            })
        );

        let goaway = h3_goaway_error(4);
        assert_eq!(
            goaway.http_kind(),
            Some(DnsHttpKind::GoAway { reason: None })
        );
    }

    #[test]
    fn classify_doh3_connection_retry_distinguishes_graceful_vs_protocol_and_reset() {
        let h3_no_error = map_doh3_quic_error(DnsError::Quic {
            kind: DnsQuicKind::ApplicationClose {
                code: H3ErrorCode::H3_NO_ERROR.value(),
            },
            message: "idle close".to_owned(),
        });
        assert_eq!(
            classify_doh3_connection_retry(&h3_no_error, ConnReuse::Reused),
            RetryDisposition::Retryable
        );
        assert_eq!(
            classify_doh3_connection_retry(&h3_no_error, ConnReuse::Fresh),
            RetryDisposition::Terminal
        );

        let transport_no_error = DnsError::Quic {
            kind: DnsQuicKind::Transport { code: 0 },
            message: "QUIC NO_ERROR".to_owned(),
        };
        assert_eq!(
            classify_doh3_connection_retry(&transport_no_error, ConnReuse::Reused),
            RetryDisposition::Retryable
        );
        assert_eq!(
            classify_doh3_connection_retry(&transport_no_error, ConnReuse::Fresh),
            RetryDisposition::Terminal
        );

        let stateless_reset = DnsError::Quic {
            kind: DnsQuicKind::StatelessReset,
            message: "reset".to_owned(),
        };
        assert_eq!(
            classify_doh3_connection_retry(&stateless_reset, ConnReuse::Reused),
            RetryDisposition::Retryable
        );

        for code in [
            H3ErrorCode::H3_EXCESSIVE_LOAD.value(),
            H3ErrorCode::H3_INTERNAL_ERROR.value(),
            H3ErrorCode::H3_FRAME_ERROR.value(),
            H3ErrorCode::H3_VERSION_FALLBACK.value(),
        ] {
            let app_close = map_doh3_quic_error(DnsError::Quic {
                kind: DnsQuicKind::ApplicationClose { code },
                message: "app close".to_owned(),
            });
            assert_eq!(
                classify_doh3_connection_retry(&app_close, ConnReuse::Reused),
                RetryDisposition::Terminal
            );
        }

        let bad_status = DnsError::Http {
            kind: DnsHttpKind::UnexpectedStatus { status: 503 },
            message: "503".to_owned(),
        };
        assert_eq!(
            classify_doh3_connection_retry(&bad_status, ConnReuse::Reused),
            RetryDisposition::Terminal
        );

        //= references/rfc/rfc9114.txt#section-4.1.1
        //= type=test
        //# When the server cancels a request without performing any application
        //# processing, the request is considered "rejected".  The server SHOULD
        //# abort its response stream with the error code H3_REQUEST_REJECTED.
        //# In this context, "processed" means that some data from the stream was
        //# passed to some higher layer of software that might have taken some
        //# action as a result.  The client can treat requests rejected by the
        //# server as though they had never been sent at all, thereby allowing
        //# them to be retried later.
        assert_eq!(
            classify_doh3_stream_reset_retry(
                H3ErrorCode::H3_REQUEST_REJECTED.value(),
                DohRequestPhase::BeforeHeaders
            ),
            RetryDisposition::Retryable
        );
        assert_eq!(
            classify_doh3_stream_reset_retry(
                H3ErrorCode::H3_REQUEST_REJECTED.value(),
                DohRequestPhase::AfterHeaders
            ),
            RetryDisposition::Terminal
        );
        for code in [
            H3ErrorCode::H3_NO_ERROR.value(),
            H3ErrorCode::H3_REQUEST_CANCELLED.value(),
            H3ErrorCode::H3_VERSION_FALLBACK.value(),
            0xdead_beef,
        ] {
            assert_eq!(
                classify_doh3_stream_reset_retry(code, DohRequestPhase::BeforeHeaders),
                RetryDisposition::Terminal
            );
        }

        let http_timeout = DnsError::Http {
            kind: DnsHttpKind::TimedOut,
            message: "timed out".to_owned(),
        };
        assert_eq!(
            classify_doh3_connection_retry(&http_timeout, ConnReuse::Reused),
            RetryDisposition::Retryable
        );
        assert_eq!(
            classify_doh3_connection_retry(&http_timeout, ConnReuse::Fresh),
            RetryDisposition::Terminal
        );

        // `copy_tracked_peer_uni_ids` must report stream IDs in deterministic
        // ascending order regardless of insertion order (BTreeMap, zero RandomState).
        let mut state = Doh3ConnectionState::new();
        for sid in [19u64, 3, 15, 7, 11] {
            state.on_peer_uni_opened(sid);
        }
        let mut ids = Vec::new();
        state.copy_tracked_peer_uni_ids(&mut ids);
        assert_eq!(ids, vec![3, 7, 11, 15, 19]);
    }
}
