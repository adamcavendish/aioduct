//! Value-typed HTTP/1.x, HTTP/2, HTTP/3, and QUIC protocol errors.
//!
//! This module is unconditionally compiled across all targets (including
//! `wasm32-wasip2`) and carries only owned value payloads with no foreign
//! `hyper`, `quinn-proto`, or `rustls` types.

use std::error::Error as StdError;
use std::fmt;
use std::io;

use crate::error::{
    AioductError, is_closed_io_kind, is_connect_io_kind, is_dns_message,
    is_retryable_endpoint_io_kind,
};

/// Protocol family associated with an [`HttpProtocolError`], when known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HttpProtocolVersion {
    /// HTTP/1.0 or HTTP/1.1.
    Http1,
    /// HTTP/2 (RFC 9113).
    Http2,
    /// HTTP/3 over QUIC (RFC 9114).
    Http3,
}

impl fmt::Display for HttpProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Http1 => "HTTP/1.x",
            Self::Http2 => "HTTP/2",
            Self::Http3 => "HTTP/3",
        })
    }
}

/// Scope of a locally detected HTTP/2 protocol violation (RFC 9113 §5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Http2ErrorScope {
    /// Connection error terminating the entire HTTP/2 connection (RFC 9113 §5.4.1).
    Connection,
    /// Stream error isolated to a single HTTP/2 stream (RFC 9113 §5.4.2).
    Stream,
}

impl fmt::Display for Http2ErrorScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connection => "connection",
            Self::Stream => "stream",
        })
    }
}

/// Whether an HTTP/2, HTTP/3, or QUIC failure originated locally or from the remote peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeerOrigin {
    /// Originated locally (for example local validation or local transport error).
    Local,
    /// Originated from the remote peer (for example `RST_STREAM`, `GOAWAY`, or `CONNECTION_CLOSE`).
    Remote,
}

impl fmt::Display for PeerOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Local => "local",
            Self::Remote => "remote",
        })
    }
}

/// Category of a QUIC client connection-initiation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum QuicConnectErrorKind {
    /// The local QUIC endpoint is stopping and cannot open new connections.
    EndpointStopping,
    /// Local connection ID space was exhausted.
    CidsExhausted,
    /// The supplied TLS server name (SNI) was invalid.
    InvalidServerName,
    /// The supplied remote socket address was invalid (for example port 0 or mismatched family).
    InvalidRemoteAddress,
    /// No default QUIC client configuration was installed on the endpoint.
    NoDefaultClientConfig,
    /// The configured QUIC version is unsupported by the local endpoint.
    UnsupportedVersion,
}

impl fmt::Display for QuicConnectErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EndpointStopping => "endpoint stopping",
            Self::CidsExhausted => "CIDs exhausted",
            Self::InvalidServerName => "invalid server name",
            Self::InvalidRemoteAddress => "invalid remote address",
            Self::NoDefaultClientConfig => "no default client config",
            Self::UnsupportedVersion => "unsupported QUIC version",
        })
    }
}

/// Non-transport, non-application QUIC connection closure category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum QuicCloseKind {
    /// The peer sent a QUIC stateless reset.
    Reset,
    /// The peer did not support any offered QUIC version.
    VersionMismatch,
    /// The connection was closed locally.
    LocallyClosed,
    /// Connection IDs were exhausted.
    CidsExhausted,
}

impl fmt::Display for QuicCloseKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Reset => "reset by peer",
            Self::VersionMismatch => "version mismatch",
            Self::LocallyClosed => "locally closed",
            Self::CidsExhausted => "CIDs exhausted",
        })
    }
}

/// Category of a QUIC endpoint or connection driver failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum QuicDriverErrorKind {
    /// Socket-level UDP I/O error (never carries an embedded TLS/QUIC protocol error).
    Io {
        /// Standard I/O error kind from the underlying UDP socket.
        kind: io::ErrorKind,
        /// Raw OS error code, when available.
        os_code: Option<i32>,
    },
    /// Protocol or TLS error surfaced through a custom UDP socket I/O error.
    Protocol,
    /// The QUIC driver stopped or was dropped before reporting a transport outcome.
    Stopped,
}

impl fmt::Display for QuicDriverErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { kind, .. } => write!(f, "I/O ({kind})"),
            Self::Protocol => f.write_str("protocol"),
            Self::Stopped => f.write_str("stopped"),
        }
    }
}

/// Portable, value-typed HTTP/1.x, HTTP/2, HTTP/3, and QUIC protocol errors.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HttpProtocolError {
    /// Underlying transport I/O error surfaced through the HTTP protocol layer.
    #[error("HTTP transport I/O error: {message}")]
    Io {
        /// Standard I/O error kind.
        kind: io::ErrorKind,
        /// Raw OS error code, when available.
        os_code: Option<i32>,
        /// Diagnostic message describing the I/O failure.
        message: String,
    },

    /// Connection or internal HTTP sender channel closed before completing the exchange.
    #[error("HTTP connection closed: {message}")]
    ConnectionClosed {
        /// Diagnostic message from the transport layer.
        message: String,
    },

    /// Pending HTTP request was canceled before completion.
    #[error("HTTP request canceled: {message}")]
    Canceled {
        /// Diagnostic message from the transport layer.
        message: String,
    },

    /// Peer closed the connection before the HTTP message finished (premature EOF).
    #[error("incomplete HTTP message: {message}")]
    IncompleteMessage {
        /// Diagnostic message from the transport layer.
        message: String,
    },

    /// Connection dispatch task terminated before delivering a response.
    #[error("HTTP dispatch task terminated: {message}")]
    DispatchGone {
        /// Diagnostic message from the transport layer.
        message: String,
    },

    /// Malformed HTTP/1.x or generic HTTP message framing or syntax.
    #[error("HTTP parse error: {message}")]
    Parse {
        /// Diagnostic message describing the parse failure.
        message: String,
    },

    /// HTTP header section exceeded protocol or configured size limits.
    #[error("{}", versioned_message(*.version, "headers too large", .message))]
    HeaderTooLarge {
        /// Protocol family associated with the limit violation, when known.
        version: Option<HttpProtocolVersion>,
        /// Diagnostic message describing the size limit failure.
        message: String,
    },

    /// Protocol-level timeout (header timeout or QUIC/HTTP/3 idle timeout).
    #[error("{}", versioned_message(*.version, "protocol timeout", .message))]
    Timeout {
        /// Protocol family associated with the timeout, when known.
        version: Option<HttpProtocolVersion>,
        /// Diagnostic message describing the timeout.
        message: String,
    },

    /// Request body stream yielded an error isolated from transport connection health.
    #[error("HTTP request body error: {message}")]
    RequestBody {
        /// Diagnostic message from the request body stream.
        message: String,
    },

    /// Outgoing request body write was aborted.
    #[error("HTTP request body write aborted: {message}")]
    BodyWriteAborted {
        /// Diagnostic message from the transport layer.
        message: String,
    },

    /// HTTP protocol upgrade was requested where no upgrade handle is available.
    #[error("HTTP upgrade unavailable: {message}")]
    UpgradeUnavailable {
        /// Diagnostic message describing why the upgrade could not proceed.
        message: String,
    },

    /// HTTP/2 `RST_STREAM` frame (RFC 9113 §6.4).
    #[error("{}", h2_frame_message("stream reset", *.origin, *.reason_code, .message))]
    Http2Reset {
        /// Whether the stream reset originated locally or from the remote peer.
        origin: PeerOrigin,
        /// RFC 9113 §7 32-bit error code carried by the `RST_STREAM` frame.
        reason_code: u32,
        /// Diagnostic message from the HTTP/2 stack.
        message: String,
    },

    /// HTTP/2 `GOAWAY` frame (RFC 9113 §6.8).
    #[error("{}", h2_goaway_message(*.origin, *.reason_code, *.last_stream_id, .message))]
    Http2GoAway {
        /// Whether the `GOAWAY` frame originated locally or from the remote peer.
        origin: PeerOrigin,
        /// RFC 9113 §7 32-bit error code carried by the `GOAWAY` frame.
        reason_code: u32,
        /// Highest stream identifier the sender might have processed (RFC 9113 §6.8).
        last_stream_id: u32,
        /// Diagnostic message from the HTTP/2 stack.
        message: String,
    },

    /// HTTP/2 protocol violation detected locally (RFC 9113 §5.4).
    #[error("{}", h2_protocol_message(*.scope, *.reason_code, .message))]
    Http2Protocol {
        /// Whether the violation terminated the connection or only a single stream.
        scope: Http2ErrorScope,
        /// RFC 9113 §7 32-bit error code associated with the violation.
        reason_code: u32,
        /// Diagnostic message from the HTTP/2 stack.
        message: String,
    },

    /// Peer reset or stopped an HTTP/3 request stream (`RESET_STREAM` / `STOP_SENDING`).
    #[error("{}", h3_stream_reset_message(*.code, .message))]
    Http3StreamReset {
        /// RFC 9114 HTTP/3 application error code.
        code: u64,
        /// Diagnostic message describing the stream reset.
        message: String,
    },

    /// Peer rejected an HTTP/3 request stream (`H3_REQUEST_REJECTED`) after
    /// processing had already begun (for example, after sending an interim
    /// `1xx` response), leaving replay safety ambiguous (RFC 9114 §4.1.1).
    #[error("{}", h3_ambiguous_rejection_message(*.code, .message))]
    Http3AmbiguousRejection {
        /// RFC 9114 HTTP/3 application error code reported by the peer.
        code: u64,
        /// Diagnostic message describing the ambiguous rejection.
        message: String,
    },

    /// Peer sent an HTTP/3 `GOAWAY` frame (RFC 9114 §5.2).
    #[error("{}", h3_goaway_message(*.last_stream_id, .message))]
    Http3GoAway {
        /// Validated client-initiated bidirectional stream ID carried by the
        /// `GOAWAY` frame (RFC 9114 §§5.2, 7.2.6); streams with ID
        /// `>= last_stream_id` were never processed.
        last_stream_id: u64,
        /// Diagnostic message describing the `GOAWAY` state.
        message: String,
    },

    /// HTTP/3 connection-level application closure or local HTTP/3 connection error.
    #[error("{}", h3_connection_message(*.origin, *.code, .message))]
    Http3Connection {
        /// Whether the connection error originated locally or from the remote peer.
        origin: PeerOrigin,
        /// RFC 9114 application error code, when present.
        code: Option<u64>,
        /// Diagnostic message describing the connection failure.
        message: String,
    },

    /// Stream-scoped HTTP/3 error that does not invalidate the underlying connection.
    #[error("{}", h3_stream_message(*.code, .message))]
    Http3Stream {
        /// RFC 9114 / RFC 9204 stream error code (for example `H3_MESSAGE_ERROR`), when present.
        code: Option<u64>,
        /// Diagnostic message describing the stream failure.
        message: String,
    },

    /// Failed to initiate a QUIC client connection.
    #[error("QUIC connect error ({kind}): {message}")]
    QuicConnect {
        /// Specific QUIC initiation failure category.
        kind: QuicConnectErrorKind,
        /// Diagnostic message from the QUIC stack.
        message: String,
    },

    /// QUIC transport-layer error (RFC 9000 §20.1 / RFC 9001 §4.8).
    #[error("{}", quic_transport_message(*.origin, *.error_code, .frame_type.as_deref(), .reason))]
    QuicTransport {
        /// Whether the transport error was raised locally or received from the remote peer.
        origin: PeerOrigin,
        /// QUIC transport error code (0x100..=0x1ff carries TLS alerts per RFC 9001 §4.8).
        error_code: u64,
        /// Triggering QUIC frame type label, when reported (for example `"CRYPTO"` or `"STREAM"`).
        frame_type: Option<String>,
        /// Diagnostic reason phrase.
        reason: String,
    },

    /// Non-transport, non-application QUIC connection closure.
    #[error("QUIC connection closed ({kind}): {message}")]
    QuicClosed {
        /// Specific QUIC closure category.
        kind: QuicCloseKind,
        /// Diagnostic message from the QUIC stack.
        message: String,
    },

    /// QUIC endpoint or connection driver failure.
    #[error("{}", quic_driver_message(*.kind, *.endpoint_lost, .message))]
    QuicDriver {
        /// Category of the underlying driver failure.
        kind: QuicDriverErrorKind,
        /// `true` when the shared or exclusive QUIC endpoint driver itself stopped.
        endpoint_lost: bool,
        /// Diagnostic message describing the driver failure.
        message: String,
    },

    /// Generic HTTP protocol violation not covered by a more specific variant.
    #[error("{}", versioned_message(*.version, "protocol error", .message))]
    Protocol {
        /// Protocol family associated with the error, when known.
        version: Option<HttpProtocolVersion>,
        /// Diagnostic message describing the protocol violation.
        message: String,
    },
}

impl HttpProtocolError {
    /// RFC 9113 §7 `NO_ERROR` (`0x0`).
    pub const H2_NO_ERROR: u32 = 0x0;
    /// RFC 9113 §7 `PROTOCOL_ERROR` (`0x1`).
    pub const H2_PROTOCOL_ERROR: u32 = 0x1;
    /// RFC 9113 §7 `INTERNAL_ERROR` (`0x2`).
    pub const H2_INTERNAL_ERROR: u32 = 0x2;
    /// RFC 9113 §7 `FLOW_CONTROL_ERROR` (`0x3`).
    pub const H2_FLOW_CONTROL_ERROR: u32 = 0x3;
    /// RFC 9113 §7 `SETTINGS_TIMEOUT` (`0x4`).
    pub const H2_SETTINGS_TIMEOUT: u32 = 0x4;
    /// RFC 9113 §7 `STREAM_CLOSED` (`0x5`).
    pub const H2_STREAM_CLOSED: u32 = 0x5;
    /// RFC 9113 §7 `FRAME_SIZE_ERROR` (`0x6`).
    pub const H2_FRAME_SIZE_ERROR: u32 = 0x6;
    /// RFC 9113 §7 `REFUSED_STREAM` (`0x7`).
    pub const H2_REFUSED_STREAM: u32 = 0x7;
    /// RFC 9113 §7 `CANCEL` (`0x8`).
    pub const H2_CANCEL: u32 = 0x8;
    /// RFC 9113 §7 `COMPRESSION_ERROR` (`0x9`).
    pub const H2_COMPRESSION_ERROR: u32 = 0x9;
    /// RFC 9113 §7 `CONNECT_ERROR` (`0xa`).
    pub const H2_CONNECT_ERROR: u32 = 0xa;
    /// RFC 9113 §7 `ENHANCE_YOUR_CALM` (`0xb`).
    pub const H2_ENHANCE_YOUR_CALM: u32 = 0xb;
    /// RFC 9113 §7 `INADEQUATE_SECURITY` (`0xc`).
    pub const H2_INADEQUATE_SECURITY: u32 = 0xc;
    /// RFC 9113 §7 `HTTP_1_1_REQUIRED` (`0xd`).
    pub const H2_HTTP_1_1_REQUIRED: u32 = 0xd;

    /// RFC 9297 §5.2 `H3_DATAGRAM_ERROR` (`0x0033`).
    pub const H3_DATAGRAM_ERROR: u64 = 0x0033;
    /// RFC 9114 §8.1 `H3_NO_ERROR` (`0x100`).
    pub const H3_NO_ERROR: u64 = 0x0100;
    /// RFC 9114 §8.1 `H3_GENERAL_PROTOCOL_ERROR` (`0x101`).
    pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x0101;
    /// RFC 9114 §8.1 `H3_INTERNAL_ERROR` (`0x102`).
    pub const H3_INTERNAL_ERROR: u64 = 0x0102;
    /// RFC 9114 §8.1 `H3_STREAM_CREATION_ERROR` (`0x103`).
    pub const H3_STREAM_CREATION_ERROR: u64 = 0x0103;
    /// RFC 9114 §8.1 `H3_CLOSED_CRITICAL_STREAM` (`0x104`).
    pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x0104;
    /// RFC 9114 §8.1 `H3_FRAME_UNEXPECTED` (`0x105`).
    pub const H3_FRAME_UNEXPECTED: u64 = 0x0105;
    /// RFC 9114 §8.1 `H3_FRAME_ERROR` (`0x106`).
    pub const H3_FRAME_ERROR: u64 = 0x0106;
    /// RFC 9114 §8.1 `H3_EXCESSIVE_LOAD` (`0x107`).
    pub const H3_EXCESSIVE_LOAD: u64 = 0x0107;
    /// RFC 9114 §8.1 `H3_ID_ERROR` (`0x108`).
    pub const H3_ID_ERROR: u64 = 0x0108;
    /// RFC 9114 §8.1 `H3_SETTINGS_ERROR` (`0x109`).
    pub const H3_SETTINGS_ERROR: u64 = 0x0109;
    /// RFC 9114 §8.1 `H3_MISSING_SETTINGS` (`0x10a`).
    pub const H3_MISSING_SETTINGS: u64 = 0x010a;
    /// RFC 9114 §8.1 `H3_REQUEST_REJECTED` (`0x10b`).
    pub const H3_REQUEST_REJECTED: u64 = 0x010b;
    /// RFC 9114 §8.1 `H3_REQUEST_CANCELLED` (`0x10c`).
    pub const H3_REQUEST_CANCELLED: u64 = 0x010c;
    /// RFC 9114 §8.1 `H3_REQUEST_INCOMPLETE` (`0x10d`).
    pub const H3_REQUEST_INCOMPLETE: u64 = 0x010d;
    /// RFC 9114 §8.1 `H3_MESSAGE_ERROR` (`0x10e`).
    pub const H3_MESSAGE_ERROR: u64 = 0x010e;
    /// RFC 9114 §8.1 `H3_CONNECT_ERROR` (`0x10f`).
    pub const H3_CONNECT_ERROR: u64 = 0x010f;
    /// RFC 9114 §8.1 `H3_VERSION_FALLBACK` (`0x110`).
    pub const H3_VERSION_FALLBACK: u64 = 0x0110;
    /// RFC 9204 §6 `QPACK_DECOMPRESSION_FAILED` (`0x200`).
    pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;
    /// RFC 9204 §6 `QPACK_ENCODER_STREAM_ERROR` (`0x201`).
    pub const QPACK_ENCODER_STREAM_ERROR: u64 = 0x0201;
    /// RFC 9204 §6 `QPACK_DECODER_STREAM_ERROR` (`0x202`).
    pub const QPACK_DECODER_STREAM_ERROR: u64 = 0x0202;

    /// RFC 9000 §20.1 `INTERNAL_ERROR` (`0x01`).
    pub const QUIC_INTERNAL_ERROR: u64 = 0x01;
    /// RFC 9000 §20.1 `CONNECTION_REFUSED` (`0x02`).
    //= references/rfc/rfc9000.txt#section-20.1
    //# CONNECTION_REFUSED (0x02):  The server refused to accept a new
    //# connection.
    pub const QUIC_CONNECTION_REFUSED: u64 = 0x02;

    /// Returns the underlying `std::io::ErrorKind`, if this error originated from socket I/O.
    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        match self {
            Self::Io { kind, .. }
            | Self::QuicDriver {
                kind: QuicDriverErrorKind::Io { kind, .. },
                ..
            } => Some(*kind),
            _ => None,
        }
    }

    /// Returns `true` if this protocol error represents a timeout.
    pub fn is_timeout(&self) -> bool {
        matches!(
            self,
            Self::Timeout { .. }
                | Self::Io {
                    kind: io::ErrorKind::TimedOut,
                    ..
                }
                | Self::QuicDriver {
                    kind: QuicDriverErrorKind::Io {
                        kind: io::ErrorKind::TimedOut,
                        ..
                    },
                    ..
                }
        )
    }

    /// Returns `true` if this error represents a TLS failure carried by QUIC
    /// (`CRYPTO_ERROR`, RFC 9000 §20.1 / RFC 9001 §4.8).
    pub fn is_tls(&self) -> bool {
        matches!(
            self,
            Self::QuicTransport {
                error_code: 0x0100..=0x01ff,
                ..
            }
        )
    }

    /// Returns `true` if this error represents a connection-level failure.
    pub fn is_connect(&self) -> bool {
        if self.is_tls() {
            return true;
        }
        match self {
            Self::Io { kind, .. }
            | Self::QuicDriver {
                kind: QuicDriverErrorKind::Io { kind, .. },
                ..
            } => is_connect_io_kind(*kind),
            Self::QuicConnect { .. }
            | Self::QuicTransport {
                error_code: Self::QUIC_CONNECTION_REFUSED,
                ..
            } => true,
            _ => false,
        }
    }

    /// Returns `true` if this error indicates a connection was closed by the peer or canceled.
    pub fn is_closed(&self) -> bool {
        match self {
            Self::ConnectionClosed { .. }
            | Self::Canceled { .. }
            | Self::IncompleteMessage { .. }
            | Self::Http2GoAway { .. }
            | Self::Http3GoAway { .. }
            | Self::Http3Connection { .. }
            | Self::QuicClosed {
                kind: QuicCloseKind::Reset | QuicCloseKind::LocallyClosed,
                ..
            } => true,
            Self::Io { kind, .. }
            | Self::QuicDriver {
                kind: QuicDriverErrorKind::Io { kind, .. },
                ..
            } => is_closed_io_kind(*kind),
            _ => false,
        }
    }

    /// Returns `true` if this protocol error carries an underlying DNS I/O diagnostic.
    pub fn is_dns(&self) -> bool {
        match self {
            Self::Io { message, .. } => is_dns_message(message),
            _ => false,
        }
    }

    /// Returns `true` when this error is a retryable transport I/O failure for endpoint failover.
    pub(crate) fn is_retryable_endpoint_io(&self) -> bool {
        matches!(self, Self::Io { kind, .. } if is_retryable_endpoint_io_kind(*kind))
    }

    /// Returns `true` for stale pooled HTTP/1.x or HTTP/2 connection failures.
    pub(crate) fn is_stale_h1_h2_connection(&self) -> bool {
        match self {
            Self::ConnectionClosed { .. }
            | Self::Canceled { .. }
            | Self::IncompleteMessage { .. } => true,
            Self::Io { kind, .. } => is_closed_io_kind(*kind),
            _ => false,
        }
    }

    /// Returns `true` when an HTTP/2 send failure indicates the connection driver disconnected.
    pub(crate) fn is_h2_disconnect(&self, sender_closed: bool) -> bool {
        match self {
            Self::ConnectionClosed { .. }
            | Self::Canceled { .. }
            | Self::IncompleteMessage { .. }
            | Self::DispatchGone { .. } => sender_closed,
            Self::Io { kind, .. } => is_closed_io_kind(*kind),
            _ => false,
        }
    }

    /// Returns the RFC 9113 §7 32-bit error code carried by an HTTP/2 `RST_STREAM`,
    /// `GOAWAY`, or protocol error, if any.
    pub fn h2_reason_code(&self) -> Option<u32> {
        match self {
            Self::Http2Reset { reason_code, .. }
            | Self::Http2GoAway { reason_code, .. }
            | Self::Http2Protocol { reason_code, .. } => Some(*reason_code),
            _ => None,
        }
    }

    /// Returns the `last_stream_id` carried by an HTTP/2 `GOAWAY` frame (RFC 9113 §6.8), if any.
    pub fn h2_last_stream_id(&self) -> Option<u32> {
        match self {
            Self::Http2GoAway { last_stream_id, .. } => Some(*last_stream_id),
            _ => None,
        }
    }

    /// Returns the `last_stream_id` carried by an HTTP/3 `GOAWAY` frame (RFC 9114 §§5.2, 7.2.6), if any.
    pub fn h3_last_stream_id(&self) -> Option<u64> {
        match self {
            Self::Http3GoAway { last_stream_id, .. } => Some(*last_stream_id),
            _ => None,
        }
    }

    /// Returns the structured RFC 9114 / RFC 9204 / RFC 9297 HTTP/3 error code,
    /// if any.
    pub fn h3_error_code(&self) -> Option<u64> {
        match self {
            Self::Http3Connection { code, .. } | Self::Http3Stream { code, .. } => *code,
            Self::Http3StreamReset { code, .. } | Self::Http3AmbiguousRejection { code, .. } => {
                Some(*code)
            }
            _ => None,
        }
    }

    /// Returns `true` for a peer-initiated HTTP/2 `GOAWAY` frame.
    pub fn is_remote_h2_goaway(&self) -> bool {
        matches!(
            self,
            Self::Http2GoAway {
                origin: PeerOrigin::Remote,
                ..
            }
        )
    }

    /// Returns `true` for a peer-initiated HTTP/2 `RST_STREAM(REFUSED_STREAM)`.
    pub fn is_remote_h2_refused_stream(&self) -> bool {
        matches!(
            self,
            Self::Http2Reset {
                origin: PeerOrigin::Remote,
                reason_code: Self::H2_REFUSED_STREAM,
                ..
            }
        )
    }

    /// Returns `true` when request-level automatic retry may retry this failure.
    pub(crate) fn is_retryable(&self) -> bool {
        match self {
            Self::Io { .. }
            | Self::ConnectionClosed { .. }
            | Self::Canceled { .. }
            | Self::IncompleteMessage { .. }
            | Self::DispatchGone { .. }
            | Self::Timeout { .. }
            | Self::Http2Reset {
                origin: PeerOrigin::Remote,
                ..
            }
            | Self::Http2GoAway {
                origin: PeerOrigin::Remote,
                ..
            }
            | Self::Http3GoAway { .. }
            | Self::QuicClosed {
                kind: QuicCloseKind::Reset | QuicCloseKind::LocallyClosed,
                ..
            }
            | Self::QuicTransport {
                error_code: Self::QUIC_CONNECTION_REFUSED,
                ..
            }
            | Self::QuicDriver {
                kind: QuicDriverErrorKind::Stopped,
                ..
            } => true,
            Self::QuicDriver {
                kind: QuicDriverErrorKind::Io { kind, .. },
                ..
            } => is_retryable_endpoint_io_kind(*kind),
            Self::Http3StreamReset { code, .. } => *code != Self::H3_VERSION_FALLBACK,
            Self::Http3Connection {
                origin: PeerOrigin::Remote,
                code,
                ..
            } => *code != Some(Self::H3_VERSION_FALLBACK),
            Self::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(code),
                ..
            } => !is_recognized_h3_failure_code(*code),
            Self::Http3Connection {
                origin: PeerOrigin::Local,
                code: None,
                ..
            }
            | Self::Parse { .. }
            | Self::HeaderTooLarge { .. }
            | Self::RequestBody { .. }
            | Self::BodyWriteAborted { .. }
            | Self::UpgradeUnavailable { .. }
            | Self::Http2Reset {
                origin: PeerOrigin::Local,
                ..
            }
            | Self::Http2GoAway {
                origin: PeerOrigin::Local,
                ..
            }
            | Self::Http2Protocol { .. }
            | Self::Http3AmbiguousRejection { .. }
            | Self::Http3Stream { .. }
            | Self::QuicConnect { .. }
            | Self::QuicTransport { .. }
            | Self::QuicClosed {
                kind: QuicCloseKind::VersionMismatch | QuicCloseKind::CidsExhausted,
                ..
            }
            | Self::QuicDriver {
                kind: QuicDriverErrorKind::Protocol,
                ..
            }
            | Self::Protocol { .. } => false,
        }
    }

    /// Returns `true` if this error originated from the HTTP/3 or QUIC transport layer.
    #[cfg(any(
        all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
        all(feature = "__fuzz", not(target_arch = "wasm32")),
        test
    ))]
    pub(crate) fn is_h3_or_quic(&self) -> bool {
        matches!(
            self,
            Self::Http3StreamReset { .. }
                | Self::Http3AmbiguousRejection { .. }
                | Self::Http3GoAway { .. }
                | Self::Http3Connection { .. }
                | Self::Http3Stream { .. }
                | Self::HeaderTooLarge {
                    version: Some(HttpProtocolVersion::Http3),
                    ..
                }
                | Self::Timeout {
                    version: Some(HttpProtocolVersion::Http3),
                    ..
                }
                | Self::Protocol {
                    version: Some(HttpProtocolVersion::Http3),
                    ..
                }
                | Self::QuicConnect { .. }
                | Self::QuicTransport { .. }
                | Self::QuicClosed { .. }
                | Self::QuicDriver { .. }
        )
    }

    /// Returns `true` when an HTTP/3 connection can no longer serve new requests.
    #[cfg(any(
        all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
        all(feature = "__fuzz", not(target_arch = "wasm32")),
        test
    ))]
    pub(crate) fn is_h3_connection_unusable(&self) -> bool {
        matches!(
            self,
            Self::Http3GoAway { .. }
                | Self::Http3Connection { .. }
                | Self::Timeout {
                    version: Some(HttpProtocolVersion::Http3),
                    ..
                }
                | Self::QuicTransport { .. }
                | Self::QuicClosed { .. }
                | Self::QuicDriver { .. }
        )
    }

    /// Returns `true` when an HTTP/3 connection close code is equivalent to `H3_NO_ERROR` (RFC 9114 §8).
    #[cfg(any(
        all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
        all(feature = "__fuzz", not(target_arch = "wasm32")),
        test
    ))]
    pub(crate) fn is_h3_no_error_equivalent(&self) -> bool {
        matches!(
            self,
            Self::Http3Connection {
                code: Some(code),
                ..
            } if !is_recognized_h3_failure_code(*code)
        )
    }

    /// Returns `true` when this HTTP/3/QUIC error counts as a peer endpoint failure.
    #[cfg(any(
        all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
        all(feature = "__fuzz", not(target_arch = "wasm32")),
        test
    ))]
    pub(crate) fn is_h3_endpoint_failure(&self) -> bool {
        match self {
            Self::Timeout {
                version: Some(HttpProtocolVersion::Http3),
                ..
            }
            | Self::QuicTransport { .. }
            | Self::QuicClosed { .. }
            | Self::QuicDriver { .. } => true,
            Self::Http3Connection { .. } => !self.is_h3_no_error_equivalent(),
            _ => false,
        }
    }

    /// Returns `true` when an HTTP/3 connection close allows recovering an unsent opening request.
    #[cfg(any(
        all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
        all(feature = "__fuzz", not(target_arch = "wasm32")),
        test
    ))]
    pub(crate) fn is_h3_recoverable_close(&self) -> bool {
        match self {
            Self::Timeout {
                version: Some(HttpProtocolVersion::Http3),
                ..
            }
            | Self::QuicTransport { .. }
            | Self::QuicClosed { .. } => true,
            Self::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(code),
                ..
            } => *code != Self::H3_VERSION_FALLBACK,
            Self::Http3Connection { .. } => self.is_h3_no_error_equivalent(),
            _ => false,
        }
    }

    /// Returns `true` when a failed `OpenRequest` may hand the unsent request back for replay.
    #[cfg(any(
        all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
        all(feature = "__fuzz", not(target_arch = "wasm32")),
        test
    ))]
    pub(crate) fn is_h3_eligible_opening_error(&self) -> bool {
        match self {
            Self::Http3GoAway { .. }
            | Self::Http3StreamReset {
                code: Self::H3_REQUEST_REJECTED,
                ..
            } => true,
            other => other.is_h3_recoverable_close(),
        }
    }

    /// Extracts the TLS alert byte from a locally raised QUIC `CRYPTO_ERROR` (RFC 9001 §4.8).
    #[cfg(any(
        all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
        all(feature = "__fuzz", not(target_arch = "wasm32")),
        test
    ))]
    pub(crate) fn quic_local_crypto_alert(&self) -> Option<u8> {
        let Self::QuicTransport {
            origin: PeerOrigin::Local,
            error_code,
            ..
        } = self
        else {
            return None;
        };
        //= references/rfc/rfc9000.txt#section-20.1
        //# CRYPTO_ERROR (0x0100-0x01ff):  The cryptographic handshake failed.  A
        //# range of 256 values is reserved for carrying error codes specific
        //# to the cryptographic handshake that is used.
        //= references/rfc/rfc9001.txt#section-4.8
        //# A TLS alert is converted into a QUIC connection error.  The
        //# AlertDescription value is added to 0x0100 to produce a QUIC error
        //# code from the range reserved for CRYPTO_ERROR; see Section 20.1 of
        //# [QUIC-TRANSPORT].
        error_code
            .checked_sub(0x100)
            .and_then(|value| u8::try_from(value).ok())
    }

    /// Returns `true` when an RFC 8446 §6.2 TLS alert byte indicates a server
    /// certificate or identity verification failure.
    #[cfg(any(
        all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
        all(feature = "doq", not(target_arch = "wasm32")),
        all(feature = "doh3", not(target_arch = "wasm32")),
        all(feature = "wasmtime", not(target_arch = "wasm32")),
        all(feature = "__fuzz", not(target_arch = "wasm32")),
        test
    ))]
    pub(crate) const fn is_tls_certificate_alert(alert: u8) -> bool {
        matches!(
            alert,
            42 // bad_certificate
                | 43 // unsupported_certificate
                | 44 // certificate_revoked
                | 45 // certificate_expired
                | 46 // certificate_unknown
                | 48 // unknown_ca
                | 49 // access_denied
                | 51 // decrypt_error (rustls maps failed certificate signatures here)
                | 113 // bad_certificate_status_response
        )
    }

    /// Prepends an operation context prefix to the diagnostic message while keeping
    /// the variant and QUIC transport reason phrase intact.
    #[cfg(any(
        all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
        all(feature = "__fuzz", not(target_arch = "wasm32")),
        test
    ))]
    pub(crate) fn with_operation_prefix(mut self, prefix: &str) -> Self {
        let field = match &mut self {
            Self::Io { message, .. }
            | Self::ConnectionClosed { message }
            | Self::Canceled { message }
            | Self::IncompleteMessage { message }
            | Self::DispatchGone { message }
            | Self::Parse { message }
            | Self::HeaderTooLarge { message, .. }
            | Self::Timeout { message, .. }
            | Self::RequestBody { message }
            | Self::BodyWriteAborted { message }
            | Self::UpgradeUnavailable { message }
            | Self::Http2Reset { message, .. }
            | Self::Http2GoAway { message, .. }
            | Self::Http2Protocol { message, .. }
            | Self::Http3StreamReset { message, .. }
            | Self::Http3AmbiguousRejection { message, .. }
            | Self::Http3GoAway { message, .. }
            | Self::Http3Connection { message, .. }
            | Self::Http3Stream { message, .. }
            | Self::QuicConnect { message, .. }
            | Self::QuicClosed { message, .. }
            | Self::QuicDriver { message, .. }
            | Self::Protocol { message, .. } => message,
            // Preserve QUIC transport reason phrases verbatim so semantic equality
            // and peer transport diagnostics are never corrupted.
            Self::QuicTransport { .. } => return self,
        };
        if field
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(": "))
        {
            return self;
        }
        if field.is_empty() {
            *field = prefix.to_owned();
        } else {
            *field = format!("{prefix}: {field}");
        }
        self
    }
}

/// Isolates an error yielded by an outgoing request body stream so upstream
/// transport failures (for example from a forwarded response body) cannot
/// poison downstream connection health, replay evidence, or endpoint isolation.
#[cfg(any(not(target_arch = "wasm32"), test))]
pub(crate) fn isolate_request_body_error(error: AioductError) -> AioductError {
    match error {
        #[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
        AioductError::WasiHost(wasi) => AioductError::WasiHost(wasi),
        AioductError::WriteTimeout => AioductError::WriteTimeout,
        AioductError::InvalidHeader(msg) => AioductError::InvalidHeader(msg),
        AioductError::Unsupported(msg) => AioductError::Unsupported(msg),
        AioductError::HttpProtocol(protocol @ HttpProtocolError::RequestBody { .. }) => {
            AioductError::HttpProtocol(protocol)
        }
        other => AioductError::HttpProtocol(HttpProtocolError::RequestBody {
            message: other.to_string(),
        }),
    }
}

/// Returns `true` when `code` is a recognized HTTP/3, QPACK, or HTTP Datagram
/// failure error code. Unknown and reserved (GREASE) codes return `false` and
/// are treated as equivalent to `H3_NO_ERROR` per RFC 9114 §8.
pub(crate) const fn is_recognized_h3_failure_code(code: u64) -> bool {
    //= references/rfc/rfc9114.txt#section-8
    //# Because new error codes can be defined without negotiation (see
    //# Section 9), use of an error code in an unexpected context or receipt
    //# of an unknown error code MUST be treated as equivalent to
    //# H3_NO_ERROR.  However, closing a stream can have other effects
    //# regardless of the error code; for example, see Section 4.1.
    (code >= HttpProtocolError::H3_GENERAL_PROTOCOL_ERROR
        && code <= HttpProtocolError::H3_VERSION_FALLBACK)
        || (code >= HttpProtocolError::QPACK_DECOMPRESSION_FAILED
            && code <= HttpProtocolError::QPACK_DECODER_STREAM_ERROR)
        || code == HttpProtocolError::H3_DATAGRAM_ERROR
}

fn versioned_message(version: Option<HttpProtocolVersion>, label: &str, message: &str) -> String {
    match version {
        Some(version) => format!("{version} {label}: {message}"),
        None => format!("HTTP {label}: {message}"),
    }
}

fn h2_error_code_name(code: u32) -> Option<&'static str> {
    match code {
        HttpProtocolError::H2_NO_ERROR => Some("NO_ERROR"),
        HttpProtocolError::H2_PROTOCOL_ERROR => Some("PROTOCOL_ERROR"),
        HttpProtocolError::H2_INTERNAL_ERROR => Some("INTERNAL_ERROR"),
        HttpProtocolError::H2_FLOW_CONTROL_ERROR => Some("FLOW_CONTROL_ERROR"),
        HttpProtocolError::H2_SETTINGS_TIMEOUT => Some("SETTINGS_TIMEOUT"),
        HttpProtocolError::H2_STREAM_CLOSED => Some("STREAM_CLOSED"),
        HttpProtocolError::H2_FRAME_SIZE_ERROR => Some("FRAME_SIZE_ERROR"),
        HttpProtocolError::H2_REFUSED_STREAM => Some("REFUSED_STREAM"),
        HttpProtocolError::H2_CANCEL => Some("CANCEL"),
        HttpProtocolError::H2_COMPRESSION_ERROR => Some("COMPRESSION_ERROR"),
        HttpProtocolError::H2_CONNECT_ERROR => Some("CONNECT_ERROR"),
        HttpProtocolError::H2_ENHANCE_YOUR_CALM => Some("ENHANCE_YOUR_CALM"),
        HttpProtocolError::H2_INADEQUATE_SECURITY => Some("INADEQUATE_SECURITY"),
        HttpProtocolError::H2_HTTP_1_1_REQUIRED => Some("HTTP_1_1_REQUIRED"),
        _ => None,
    }
}

fn format_h2_code(code: u32) -> String {
    match h2_error_code_name(code) {
        Some(name) => format!("{name} (0x{code:x})"),
        None => format!("code 0x{code:x}"),
    }
}

pub(crate) const fn h3_error_code_name(code: u64) -> Option<&'static str> {
    match code {
        HttpProtocolError::H3_DATAGRAM_ERROR => Some("H3_DATAGRAM_ERROR"),
        HttpProtocolError::H3_NO_ERROR => Some("H3_NO_ERROR"),
        HttpProtocolError::H3_GENERAL_PROTOCOL_ERROR => Some("H3_GENERAL_PROTOCOL_ERROR"),
        HttpProtocolError::H3_INTERNAL_ERROR => Some("H3_INTERNAL_ERROR"),
        HttpProtocolError::H3_STREAM_CREATION_ERROR => Some("H3_STREAM_CREATION_ERROR"),
        HttpProtocolError::H3_CLOSED_CRITICAL_STREAM => Some("H3_CLOSED_CRITICAL_STREAM"),
        HttpProtocolError::H3_FRAME_UNEXPECTED => Some("H3_FRAME_UNEXPECTED"),
        HttpProtocolError::H3_FRAME_ERROR => Some("H3_FRAME_ERROR"),
        HttpProtocolError::H3_EXCESSIVE_LOAD => Some("H3_EXCESSIVE_LOAD"),
        HttpProtocolError::H3_ID_ERROR => Some("H3_ID_ERROR"),
        HttpProtocolError::H3_SETTINGS_ERROR => Some("H3_SETTINGS_ERROR"),
        HttpProtocolError::H3_MISSING_SETTINGS => Some("H3_MISSING_SETTINGS"),
        HttpProtocolError::H3_REQUEST_REJECTED => Some("H3_REQUEST_REJECTED"),
        HttpProtocolError::H3_REQUEST_CANCELLED => Some("H3_REQUEST_CANCELLED"),
        HttpProtocolError::H3_REQUEST_INCOMPLETE => Some("H3_REQUEST_INCOMPLETE"),
        HttpProtocolError::H3_MESSAGE_ERROR => Some("H3_MESSAGE_ERROR"),
        HttpProtocolError::H3_CONNECT_ERROR => Some("H3_CONNECT_ERROR"),
        HttpProtocolError::H3_VERSION_FALLBACK => Some("H3_VERSION_FALLBACK"),
        HttpProtocolError::QPACK_DECOMPRESSION_FAILED => Some("QPACK_DECOMPRESSION_FAILED"),
        HttpProtocolError::QPACK_ENCODER_STREAM_ERROR => Some("QPACK_ENCODER_STREAM_ERROR"),
        HttpProtocolError::QPACK_DECODER_STREAM_ERROR => Some("QPACK_DECODER_STREAM_ERROR"),
        _ => None,
    }
}

pub(crate) fn format_h3_code(code: u64) -> String {
    match h3_error_code_name(code) {
        Some(name) => format!("{name} (0x{code:x})"),
        None => format!("code 0x{code:x}"),
    }
}

fn h2_goaway_message(
    origin: PeerOrigin,
    reason_code: u32,
    last_stream_id: u32,
    message: &str,
) -> String {
    format!(
        "HTTP/2 GOAWAY ({origin}, {}, last_stream_id={last_stream_id}): {message}",
        format_h2_code(reason_code)
    )
}

fn h2_frame_message(kind: &str, origin: PeerOrigin, reason_code: u32, message: &str) -> String {
    format!(
        "HTTP/2 {kind} ({origin}, {}): {message}",
        format_h2_code(reason_code)
    )
}

fn h2_protocol_message(scope: Http2ErrorScope, reason_code: u32, message: &str) -> String {
    format!(
        "HTTP/2 {scope} protocol error ({}): {message}",
        format_h2_code(reason_code)
    )
}

fn h3_goaway_message(last_stream_id: u64, message: &str) -> String {
    format!("HTTP/3 connection closing (GOAWAY, last_stream_id={last_stream_id}): {message}")
}

fn h3_stream_reset_message(code: u64, message: &str) -> String {
    format!("HTTP/3 stream reset ({}): {message}", format_h3_code(code))
}

fn h3_ambiguous_rejection_message(code: u64, message: &str) -> String {
    format!(
        "HTTP/3 stream rejected after interim response ({}): {message}",
        format_h3_code(code)
    )
}

fn h3_connection_message(origin: PeerOrigin, code: Option<u64>, message: &str) -> String {
    match code {
        Some(code) => format!(
            "HTTP/3 connection error ({origin}, {}): {message}",
            format_h3_code(code)
        ),
        None => format!("HTTP/3 connection error ({origin}): {message}"),
    }
}

fn h3_stream_message(code: Option<u64>, message: &str) -> String {
    match code {
        Some(code) => format!("HTTP/3 stream error ({}): {message}", format_h3_code(code)),
        None => format!("HTTP/3 stream error: {message}"),
    }
}

fn quic_transport_message(
    origin: PeerOrigin,
    error_code: u64,
    frame_type: Option<&str>,
    reason: &str,
) -> String {
    let head = match frame_type {
        Some(frame) if !frame.is_empty() => {
            format!("QUIC transport error ({origin}, code 0x{error_code:x}, frame {frame})")
        }
        _ => format!("QUIC transport error ({origin}, code 0x{error_code:x})"),
    };
    if reason.is_empty() {
        head
    } else {
        format!("{head}: {reason}")
    }
}

fn quic_driver_message(kind: QuicDriverErrorKind, endpoint_lost: bool, message: &str) -> String {
    if endpoint_lost {
        format!("QUIC endpoint driver error ({kind}): {message}")
    } else {
        format!("QUIC driver error ({kind}): {message}")
    }
}

fn format_error_chain(error: &(dyn StdError + 'static)) -> String {
    let mut message = error.to_string();
    let mut current = error.source();
    while let Some(source) = current {
        let part = source.to_string();
        if !part.is_empty() && part != message && !message.ends_with(&format!(": {part}")) {
            if !message.is_empty() {
                message.push_str(": ");
            }
            message.push_str(&part);
        }
        current = source.source();
    }
    message
}

fn find_io_error(error: &hyper::Error) -> Option<&io::Error> {
    let mut current = StdError::source(error);
    while let Some(source) = current {
        if let Some(io_err) = source.downcast_ref::<io::Error>() {
            return Some(io_err);
        }
        current = source.source();
    }
    None
}

impl From<hyper::Error> for AioductError {
    fn from(error: hyper::Error) -> Self {
        // Step 1: Extract transport-originating rustls failures before classifying
        // HTTP framing/I/O errors, while never classifying user body errors as TLS.
        #[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
        if !error.is_user()
            && let Some(rustls_err) = crate::error::hyper_rustls_payload(&error)
        {
            return Self::Tls(crate::tls::TlsError::from_rustls_error(rustls_err));
        }

        let summary = error.to_string();
        let message = format_error_chain(&error);

        // Step 2: Classify user-originating hyper errors without leaking unrelated
        // upstream transport errors (TLS, I/O, HTTP/2 resets) into connection health.
        if error.is_user() {
            if error.is_body_write_aborted() {
                return Self::HttpProtocol(HttpProtocolError::BodyWriteAborted { message });
            }
            if let Some(aioduct_err) =
                StdError::source(&error).and_then(|source| source.downcast_ref::<AioductError>())
            {
                return match aioduct_err {
                    #[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
                    AioductError::WasiHost(wasi) => Self::WasiHost(wasi.clone()),
                    AioductError::WriteTimeout => Self::WriteTimeout,
                    AioductError::InvalidHeader(msg) => Self::InvalidHeader(msg.clone()),
                    AioductError::Unsupported(msg) => Self::Unsupported(msg.clone()),
                    _ => Self::HttpProtocol(HttpProtocolError::RequestBody { message }),
                };
            }
            if summary == "dispatch task is gone" {
                return Self::HttpProtocol(HttpProtocolError::DispatchGone { message });
            }
            if summary == "no upgrade available"
                || summary == "upgrade expected but low level API in use"
            {
                return Self::HttpProtocol(HttpProtocolError::UpgradeUnavailable { message });
            }
            if summary == "error from user's Body stream" {
                return Self::HttpProtocol(HttpProtocolError::RequestBody { message });
            }
            return Self::HttpProtocol(HttpProtocolError::Protocol {
                version: None,
                message,
            });
        }

        // Step 3: Classify socket I/O errors surfaced through hyper.
        // When hyper wraps an I/O error inside `Kind::Canceled` (e.g. an idle
        // HTTP/1.1 connection failing keep-alive read while a request is queued),
        // only classify as `Io` when the kind carries connect/closed/timeout
        // semantics; otherwise fall through to `Canceled` so `is_closed()` and
        // stale-connection retry remain accurate.
        if let Some(io_err) = find_io_error(&error) {
            let kind = io_err.kind();
            if !error.is_canceled()
                || is_connect_io_kind(kind)
                || is_closed_io_kind(kind)
                || kind == io::ErrorKind::TimedOut
            {
                return Self::HttpProtocol(HttpProtocolError::Io {
                    kind,
                    os_code: io_err.raw_os_error(),
                    message,
                });
            }
        }

        // Step 5: Classify remaining hyper protocol and lifecycle errors.
        if error.is_incomplete_message() {
            return Self::HttpProtocol(HttpProtocolError::IncompleteMessage { message });
        }
        if error.is_closed() {
            return Self::HttpProtocol(HttpProtocolError::ConnectionClosed { message });
        }
        if error.is_canceled() {
            return Self::HttpProtocol(HttpProtocolError::Canceled { message });
        }
        if error.is_timeout() {
            return Self::HttpProtocol(HttpProtocolError::Timeout {
                version: None,
                message,
            });
        }
        if error.is_parse() {
            // `hyper::Error::is_parse_too_large` is gated on `hyper/server`, so
            // detect `Parse::TooLarge` portably via `is_parse()` + its description.
            if summary == "message head is too large" || summary == "URI too long" {
                return Self::HttpProtocol(HttpProtocolError::HeaderTooLarge {
                    version: None,
                    message,
                });
            }
            return Self::HttpProtocol(HttpProtocolError::Parse { message });
        }
        Self::HttpProtocol(HttpProtocolError::Protocol {
            version: None,
            message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_protocol_error_is_clone_eq_and_distinguishes_all_variants() {
        let samples = vec![
            HttpProtocolError::Io {
                kind: io::ErrorKind::ConnectionReset,
                os_code: Some(54),
                message: "reset".to_owned(),
            },
            HttpProtocolError::Io {
                kind: io::ErrorKind::TimedOut,
                os_code: None,
                message: "timeout".to_owned(),
            },
            HttpProtocolError::ConnectionClosed {
                message: "channel closed".to_owned(),
            },
            HttpProtocolError::Canceled {
                message: "canceled".to_owned(),
            },
            HttpProtocolError::IncompleteMessage {
                message: "truncated".to_owned(),
            },
            HttpProtocolError::DispatchGone {
                message: "dispatch task is gone".to_owned(),
            },
            HttpProtocolError::Parse {
                message: "invalid status".to_owned(),
            },
            HttpProtocolError::HeaderTooLarge {
                version: Some(HttpProtocolVersion::Http1),
                message: "too large".to_owned(),
            },
            HttpProtocolError::HeaderTooLarge {
                version: Some(HttpProtocolVersion::Http3),
                message: "too large".to_owned(),
            },
            HttpProtocolError::Timeout {
                version: None,
                message: "header timeout".to_owned(),
            },
            HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http3),
                message: "idle timeout".to_owned(),
            },
            HttpProtocolError::RequestBody {
                message: "body failed".to_owned(),
            },
            HttpProtocolError::BodyWriteAborted {
                message: "aborted".to_owned(),
            },
            HttpProtocolError::UpgradeUnavailable {
                message: "no upgrade".to_owned(),
            },
            HttpProtocolError::Http2Reset {
                origin: PeerOrigin::Remote,
                reason_code: HttpProtocolError::H2_REFUSED_STREAM,
                message: "refused".to_owned(),
            },
            HttpProtocolError::Http2Reset {
                origin: PeerOrigin::Local,
                reason_code: HttpProtocolError::H2_CANCEL,
                message: "cancelled".to_owned(),
            },
            HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Remote,
                reason_code: HttpProtocolError::H2_NO_ERROR,
                last_stream_id: 0,
                message: "draining".to_owned(),
            },
            HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Remote,
                reason_code: HttpProtocolError::H2_NO_ERROR,
                last_stream_id: 7,
                message: "draining".to_owned(),
            },
            HttpProtocolError::Http2Protocol {
                scope: Http2ErrorScope::Connection,
                reason_code: HttpProtocolError::H2_PROTOCOL_ERROR,
                message: "preface missing".to_owned(),
            },
            HttpProtocolError::Http2Protocol {
                scope: Http2ErrorScope::Stream,
                reason_code: HttpProtocolError::H2_PROTOCOL_ERROR,
                message: "bad response header".to_owned(),
            },
            HttpProtocolError::Http3StreamReset {
                code: HttpProtocolError::H3_REQUEST_REJECTED,
                message: "rejected".to_owned(),
            },
            HttpProtocolError::Http3AmbiguousRejection {
                code: HttpProtocolError::H3_REQUEST_REJECTED,
                message: "rejected".to_owned(),
            },
            HttpProtocolError::Http3GoAway {
                last_stream_id: 4,
                message: "goaway".to_owned(),
            },
            HttpProtocolError::Http3GoAway {
                last_stream_id: 8,
                message: "goaway".to_owned(),
            },
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_NO_ERROR),
                message: "closed".to_owned(),
            },
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: None,
                message: "closing".to_owned(),
            },
            HttpProtocolError::Http3Stream {
                code: Some(HttpProtocolError::H3_MESSAGE_ERROR),
                message: "malformed".to_owned(),
            },
            HttpProtocolError::Http3Stream {
                code: None,
                message: "malformed".to_owned(),
            },
            HttpProtocolError::QuicConnect {
                kind: QuicConnectErrorKind::InvalidRemoteAddress,
                message: "port 0".to_owned(),
            },
            HttpProtocolError::QuicTransport {
                origin: PeerOrigin::Local,
                error_code: 0x12a,
                frame_type: None,
                reason: "bad cert".to_owned(),
            },
            HttpProtocolError::QuicTransport {
                origin: PeerOrigin::Remote,
                error_code: 0x12a,
                frame_type: None,
                reason: "bad cert".to_owned(),
            },
            HttpProtocolError::QuicClosed {
                kind: QuicCloseKind::Reset,
                message: "stateless reset".to_owned(),
            },
            HttpProtocolError::QuicDriver {
                kind: QuicDriverErrorKind::Io {
                    kind: io::ErrorKind::ConnectionRefused,
                    os_code: None,
                },
                endpoint_lost: true,
                message: "socket error".to_owned(),
            },
            HttpProtocolError::QuicDriver {
                kind: QuicDriverErrorKind::Protocol,
                endpoint_lost: false,
                message: "wrapped rustls".to_owned(),
            },
            HttpProtocolError::Protocol {
                version: None,
                message: "unexpected message".to_owned(),
            },
        ];

        for (i, sample) in samples.iter().enumerate() {
            assert_eq!(sample.clone(), *sample);
            assert!(sample.source().is_none());
            assert!(!sample.to_string().is_empty());
            for (j, other) in samples.iter().enumerate() {
                if i != j {
                    assert_ne!(sample, other, "samples[{i}] and samples[{j}] collided");
                }
            }
        }
    }

    #[test]
    fn h3_classifiers_enforce_rfc_invariants() {
        //= references/rfc/rfc9000.txt#section-20.1
        //= type=test
        //# CONNECTION_REFUSED (0x02):  The server refused to accept a new
        //# connection.
        //= references/rfc/rfc9000.txt#section-20.1
        //= type=test
        //# CRYPTO_ERROR (0x0100-0x01ff):  The cryptographic handshake failed.  A
        //# range of 256 values is reserved for carrying error codes specific
        //# to the cryptographic handshake that is used.
        //= references/rfc/rfc9001.txt#section-4.8
        //= type=test
        //# A TLS alert is converted into a QUIC connection error.  The
        //# AlertDescription value is added to 0x0100 to produce a QUIC error
        //# code from the range reserved for CRYPTO_ERROR; see Section 20.1 of
        //# [QUIC-TRANSPORT].
        let local_crypto = HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Local,
            error_code: 0x100 + 42,
            frame_type: None,
            reason: "bad certificate".to_owned(),
        };
        assert_eq!(local_crypto.quic_local_crypto_alert(), Some(42));
        assert!(!local_crypto.is_retryable());
        assert!(local_crypto.is_tls());
        assert!(local_crypto.is_connect());

        let remote_crypto = HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Remote,
            error_code: 0x100 + 42,
            frame_type: None,
            reason: "client cert rejected".to_owned(),
        };
        assert_eq!(remote_crypto.quic_local_crypto_alert(), None);
        assert!(!remote_crypto.is_retryable());
        assert!(remote_crypto.is_tls());
        assert!(remote_crypto.is_connect());

        let transport_refused = HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Remote,
            error_code: HttpProtocolError::QUIC_CONNECTION_REFUSED,
            frame_type: None,
            reason: "refused".to_owned(),
        };
        assert!(transport_refused.is_retryable());
        assert!(transport_refused.is_connect());

        let app_code_two = HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::QUIC_CONNECTION_REFUSED),
            message: "unknown app code".to_owned(),
        };
        assert!(app_code_two.is_h3_no_error_equivalent());
        assert!(!app_code_two.is_h3_endpoint_failure());
        assert!(app_code_two.is_h3_recoverable_close());

        let local_closing = HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Local,
            code: None,
            message: "closing".to_owned(),
        };
        assert!(!local_closing.is_h3_no_error_equivalent());
        assert!(local_closing.is_h3_endpoint_failure());
        assert!(!local_closing.is_h3_recoverable_close());

        let version_fallback = HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
            message: "fallback".to_owned(),
        };
        assert!(!version_fallback.is_h3_recoverable_close());
        assert!(!version_fallback.is_h3_eligible_opening_error());
        assert!(!version_fallback.is_retryable());

        let driver_io = HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Io {
                kind: io::ErrorKind::ConnectionRefused,
                os_code: None,
            },
            endpoint_lost: true,
            message: "udp refused".to_owned(),
        };
        assert!(driver_io.is_h3_connection_unusable());
        assert!(driver_io.is_h3_endpoint_failure());
        assert!(!driver_io.is_h3_recoverable_close());
        assert!(!driver_io.is_h3_eligible_opening_error());
        assert!(driver_io.is_retryable());

        let driver_protocol = HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Protocol,
            endpoint_lost: true,
            message: "wrapped rustls".to_owned(),
        };
        assert!(!driver_protocol.is_retryable());
        assert!(!driver_protocol.is_connect());

        let h2_local_reset = HttpProtocolError::Http2Reset {
            origin: PeerOrigin::Local,
            reason_code: HttpProtocolError::H2_CANCEL,
            message: "cancelled".to_owned(),
        };
        assert_eq!(
            h2_local_reset.h2_reason_code(),
            Some(HttpProtocolError::H2_CANCEL)
        );
        assert_eq!(h2_local_reset.h2_last_stream_id(), None);
        assert!(!h2_local_reset.is_remote_h2_refused_stream());
        assert!(!h2_local_reset.is_remote_h2_goaway());
        assert!(!h2_local_reset.is_retryable());
        assert!(!h2_local_reset.is_h3_or_quic());

        let h2_remote_refused = HttpProtocolError::Http2Reset {
            origin: PeerOrigin::Remote,
            reason_code: HttpProtocolError::H2_REFUSED_STREAM,
            message: "refused".to_owned(),
        };
        assert!(h2_remote_refused.is_remote_h2_refused_stream());
        assert_eq!(
            h2_remote_refused.h2_reason_code(),
            Some(HttpProtocolError::H2_REFUSED_STREAM)
        );
        assert!(h2_remote_refused.is_retryable());

        let h2_remote_goaway = HttpProtocolError::Http2GoAway {
            origin: PeerOrigin::Remote,
            reason_code: HttpProtocolError::H2_ENHANCE_YOUR_CALM,
            last_stream_id: 9,
            message: "slow down".to_owned(),
        };
        assert!(h2_remote_goaway.is_remote_h2_goaway());
        assert_eq!(h2_remote_goaway.h2_last_stream_id(), Some(9));
        assert_eq!(
            h2_remote_goaway.h2_reason_code(),
            Some(HttpProtocolError::H2_ENHANCE_YOUR_CALM)
        );
        assert!(h2_remote_goaway.to_string().contains("ENHANCE_YOUR_CALM"));
        assert!(h2_remote_goaway.is_retryable());

        let h2_stream_proto = HttpProtocolError::Http2Protocol {
            scope: Http2ErrorScope::Stream,
            reason_code: HttpProtocolError::H2_COMPRESSION_ERROR,
            message: "bad header".to_owned(),
        };
        assert_eq!(
            h2_stream_proto.h2_reason_code(),
            Some(HttpProtocolError::H2_COMPRESSION_ERROR)
        );
        assert!(
            h2_stream_proto
                .to_string()
                .contains("stream protocol error")
        );
        assert!(!h2_stream_proto.is_retryable());

        // Verify all 14 RFC 9113 §7 error code constants map cleanly to names.
        for (code, name) in [
            (HttpProtocolError::H2_NO_ERROR, "NO_ERROR"),
            (HttpProtocolError::H2_PROTOCOL_ERROR, "PROTOCOL_ERROR"),
            (HttpProtocolError::H2_INTERNAL_ERROR, "INTERNAL_ERROR"),
            (
                HttpProtocolError::H2_FLOW_CONTROL_ERROR,
                "FLOW_CONTROL_ERROR",
            ),
            (HttpProtocolError::H2_SETTINGS_TIMEOUT, "SETTINGS_TIMEOUT"),
            (HttpProtocolError::H2_STREAM_CLOSED, "STREAM_CLOSED"),
            (HttpProtocolError::H2_FRAME_SIZE_ERROR, "FRAME_SIZE_ERROR"),
            (HttpProtocolError::H2_REFUSED_STREAM, "REFUSED_STREAM"),
            (HttpProtocolError::H2_CANCEL, "CANCEL"),
            (HttpProtocolError::H2_COMPRESSION_ERROR, "COMPRESSION_ERROR"),
            (HttpProtocolError::H2_CONNECT_ERROR, "CONNECT_ERROR"),
            (HttpProtocolError::H2_ENHANCE_YOUR_CALM, "ENHANCE_YOUR_CALM"),
            (
                HttpProtocolError::H2_INADEQUATE_SECURITY,
                "INADEQUATE_SECURITY",
            ),
            (HttpProtocolError::H2_HTTP_1_1_REQUIRED, "HTTP_1_1_REQUIRED"),
        ] {
            assert_eq!(h2_error_code_name(code), Some(name));
        }
        assert_eq!(h2_error_code_name(0x99), None);

        assert!(driver_io.is_h3_or_quic());
        let ambiguous = HttpProtocolError::Http3AmbiguousRejection {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            message: "after 100 Continue".to_owned(),
        };
        assert!(ambiguous.is_h3_or_quic());
        assert!(!ambiguous.is_retryable());
        assert!(!ambiguous.is_h3_connection_unusable());
        assert!(!ambiguous.is_h3_endpoint_failure());
        assert!(!ambiguous.is_h3_eligible_opening_error());
        assert_eq!(
            ambiguous.with_operation_prefix("HTTP/3 receive failed"),
            HttpProtocolError::Http3AmbiguousRejection {
                code: HttpProtocolError::H3_REQUEST_REJECTED,
                message: "HTTP/3 receive failed: after 100 Continue".to_owned(),
            }
        );
        assert!(HttpProtocolError::is_tls_certificate_alert(42));
        assert!(!HttpProtocolError::is_tls_certificate_alert(120));

        // with_operation_prefix adds prefix once, respects delimiter boundary,
        // and never mutates QuicTransport::reason.
        let prefixed = HttpProtocolError::Http3GoAway {
            last_stream_id: 4,
            message: "remote closing".to_owned(),
        }
        .with_operation_prefix("HTTP/3 send failed");
        assert_eq!(prefixed.h3_last_stream_id(), Some(4));
        assert_eq!(
            prefixed,
            HttpProtocolError::Http3GoAway {
                last_stream_id: 4,
                message: "HTTP/3 send failed: remote closing".to_owned(),
            }
        );
        assert_eq!(
            prefixed.clone().with_operation_prefix("HTTP/3 send failed"),
            prefixed
        );
        let similar_prefix = HttpProtocolError::Http3GoAway {
            last_stream_id: 4,
            message: "HTTP/3 send failed-extra".to_owned(),
        }
        .with_operation_prefix("HTTP/3 send failed");
        assert_eq!(
            similar_prefix,
            HttpProtocolError::Http3GoAway {
                last_stream_id: 4,
                message: "HTTP/3 send failed: HTTP/3 send failed-extra".to_owned(),
            }
        );
        assert_eq!(
            local_crypto
                .clone()
                .with_operation_prefix("HTTP/3 receive response headers failed"),
            local_crypto
        );

        // isolate_request_body_error isolates transport errors into RequestBody
        // while preserving upload-local variants.
        assert!(matches!(
            isolate_request_body_error(AioductError::HttpProtocol(driver_io)),
            AioductError::HttpProtocol(HttpProtocolError::RequestBody { .. })
        ));
        assert!(matches!(
            isolate_request_body_error(AioductError::WriteTimeout),
            AioductError::WriteTimeout
        ));
    }

    #[test]
    fn h3_error_code_accessor_and_all_rfc_names_are_consistent() {
        let cases: &[(u64, &str)] = &[
            (HttpProtocolError::H3_DATAGRAM_ERROR, "H3_DATAGRAM_ERROR"),
            (HttpProtocolError::H3_NO_ERROR, "H3_NO_ERROR"),
            (
                HttpProtocolError::H3_GENERAL_PROTOCOL_ERROR,
                "H3_GENERAL_PROTOCOL_ERROR",
            ),
            (HttpProtocolError::H3_INTERNAL_ERROR, "H3_INTERNAL_ERROR"),
            (
                HttpProtocolError::H3_STREAM_CREATION_ERROR,
                "H3_STREAM_CREATION_ERROR",
            ),
            (
                HttpProtocolError::H3_CLOSED_CRITICAL_STREAM,
                "H3_CLOSED_CRITICAL_STREAM",
            ),
            (
                HttpProtocolError::H3_FRAME_UNEXPECTED,
                "H3_FRAME_UNEXPECTED",
            ),
            (HttpProtocolError::H3_FRAME_ERROR, "H3_FRAME_ERROR"),
            (HttpProtocolError::H3_EXCESSIVE_LOAD, "H3_EXCESSIVE_LOAD"),
            (HttpProtocolError::H3_ID_ERROR, "H3_ID_ERROR"),
            (HttpProtocolError::H3_SETTINGS_ERROR, "H3_SETTINGS_ERROR"),
            (
                HttpProtocolError::H3_MISSING_SETTINGS,
                "H3_MISSING_SETTINGS",
            ),
            (
                HttpProtocolError::H3_REQUEST_REJECTED,
                "H3_REQUEST_REJECTED",
            ),
            (
                HttpProtocolError::H3_REQUEST_CANCELLED,
                "H3_REQUEST_CANCELLED",
            ),
            (
                HttpProtocolError::H3_REQUEST_INCOMPLETE,
                "H3_REQUEST_INCOMPLETE",
            ),
            (HttpProtocolError::H3_MESSAGE_ERROR, "H3_MESSAGE_ERROR"),
            (HttpProtocolError::H3_CONNECT_ERROR, "H3_CONNECT_ERROR"),
            (
                HttpProtocolError::H3_VERSION_FALLBACK,
                "H3_VERSION_FALLBACK",
            ),
            (
                HttpProtocolError::QPACK_DECOMPRESSION_FAILED,
                "QPACK_DECOMPRESSION_FAILED",
            ),
            (
                HttpProtocolError::QPACK_ENCODER_STREAM_ERROR,
                "QPACK_ENCODER_STREAM_ERROR",
            ),
            (
                HttpProtocolError::QPACK_DECODER_STREAM_ERROR,
                "QPACK_DECODER_STREAM_ERROR",
            ),
        ];
        for &(code, name) in cases {
            assert_eq!(h3_error_code_name(code), Some(name));
            let stream_err = HttpProtocolError::Http3Stream {
                code: Some(code),
                message: "detail".to_owned(),
            };
            assert_eq!(stream_err.h3_error_code(), Some(code));
            assert!(stream_err.to_string().contains(name));
        }
        assert_eq!(h3_error_code_name(0xdead), None);

        assert_eq!(
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(HttpProtocolError::H3_FRAME_ERROR),
                message: "bad frame".to_owned(),
            }
            .h3_error_code(),
            Some(HttpProtocolError::H3_FRAME_ERROR)
        );
        assert_eq!(
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: None,
                message: "no code".to_owned(),
            }
            .h3_error_code(),
            None
        );
        assert_eq!(
            HttpProtocolError::Http3StreamReset {
                code: HttpProtocolError::H3_REQUEST_CANCELLED,
                message: "reset".to_owned(),
            }
            .h3_error_code(),
            Some(HttpProtocolError::H3_REQUEST_CANCELLED)
        );
        assert_eq!(
            HttpProtocolError::Http3AmbiguousRejection {
                code: HttpProtocolError::H3_REQUEST_REJECTED,
                message: "after 1xx".to_owned(),
            }
            .h3_error_code(),
            Some(HttpProtocolError::H3_REQUEST_REJECTED)
        );
        assert_eq!(
            HttpProtocolError::Http3GoAway {
                last_stream_id: 4,
                message: "closing".to_owned(),
            }
            .h3_error_code(),
            None
        );
    }
}
