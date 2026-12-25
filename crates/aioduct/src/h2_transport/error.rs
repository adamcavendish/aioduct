//! Error mapping and replay-evidence helpers for [`crate::h2_transport`].

#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::io;

use crate::error::http_protocol::isolate_request_body_error;
use crate::error::{
    AioductError, Http2ErrorScope, HttpProtocolError, HttpProtocolVersion, PeerOrigin,
};
use crate::h2_proto::client::{ConnectionFault, StreamFault};
use crate::h2_proto::frame::Reason;

/// Transport-level evidence indicating whether a failed HTTP/2 request is
/// guaranteed not to have been processed by the remote server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum H2ReplayEvidence {
    /// RFC 9113 §6.8 (`GOAWAY` with `stream_id > last_stream_id`) or §8.7
    /// (`RST_STREAM(REFUSED_STREAM)`), or pre-submit rejection before any
    /// stream was opened.
    ProvenUnprocessed,
    /// Connection or stream failed after opening without proof of non-processing.
    Ambiguous,
}

/// Private conversion from a request body's error type into [`AioductError`].
pub(crate) trait IntoH2BodyError {
    fn into_h2_body_error(self) -> AioductError;
}

impl IntoH2BodyError for AioductError {
    #[inline]
    fn into_h2_body_error(self) -> AioductError {
        self
    }
}

impl IntoH2BodyError for Infallible {
    #[inline]
    fn into_h2_body_error(self) -> AioductError {
        match self {}
    }
}

/// Isolate an outgoing request body stream error so upstream transport failures
/// never poison downstream HTTP/2 connection health or replay classification.
pub(crate) fn isolate_upload_error<E: IntoH2BodyError>(error: E) -> AioductError {
    isolate_request_body_error(error.into_h2_body_error())
}

/// Convert a socket-level [`std::io::Error`] from an HTTP/2 connection into a
/// value-typed [`AioductError`], extracting wrapped `rustls::Error` into
/// [`AioductError::Tls`] and preserving HTTP transport I/O classification.
pub(crate) fn map_io_error(error: &io::Error) -> AioductError {
    match AioductError::from_io_ref(error) {
        AioductError::Io(io_err) => AioductError::HttpProtocol(HttpProtocolError::Io {
            kind: io_err.kind(),
            os_code: io_err.raw_os_error(),
            message: io_err.message().to_owned(),
        }),
        other => other,
    }
}

/// Convert a connection-level protocol fault into a structured [`AioductError`].
pub(crate) fn map_connection_fault(fault: &ConnectionFault) -> AioductError {
    match fault {
        ConnectionFault::RemoteGoAway {
            last_stream_id,
            error_code,
            debug_data,
        } => {
            let message = if debug_data.is_empty() {
                "remote peer sent GOAWAY".to_owned()
            } else {
                format!(
                    "remote peer sent GOAWAY: {}",
                    String::from_utf8_lossy(debug_data)
                )
            };
            AioductError::HttpProtocol(HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Remote,
                reason_code: *error_code,
                last_stream_id: *last_stream_id,
                message,
            })
        }
        ConnectionFault::LocalProtocol { reason, message } => {
            AioductError::HttpProtocol(HttpProtocolError::Http2Protocol {
                scope: Http2ErrorScope::Connection,
                reason_code: reason.code(),
                message: (*message).to_owned(),
            })
        }
        ConnectionFault::KeepAliveTimeout => {
            AioductError::HttpProtocol(HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http2),
                message: "HTTP/2 keep-alive ping timed out".to_owned(),
            })
        }
        ConnectionFault::PeerEof => {
            AioductError::HttpProtocol(HttpProtocolError::ConnectionClosed {
                message: "HTTP/2 peer closed connection".to_owned(),
            })
        }
    }
}

/// Convert a stream-level protocol fault into a structured [`AioductError`] and
/// optional [`H2ReplayEvidence`].
pub(crate) fn map_stream_fault(
    fault: &StreamFault,
    transport_error: Option<&AioductError>,
    awaiting_body: bool,
) -> (AioductError, H2ReplayEvidence) {
    match fault {
        StreamFault::UnprocessedGoAway {
            last_stream_id,
            error_code,
        } => (
            AioductError::HttpProtocol(HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Remote,
                reason_code: *error_code,
                last_stream_id: *last_stream_id,
                message: "remote peer sent GOAWAY before processing stream".to_owned(),
            }),
            H2ReplayEvidence::ProvenUnprocessed,
        ),
        StreamFault::UnprocessedRefusedStream => (
            //= references/rfc/rfc9113.txt#section-8.7
            //# The REFUSED_STREAM error code can be included in a RST_STREAM
            //# frame to indicate that the stream is being closed prior to any
            //# processing having occurred.  Any request that was sent on the
            //# reset stream can be safely retried.
            AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
                origin: PeerOrigin::Remote,
                reason_code: Reason::RefusedStream.code(),
                message: "stream reset by peer".to_owned(),
            }),
            H2ReplayEvidence::ProvenUnprocessed,
        ),
        StreamFault::RemoteReset { error_code } => (
            AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
                origin: PeerOrigin::Remote,
                reason_code: *error_code,
                message: "stream reset by peer".to_owned(),
            }),
            H2ReplayEvidence::Ambiguous,
        ),
        StreamFault::HeaderTooLarge => (
            AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
                version: Some(HttpProtocolVersion::Http2),
                message: "HTTP/2 response headers exceeded SETTINGS_MAX_HEADER_LIST_SIZE"
                    .to_owned(),
            }),
            H2ReplayEvidence::Ambiguous,
        ),
        StreamFault::Protocol { reason, message } => (
            AioductError::HttpProtocol(HttpProtocolError::Http2Protocol {
                scope: Http2ErrorScope::Stream,
                reason_code: reason.code(),
                message: message.as_ref().to_owned(),
            }),
            H2ReplayEvidence::Ambiguous,
        ),
        StreamFault::Cancelled => (
            AioductError::HttpProtocol(HttpProtocolError::Canceled {
                message: "HTTP/2 stream canceled".to_owned(),
            }),
            H2ReplayEvidence::Ambiguous,
        ),
        StreamFault::ConnectionClosed(Some(ConnectionFault::PeerEof)) => {
            let err = if let Some(transport) = transport_error {
                transport.clone()
            } else if awaiting_body {
                AioductError::HttpProtocol(HttpProtocolError::IncompleteMessage {
                    message: "HTTP/2 peer closed connection before response completed".to_owned(),
                })
            } else {
                AioductError::HttpProtocol(HttpProtocolError::ConnectionClosed {
                    message: "HTTP/2 peer closed connection".to_owned(),
                })
            };
            (err, H2ReplayEvidence::Ambiguous)
        }
        StreamFault::ConnectionClosed(Some(conn_fault)) => (
            map_connection_fault(conn_fault),
            H2ReplayEvidence::Ambiguous,
        ),
        StreamFault::ConnectionClosed(None) => (
            transport_error.cloned().unwrap_or_else(|| {
                AioductError::HttpProtocol(HttpProtocolError::ConnectionClosed {
                    message: "HTTP/2 connection closed".to_owned(),
                })
            }),
            H2ReplayEvidence::Ambiguous,
        ),
    }
}

/// Convert an [`AioductError`] into a [`std::io::Error`] suitable for returning
/// from `H2UpgradeIo`'s `Read`/`Write` methods.
pub(crate) fn aioduct_error_to_io(error: &AioductError) -> io::Error {
    match error.unwrap_context() {
        AioductError::HttpProtocol(HttpProtocolError::Io { kind, message, .. }) => {
            io::Error::new(*kind, message.clone())
        }
        AioductError::HttpProtocol(
            HttpProtocolError::ConnectionClosed { message }
            | HttpProtocolError::IncompleteMessage { message },
        ) => io::Error::new(io::ErrorKind::UnexpectedEof, message.clone()),
        AioductError::HttpProtocol(
            HttpProtocolError::Http2Reset { .. } | HttpProtocolError::Http2GoAway { .. },
        ) => io::Error::new(io::ErrorKind::BrokenPipe, error.to_string()),
        AioductError::Io(io_err) => io::Error::new(io_err.kind(), io_err.message().to_owned()),
        other => io::Error::other(other.to_string()),
    }
}

/// Default connection-closed error used when a request cannot be submitted to a
/// terminated HTTP/2 driver without a more specific cause.
pub(crate) fn connection_closed_error() -> AioductError {
    AioductError::HttpProtocol(HttpProtocolError::ConnectionClosed {
        message: "HTTP/2 connection closed".to_owned(),
    })
}

/// Structured connection-scoped HTTP/2 protocol error with an explicit RFC 9113 reason code.
pub(super) fn protocol_error(reason: Reason, message: &str) -> AioductError {
    AioductError::HttpProtocol(HttpProtocolError::Http2Protocol {
        scope: Http2ErrorScope::Connection,
        reason_code: reason.code(),
        message: message.to_owned(),
    })
}

/// Structured remote `GOAWAY` error carrying `last_stream_id` and `error_code`.
pub(super) fn remote_goaway_error(last_stream_id: u32, error_code: u32) -> AioductError {
    AioductError::HttpProtocol(HttpProtocolError::Http2GoAway {
        origin: PeerOrigin::Remote,
        reason_code: error_code,
        last_stream_id,
        message: "remote peer sent GOAWAY".to_owned(),
    })
}

/// Timeout error returned when an HTTP/2 peer does not deliver a complete,
/// valid initial `SETTINGS` preface before the confirmation deadline.
pub(super) fn preface_timeout_error() -> AioductError {
    AioductError::HttpProtocol(HttpProtocolError::Timeout {
        version: Some(HttpProtocolVersion::Http2),
        message: "HTTP/2 peer did not send a SETTINGS preface before deadline".to_owned(),
    })
}
