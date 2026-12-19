//! Boundary converters from `quinn`, `h3`, and internal QUIC driver states
//! into portable value-typed [`HttpProtocolError`].

use std::error::Error;
use std::io;

use h3::error::{ConnectionError as H3ConnectionError, LocalError, StreamError};
use h3::quic::ConnectionErrorIncoming;
use quinn::{ConnectError, ConnectionError as QuinnConnectionError};
use rustls::Error as RustlsError;

use super::driver::DriverTermination;
use super::quinn_adapter::UnexpectedPushStreamError;
use crate::error::io_error_contains;
use crate::{
    HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicCloseKind, QuicConnectErrorKind,
    QuicDriverErrorKind,
};

pub(super) fn from_quinn_connect_error(error: ConnectError) -> HttpProtocolError {
    let message = error.to_string();
    let kind = match error {
        ConnectError::EndpointStopping => QuicConnectErrorKind::EndpointStopping,
        ConnectError::CidsExhausted => QuicConnectErrorKind::CidsExhausted,
        ConnectError::InvalidServerName(_) => QuicConnectErrorKind::InvalidServerName,
        ConnectError::InvalidRemoteAddress(_) => QuicConnectErrorKind::InvalidRemoteAddress,
        ConnectError::NoDefaultClientConfig => QuicConnectErrorKind::NoDefaultClientConfig,
        ConnectError::UnsupportedVersion => QuicConnectErrorKind::UnsupportedVersion,
    };
    HttpProtocolError::QuicConnect { kind, message }
}

pub(super) fn from_quinn_connection_error(error: QuinnConnectionError) -> HttpProtocolError {
    match error {
        QuinnConnectionError::TimedOut => HttpProtocolError::Timeout {
            version: Some(HttpProtocolVersion::Http3),
            message: "timed out".to_owned(),
        },
        QuinnConnectionError::ApplicationClosed(close) => {
            let code = close.error_code.into_inner();
            let reason = String::from_utf8_lossy(&close.reason);
            let message = if reason.is_empty() {
                format!("closed by peer (code 0x{code:x})")
            } else {
                format!("closed by peer: {reason}")
            };
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(code),
                message,
            }
        }
        QuinnConnectionError::TransportError(err) => HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Local,
            error_code: u64::from(err.code),
            frame_type: err.frame.map(|frame| frame.to_string()),
            reason: err.reason,
        },
        QuinnConnectionError::ConnectionClosed(close) => HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Remote,
            error_code: u64::from(close.error_code),
            frame_type: close.frame_type.map(|frame| frame.to_string()),
            reason: String::from_utf8_lossy(&close.reason).into_owned(),
        },
        QuinnConnectionError::Reset => HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::Reset,
            message: "reset by peer".to_owned(),
        },
        QuinnConnectionError::VersionMismatch => HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::VersionMismatch,
            message: "peer doesn't implement any supported version".to_owned(),
        },
        QuinnConnectionError::LocallyClosed => HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::LocallyClosed,
            message: "closed".to_owned(),
        },
        QuinnConnectionError::CidsExhausted => HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::CidsExhausted,
            message: "CIDs exhausted".to_owned(),
        },
    }
}

pub(super) fn from_driver_termination(mut exit: &DriverTermination) -> HttpProtocolError {
    let endpoint_lost = matches!(exit, DriverTermination::EndpointLost(_));
    while let DriverTermination::EndpointLost(cause) = exit {
        exit = cause;
    }
    match exit {
        DriverTermination::Finished(Some(reason)) => {
            if endpoint_lost {
                HttpProtocolError::QuicDriver {
                    kind: QuicDriverErrorKind::Protocol,
                    endpoint_lost: true,
                    message: format!("QUIC endpoint driver stopped: {reason}"),
                }
            } else {
                from_quinn_connection_error(reason.clone())
            }
        }
        DriverTermination::Finished(None) => HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Stopped,
            endpoint_lost,
            message: if endpoint_lost {
                "QUIC endpoint driver finished".to_owned()
            } else {
                "QUIC driver finished".to_owned()
            },
        },
        DriverTermination::Io(io_err) => {
            let kind = if io_error_embeds_protocol_error(io_err) {
                QuicDriverErrorKind::Protocol
            } else {
                QuicDriverErrorKind::Io {
                    kind: io_err.kind(),
                    os_code: io_err.raw_os_error(),
                }
            };
            let message = if endpoint_lost {
                format!("QUIC endpoint driver stopped: QUIC driver I/O error: {io_err}")
            } else {
                format!("QUIC driver I/O error: {io_err}")
            };
            HttpProtocolError::QuicDriver {
                kind,
                endpoint_lost,
                message,
            }
        }
        DriverTermination::Stopped => HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Stopped,
            endpoint_lost,
            message: if endpoint_lost {
                "QUIC endpoint driver stopped before completion".to_owned()
            } else {
                "QUIC driver stopped before completion".to_owned()
            },
        },
        DriverTermination::EndpointLost(_) => {
            unreachable!("EndpointLost chain was fully unwrapped above")
        }
    }
}

pub(super) fn from_h3_connection_error(error: H3ConnectionError) -> HttpProtocolError {
    match error {
        H3ConnectionError::Timeout => HttpProtocolError::Timeout {
            version: Some(HttpProtocolVersion::Http3),
            message: "HTTP/3 connection timed out".to_owned(),
        },
        H3ConnectionError::Local { error } => match error {
            LocalError::Application { code, reason, .. } => HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(code.value()),
                message: if reason.is_empty() {
                    format!("local HTTP/3 error ({code})")
                } else {
                    reason
                },
            },
            LocalError::Closing { .. } => HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: None,
                message: "HTTP/3 connection closing locally".to_owned(),
            },
            other => HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: None,
                message: format!("{other:?}"),
            },
        },
        H3ConnectionError::Remote(incoming) => match incoming {
            ConnectionErrorIncoming::ApplicationClose { error_code } => {
                HttpProtocolError::Http3Connection {
                    origin: PeerOrigin::Remote,
                    code: Some(error_code),
                    message: format!(
                        "remote application close ({})",
                        h3::error::Code::from(error_code)
                    ),
                }
            }
            ConnectionErrorIncoming::Timeout => HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http3),
                message: "HTTP/3 connection timed out".to_owned(),
            },
            ConnectionErrorIncoming::InternalError(message) => HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Local,
                code: Some(HttpProtocolError::H3_INTERNAL_ERROR),
                message,
            },
            ConnectionErrorIncoming::Undefined(source) => {
                if let Some(quinn_err) = source.downcast_ref::<QuinnConnectionError>() {
                    from_quinn_connection_error(quinn_err.clone())
                } else if source.downcast_ref::<UnexpectedPushStreamError>().is_some() {
                    HttpProtocolError::Http3Connection {
                        origin: PeerOrigin::Local,
                        code: Some(HttpProtocolError::H3_ID_ERROR),
                        message: source.to_string(),
                    }
                } else {
                    HttpProtocolError::Http3Connection {
                        origin: PeerOrigin::Remote,
                        code: None,
                        message: source.to_string(),
                    }
                }
            }
        },
        other => HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Local,
            code: None,
            message: other.to_string(),
        },
    }
}

pub(super) fn from_h3_stream_error(error: StreamError) -> HttpProtocolError {
    match error {
        StreamError::ConnectionError(cause) => from_h3_connection_error(cause),
        StreamError::RemoteClosing => HttpProtocolError::Http3GoAway {
            message: "remote is closing the connection".to_owned(),
        },
        StreamError::RemoteTerminate { code } => HttpProtocolError::Http3StreamReset {
            code: code.value(),
            message: format!("remote reset stream ({code})"),
        },
        StreamError::HeaderTooBig {
            actual_size,
            max_size,
        } => HttpProtocolError::HeaderTooLarge {
            version: Some(HttpProtocolVersion::Http3),
            message: format!("header block size {actual_size} exceeds maximum {max_size}"),
        },
        StreamError::StreamError { code, reason } => HttpProtocolError::Http3Stream {
            message: if reason.is_empty() {
                format!("stream error ({code})")
            } else {
                format!("{code}: {reason}")
            },
        },
        StreamError::Undefined(source) => {
            if let Some(unsent) = source.downcast_ref::<super::quinn_adapter::Unsent>() {
                unsent.0.clone()
            } else if let Some(write_err) = source.downcast_ref::<quinn::WriteError>() {
                match write_err {
                    quinn::WriteError::ConnectionLost(cause) => {
                        from_quinn_connection_error(cause.clone())
                    }
                    quinn::WriteError::Stopped(code) => HttpProtocolError::Http3StreamReset {
                        code: code.into_inner(),
                        message: source.to_string(),
                    },
                    _ => HttpProtocolError::Http3Stream {
                        message: source.to_string(),
                    },
                }
            } else if let Some(read_err) = source.downcast_ref::<quinn::ReadError>() {
                match read_err {
                    quinn::ReadError::ConnectionLost(cause) => {
                        from_quinn_connection_error(cause.clone())
                    }
                    quinn::ReadError::Reset(code) => HttpProtocolError::Http3StreamReset {
                        code: code.into_inner(),
                        message: source.to_string(),
                    },
                    _ => HttpProtocolError::Http3Stream {
                        message: source.to_string(),
                    },
                }
            } else {
                HttpProtocolError::Http3Stream {
                    message: source.to_string(),
                }
            }
        }
        other => HttpProtocolError::Http3Stream {
            message: other.to_string(),
        },
    }
}

pub(super) fn from_quinn_stopped_error(error: quinn::StoppedError) -> HttpProtocolError {
    match error {
        quinn::StoppedError::ConnectionLost(cause) => from_quinn_connection_error(cause),
        quinn::StoppedError::ZeroRttRejected => HttpProtocolError::Http3Stream {
            message: "0-RTT rejected".to_owned(),
        },
    }
}

/// Returns `true` when an `io::Error` carries a wrapped TLS or QUIC protocol error
/// (for example from a custom `H3UdpSocketFactory`). Such errors must never be
/// downgraded to a retryable UDP socket error.
pub(super) fn io_error_embeds_protocol_error(error: &io::Error) -> bool {
    io_error_contains::<RustlsError>(error)
        || io_error_contains::<QuinnConnectionError>(error)
        || contains_quinn_payload(error, QuinnConnectionError::TransportError)
}

// Quinn exposes the variant but does not re-export quinn-proto's transport
// error type. Infer it from the constructor to match the exact linked type.
fn contains_quinn_payload<E: Error + 'static>(
    error: &io::Error,
    _variant: fn(E) -> QuinnConnectionError,
) -> bool {
    io_error_contains::<E>(error)
}
