//! Boundary converters from `quinn-proto` and internal QUIC driver states into
//! portable value-typed [`HttpProtocolError`].

#[cfg(all(feature = "http3", feature = "rustls"))]
use std::io;

#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
use quinn_proto::ConnectionError as QuinnConnectionError;
#[cfg(all(feature = "http3", feature = "rustls"))]
use quinn_proto::{ConnectError, TransportError as QuinnTransportError};
#[cfg(all(feature = "http3", feature = "rustls"))]
use rustls::Error as RustlsError;

#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::error::{AioductError, io_error_contains};
use crate::quic::driver_state::{DriverTermination, MappedConnectionClose};
use crate::{
    HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicCloseKind, QuicConnectErrorKind,
    QuicDriverErrorKind,
};

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn from_quic_connect_error(error: ConnectError) -> HttpProtocolError {
    let message = error.to_string();
    let kind = match error {
        ConnectError::EndpointStopping => QuicConnectErrorKind::EndpointStopping,
        ConnectError::CidsExhausted => QuicConnectErrorKind::CidsExhausted,
        ConnectError::InvalidServerName(_) => QuicConnectErrorKind::InvalidServerName,
        ConnectError::InvalidRemoteAddress(_) => QuicConnectErrorKind::InvalidRemoteAddress,
        ConnectError::NoDefaultClientConfig => QuicConnectErrorKind::NoDefaultClientConfig,
        ConnectError::UnsupportedVersion => QuicConnectErrorKind::UnsupportedVersion,
    };
    map_quic_connect_error(kind, message)
}

pub fn map_quic_connect_error(kind: QuicConnectErrorKind, message: String) -> HttpProtocolError {
    HttpProtocolError::QuicConnect { kind, message }
}

pub fn map_connection_error(error: MappedConnectionClose) -> HttpProtocolError {
    match error {
        MappedConnectionClose::TimedOut => HttpProtocolError::Timeout {
            version: Some(HttpProtocolVersion::Http3),
            message: "timed out".to_owned(),
        },
        MappedConnectionClose::ApplicationClosed { code, reason } => {
            let reason = String::from_utf8_lossy(&reason);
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
        MappedConnectionClose::TransportError {
            code,
            frame_type,
            reason,
        } => HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Local,
            error_code: code,
            frame_type,
            reason,
        },
        MappedConnectionClose::ConnectionClosed {
            code,
            frame_type,
            reason,
        } => HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Remote,
            error_code: code,
            frame_type,
            reason: String::from_utf8_lossy(&reason).into_owned(),
        },
        MappedConnectionClose::Reset => HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::Reset,
            message: "reset by peer".to_owned(),
        },
        MappedConnectionClose::VersionMismatch => HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::VersionMismatch,
            message: "peer doesn't implement any supported version".to_owned(),
        },
        MappedConnectionClose::LocallyClosed => HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::LocallyClosed,
            message: "closed".to_owned(),
        },
        MappedConnectionClose::CidsExhausted => HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::CidsExhausted,
            message: "CIDs exhausted".to_owned(),
        },
    }
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
pub fn from_quic_connection_error(error: QuinnConnectionError) -> HttpProtocolError {
    map_connection_error(MappedConnectionClose::from(error))
}

#[cfg(not(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
)))]
pub fn from_quic_connection_error(error: MappedConnectionClose) -> HttpProtocolError {
    map_connection_error(error)
}

pub fn from_driver_termination(mut exit: &DriverTermination) -> HttpProtocolError {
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
                    #[cfg(all(
                        not(target_arch = "wasm32"),
                        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
                    ))]
                    message: format!("QUIC endpoint driver stopped: {reason}"),
                    #[cfg(not(all(
                        not(target_arch = "wasm32"),
                        any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
                    )))]
                    message: format!("QUIC endpoint driver stopped: {reason:?}"),
                }
            } else {
                from_quic_connection_error(reason.clone())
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
            #[cfg(all(feature = "http3", feature = "rustls"))]
            let is_protocol = io_error_embeds_protocol_error(io_err);
            #[cfg(not(all(feature = "http3", feature = "rustls")))]
            let is_protocol = false;
            let kind = if is_protocol {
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

pub fn map_h3_remote_closing(last_stream_id: u64) -> HttpProtocolError {
    HttpProtocolError::Http3GoAway {
        last_stream_id,
        message: "remote is closing the connection".to_owned(),
    }
}

pub fn map_h3_stream_reset(code: u64) -> HttpProtocolError {
    HttpProtocolError::Http3StreamReset {
        code,
        message: "remote reset stream".to_owned(),
    }
}

/// Returns `true` when an `io::Error` carries a wrapped TLS or QUIC protocol error
/// (for example from a custom `H3UdpSocketFactory`). Such errors must never be
/// downgraded to a retryable UDP socket error.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) fn io_error_embeds_protocol_error(error: &io::Error) -> bool {
    io_error_contains::<RustlsError>(error)
        || io_error_contains::<QuinnConnectionError>(error)
        || io_error_contains::<QuinnTransportError>(error)
}

/// Convert an [`AioductError`] into a [`std::io::Error`] suitable for returning
/// from [`super::H3UpgradeIo`]'s [`crate::io::PollRead`] and [`crate::io::PollWrite`] methods.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn h3_error_to_io(error: &AioductError) -> io::Error {
    match error.unwrap_context() {
        AioductError::HttpProtocol(HttpProtocolError::Io { kind, message, .. }) => {
            io::Error::new(*kind, message.clone())
        }
        AioductError::HttpProtocol(HttpProtocolError::Timeout { .. })
        | AioductError::Timeout
        | AioductError::WriteTimeout => io::Error::new(io::ErrorKind::TimedOut, error.to_string()),
        AioductError::HttpProtocol(HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_CONNECT_ERROR,
            ..
        }) => io::Error::new(io::ErrorKind::ConnectionReset, error.to_string()),
        AioductError::HttpProtocol(
            HttpProtocolError::Http3StreamReset { .. }
            | HttpProtocolError::Http3GoAway { .. }
            | HttpProtocolError::Http3Connection { .. },
        ) => io::Error::new(io::ErrorKind::BrokenPipe, error.to_string()),
        AioductError::HttpProtocol(
            HttpProtocolError::ConnectionClosed { message }
            | HttpProtocolError::IncompleteMessage { message },
        ) => io::Error::new(io::ErrorKind::UnexpectedEof, message.clone()),
        AioductError::HttpProtocol(HttpProtocolError::QuicClosed {
            kind: QuicCloseKind::Reset,
            ..
        }) => io::Error::new(io::ErrorKind::ConnectionReset, error.to_string()),
        AioductError::HttpProtocol(HttpProtocolError::QuicClosed { .. }) => {
            io::Error::new(io::ErrorKind::BrokenPipe, error.to_string())
        }
        AioductError::HttpProtocol(HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Io { kind, .. },
            ..
        }) => io::Error::new(*kind, error.to_string()),
        AioductError::Io(io_err) => io::Error::new(io_err.kind(), io_err.message().to_owned()),
        other => io::Error::other(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use quinn_proto::{ApplicationClose, ConnectionError as QuinnConnectionError, VarInt};

    use super::*;
    use crate::h3_transport::lifecycle::{established_driver_cause, setup_driver_cause};

    #[test]
    fn application_closed_varint_clamped_driver_cause_matches_expected() {
        let reason = Bytes::from_static(b"endpoint driver future was dropped");
        for code in [u64::MAX, 1u64 << 62, (1u64 << 62) - 1, 0x100] {
            let clamped = VarInt::from_u64(code).unwrap_or(VarInt::MAX);
            let close_reason = QuinnConnectionError::ApplicationClosed(ApplicationClose {
                error_code: clamped,
                reason: reason.clone(),
            });
            for exit in [
                DriverTermination::Stopped,
                DriverTermination::Finished(None),
            ] {
                let expected = from_driver_termination(&DriverTermination::Finished(Some(
                    close_reason.clone(),
                )));
                assert_eq!(
                    setup_driver_cause(&exit, Some(close_reason.clone())),
                    expected
                );
                assert_eq!(
                    established_driver_cause(&exit, Some(close_reason.clone())),
                    expected
                );
            }
        }
    }
}
