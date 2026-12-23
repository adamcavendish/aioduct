//! Only explicitly recognized QUIC handshake failures allow a second address.

use std::io::ErrorKind;
use std::sync::Arc;

#[cfg(all(feature = "http3", feature = "rustls"))]
use futures_util::FutureExt;
#[cfg(all(feature = "http3", feature = "rustls"))]
use quinn::ConnectionError;

use super::driver::DriverTermination;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::endpoint;
use super::error::{MappedConnectionError, from_driver_termination, map_connection_error};
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::lifecycle;
use crate::{
    AioductError, HttpProtocolError, HttpProtocolVersion, QuicCloseKind, QuicDriverErrorKind,
};

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) async fn finish_connect(
    mut connecting: endpoint::Connecting,
) -> Result<endpoint::Connection, AioductError> {
    let driver = connecting.driver.clone();
    match lifecycle::until_quinn_ends(&driver, &mut connecting).await {
        Ok(Err(error)) => Err(connect_error(error, driver.outcome())),
        Ok(Ok(connection)) => match driver.outcome() {
            Some(exit) => Err(AioductError::HttpProtocol(from_driver_termination(&exit))),
            None => Ok(connection),
        },
        // A driver can exit after Quinn has already delivered a TLS alert.
        // Check once without waiting for work the driver can no longer do.
        Err(exit) => match connecting.now_or_never() {
            Some(Err(error)) => Err(connect_error(error, Some(exit))),
            _ => Err(AioductError::HttpProtocol(from_driver_termination(&exit))),
        },
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn connect_error(error: ConnectionError, exit: Option<Arc<DriverTermination>>) -> AioductError {
    connect_error_mapped(MappedConnectionError::from(error), exit)
}

pub(super) fn connect_error_mapped(
    error: MappedConnectionError,
    exit: Option<Arc<DriverTermination>>,
) -> AioductError {
    // Local closure can be a consequence of driver failure. Keep a concrete
    // driver cause in that case, and never downgrade a fatal protocol error.
    if let Some(exit) = exit
        && !matches!(*exit, DriverTermination::Finished(_))
        && driver_can_explain_mapped(&error, &exit)
    {
        return AioductError::HttpProtocol(from_driver_termination(&exit));
    }
    AioductError::HttpProtocol(map_connection_error(error))
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn driver_can_explain(error: &ConnectionError, exit: &DriverTermination) -> bool {
    driver_can_explain_mapped(&MappedConnectionError::from(error), exit)
}

pub(super) fn driver_can_explain_mapped(
    error: &MappedConnectionError,
    exit: &DriverTermination,
) -> bool {
    // Quinn's process_conn_events synthesizes this local error when the
    // endpoint channel closes. The pinned version has no dedicated variant.
    // Require the matching driver receipt too. Neither a peer close nor an
    // unrelated local INTERNAL_ERROR should inherit a later socket failure.
    if let (
        MappedConnectionError::TransportError {
            code,
            frame_type: None,
            reason,
        },
        DriverTermination::EndpointLost(_),
    ) = (error, exit)
        && *code == HttpProtocolError::QUIC_INTERNAL_ERROR
        && reason == "endpoint driver future was dropped"
    {
        return true;
    }
    matches!(error, MappedConnectionError::LocallyClosed) || quinn_error_mapped(error)
}

/// RFC 9001 §4.8 maps a TLS alert to CRYPTO_ERROR. Only a locally
/// generated verification failure identifies a bad server. A peer's
/// CONNECTION_CLOSE could instead reject the client's credentials.
pub(crate) fn identity_failure(error: &AioductError) -> bool {
    error
        .http_protocol()
        .and_then(HttpProtocolError::quic_local_crypto_alert)
        .is_some_and(HttpProtocolError::is_tls_certificate_alert)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HandshakeFailure {
    Fatal,
    Peer,
    EndpointLost,
}

impl From<bool> for HandshakeFailure {
    fn from(retryable: bool) -> Self {
        if retryable { Self::Peer } else { Self::Fatal }
    }
}

pub(super) fn retryable(error: &AioductError) -> bool {
    classify(error) != HandshakeFailure::Fatal
}

pub(crate) fn classify(error: &AioductError) -> HandshakeFailure {
    match error.unwrap_context() {
        AioductError::Io(error) => is_retryable_udp_kind(error.kind()).into(),
        AioductError::HttpProtocol(protocol) => match protocol {
            // RFC 9000 §20.1. Only a transport CONNECTION_REFUSED permits fallback.
            // Application codes use a separate namespace, even for the same value.
            HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http3),
                ..
            }
            | HttpProtocolError::QuicClosed {
                kind: QuicCloseKind::Reset,
                ..
            }
            | HttpProtocolError::QuicTransport {
                error_code: HttpProtocolError::QUIC_CONNECTION_REFUSED,
                ..
            } => HandshakeFailure::Peer,
            HttpProtocolError::QuicDriver {
                kind: QuicDriverErrorKind::Io { kind, .. },
                endpoint_lost,
                ..
            } if is_retryable_udp_kind(*kind) => {
                if *endpoint_lost {
                    HandshakeFailure::EndpointLost
                } else {
                    HandshakeFailure::Peer
                }
            }
            _ => HandshakeFailure::Fatal,
        },
        _ => HandshakeFailure::Fatal,
    }
}

fn is_retryable_udp_kind(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::ConnectionRefused | ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable
    )
}

fn quinn_error_mapped(error: &MappedConnectionError) -> bool {
    // RFC 9000 §20.1. Only a transport CONNECTION_REFUSED permits fallback.
    // Application codes use a separate namespace, even for the same value.
    match error {
        MappedConnectionError::TimedOut | MappedConnectionError::Reset => true,
        MappedConnectionError::ConnectionClosed { code, .. }
        | MappedConnectionError::TransportError { code, .. } => {
            *code == HttpProtocolError::QUIC_CONNECTION_REFUSED
        }
        _ => false,
    }
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
mod tests {
    use std::error::Error;
    use std::io;

    use bytes::Bytes;
    use quinn::{ApplicationClose, ConnectionClose, TransportErrorCode};
    use rustls::Error as RustlsError;

    use super::super::error::from_quinn_connection_error;
    use super::*;
    use crate::PeerOrigin;

    #[test]
    fn only_transport_refusal_reset_and_timeout_allow_another_quic_peer() {
        let closed = |error_code| {
            ConnectionError::ConnectionClosed(ConnectionClose {
                error_code,
                frame_type: None,
                reason: Bytes::new(),
            })
        };
        let refused = TransportErrorCode::CONNECTION_REFUSED;
        let crypto = TransportErrorCode::crypto(42);
        for (reason, allowed) in [
            (ConnectionError::TimedOut, true),
            (ConnectionError::Reset, true),
            (closed(refused), true),
            (ConnectionError::TransportError(refused.into()), true),
            (closed(crypto), false),
            (ConnectionError::TransportError(crypto.into()), false),
            (ConnectionError::VersionMismatch, false),
            (ConnectionError::LocallyClosed, false),
            (closed(TransportErrorCode::PROTOCOL_VIOLATION), false),
            (
                ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code: 2u32.into(),
                    reason: Bytes::new(),
                }),
                false,
            ),
        ] {
            let direct = AioductError::HttpProtocol(from_quinn_connection_error(reason.clone()));
            let local_cert_error =
                matches!(&reason, ConnectionError::TransportError(err) if err.code == crypto);
            assert_eq!(identity_failure(&direct), local_cert_error, "{direct}");
            let setup = lifecycle::connection_error(lifecycle::transport_cause(reason.clone()));
            assert_eq!(retryable(&setup), allowed, "{setup}");
            let driver = DriverTermination::Finished(Some(reason));
            assert_eq!(retryable(&direct), allowed, "{direct}");
            assert_eq!(
                retryable(&AioductError::HttpProtocol(from_driver_termination(
                    &driver
                ))),
                allowed
            );
        }
    }

    #[test]
    fn concurrent_driver_failure_preserves_version_mismatch_and_explains_local_close() {
        let exit = Arc::new(DriverTermination::Io(Arc::new(
            ErrorKind::ConnectionRefused.into(),
        )));
        let mismatch = connect_error(ConnectionError::VersionMismatch, Some(exit.clone()));
        assert!(matches!(
            mismatch.http_protocol(),
            Some(HttpProtocolError::QuicClosed {
                kind: QuicCloseKind::VersionMismatch,
                ..
            })
        ));
        assert!(!retryable(&mismatch));
        let local = connect_error(ConnectionError::LocallyClosed, Some(exit));
        assert!(retryable(&local));
        assert_eq!(
            local.http_protocol().and_then(HttpProtocolError::io_kind),
            Some(ErrorKind::ConnectionRefused)
        );
    }

    #[test]
    fn endpoint_loss_explains_only_quinns_local_driver_shutdown() {
        let lost = Arc::new(DriverTermination::EndpointLost(Arc::new(
            DriverTermination::Io(Arc::new(io::Error::from(ErrorKind::PermissionDenied))),
        )));
        let code = TransportErrorCode::INTERNAL_ERROR;
        let mut dropped = ConnectionError::TransportError(code.into());
        let ConnectionError::TransportError(transport) = &mut dropped else {
            unreachable!()
        };
        transport.reason = "endpoint driver future was dropped".into();

        let setup = lifecycle::setup_driver_cause(lost.clone(), Some(dropped.clone()));
        assert!(matches!(
            setup,
            HttpProtocolError::QuicDriver {
                kind: QuicDriverErrorKind::Io {
                    kind: ErrorKind::PermissionDenied,
                    ..
                },
                endpoint_lost: true,
                ..
            }
        ));
        let connecting = connect_error(dropped.clone(), Some(lost.clone()));
        assert_eq!(
            connecting
                .http_protocol()
                .and_then(HttpProtocolError::io_kind),
            Some(ErrorKind::PermissionDenied)
        );
        assert!(!retryable(&connecting));

        let peer = ConnectionError::ConnectionClosed(ConnectionClose {
            error_code: code,
            frame_type: None,
            reason: Bytes::from_static(b"endpoint driver future was dropped"),
        });
        for (reason, exit) in [
            (peer, lost.clone()),
            (ConnectionError::TransportError(code.into()), lost.clone()),
            (
                ConnectionError::TransportError(TransportErrorCode::crypto(42).into()),
                lost,
            ),
            (dropped, Arc::new(DriverTermination::Stopped)),
        ] {
            let expected = from_quinn_connection_error(reason.clone());
            let setup = lifecycle::setup_driver_cause(exit.clone(), Some(reason.clone()));
            assert_eq!(setup, expected);
            let connecting = connect_error(reason, Some(exit));
            assert_eq!(connecting.http_protocol(), Some(&expected));
        }
    }

    #[test]
    fn erased_protocol_errors_remain_fatal_through_udp_and_driver_errors() {
        let causes: [Arc<dyn Error + Send + Sync>; 3] = [
            Arc::new(ConnectionError::VersionMismatch),
            Arc::new(ConnectionError::TransportError(
                TransportErrorCode::crypto(42).into(),
            )),
            Arc::new(RustlsError::NoApplicationProtocol),
        ];
        for cause in causes {
            let direct = io::Error::new(ErrorKind::ConnectionRefused, cause.clone());
            assert!(!retryable(&AioductError::from(direct)));
            let wrapped = io::Error::new(ErrorKind::HostUnreachable, io::Error::other(cause));
            let driver = DriverTermination::Io(Arc::new(wrapped));
            let proto = from_driver_termination(&driver);
            assert!(matches!(
                proto,
                HttpProtocolError::QuicDriver {
                    kind: QuicDriverErrorKind::Protocol,
                    ..
                }
            ));
            assert!(!retryable(&AioductError::HttpProtocol(proto)));
        }
    }

    #[test]
    fn udp_errors_are_classified_at_the_socket_and_through_driver_loss() {
        for (kind, allowed) in [
            (ErrorKind::ConnectionRefused, true),
            (ErrorKind::HostUnreachable, true),
            (ErrorKind::NetworkUnreachable, true),
            (ErrorKind::AddrNotAvailable, false),
            (ErrorKind::PermissionDenied, false),
            (ErrorKind::Other, false),
        ] {
            let io = io::Error::from(kind);
            assert_eq!(retryable(&AioductError::from(io)), allowed);
            let exit = DriverTermination::Io(Arc::new(kind.into()));
            let lost = Arc::new(DriverTermination::EndpointLost(Arc::new(exit)));
            let setup = lifecycle::connection_error(lifecycle::quinn_cause(lost.clone()));
            assert_eq!(retryable(&setup), allowed, "{setup}");
            let dial = AioductError::HttpProtocol(from_driver_termination(&lost));
            assert_eq!(retryable(&dial), allowed);
            for error in [dial, setup] {
                assert_eq!(classify(&error) == HandshakeFailure::EndpointLost, allowed);
            }
        }
        // A custom UDP transport cannot turn a protocol failure into a
        // retryable refusal by wrapping it in a socket error.
        let ConnectionError::TransportError(crypto) =
            ConnectionError::TransportError(TransportErrorCode::crypto(42).into())
        else {
            unreachable!()
        };
        for cause in [
            io::Error::other(crypto.clone()),
            io::Error::other(Arc::new(crypto)),
            io::Error::other(Arc::new(ConnectionError::VersionMismatch)),
            io::Error::other(ConnectionError::TransportError(
                TransportErrorCode::crypto(42).into(),
            )),
            io::Error::other(RustlsError::NoApplicationProtocol),
        ] {
            let wrapped = io::Error::new(ErrorKind::ConnectionRefused, cause);
            assert!(!retryable(&AioductError::from(wrapped)));
        }
        for exit in [
            DriverTermination::Stopped,
            DriverTermination::Finished(None),
        ] {
            assert!(!retryable(&AioductError::HttpProtocol(
                from_driver_termination(&exit)
            )));
        }
        assert!(!retryable(&AioductError::ConnectTimeout));
        assert!(!identity_failure(&AioductError::HttpProtocol(
            HttpProtocolError::QuicTransport {
                origin: PeerOrigin::Remote,
                error_code: 0x100 + 42,
                frame_type: None,
                reason: String::new(),
            }
        )));
    }
}
