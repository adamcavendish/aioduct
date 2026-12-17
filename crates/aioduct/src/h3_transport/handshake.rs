//! Only explicitly recognized QUIC handshake failures allow a second address.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::sync::Arc;

use futures_util::FutureExt;
use h3::error::ConnectionError as H3ConnectionError;
use h3::quic::ConnectionErrorIncoming;
use quinn::{ConnectionError, TransportErrorCode};
use rustls::{AlertDescription, Error as RustlsError};

use super::driver::DriverExit;
use super::{endpoint, lifecycle};
use crate::AioductError;
use crate::error::io_error_contains;

pub(super) async fn finish_connect(
    mut connecting: endpoint::Connecting,
) -> Result<endpoint::Connection, AioductError> {
    let driver = connecting.driver.clone();
    match lifecycle::until_quinn_ends(&driver, &mut connecting).await {
        Ok(Err(error)) => Err(connect_error(error, driver.outcome())),
        Ok(Ok(connection)) => match driver.outcome() {
            Some(exit) => Err(AioductError::Other(Box::new(exit))),
            None => Ok(connection),
        },
        // A driver can exit after Quinn has already delivered a TLS alert.
        // Check once without waiting for work the driver can no longer do.
        Err(exit) => match connecting.now_or_never() {
            Some(Err(error)) => Err(connect_error(error, Some(exit))),
            _ => Err(AioductError::Other(Box::new(exit))),
        },
    }
}

fn connect_error(error: ConnectionError, exit: Option<Arc<DriverExit>>) -> AioductError {
    // Local closure can be a consequence of driver failure. Keep a concrete
    // driver cause in that case, and never downgrade a fatal protocol error.
    if let Some(exit) = exit
        && !matches!(*exit, DriverExit::Finished(_))
        && driver_can_explain(&error, &exit)
    {
        return AioductError::Other(Box::new(exit));
    }
    AioductError::Other(Box::new(error))
}

pub(super) fn driver_can_explain(error: &ConnectionError, exit: &DriverExit) -> bool {
    // Quinn's process_conn_events synthesizes this local error when the
    // endpoint channel closes. The pinned version has no dedicated variant.
    // Require the matching driver receipt too. Neither a peer close nor an
    // unrelated local INTERNAL_ERROR should inherit a later socket failure.
    if let (ConnectionError::TransportError(error), DriverExit::EndpointLost(_)) = (error, exit)
        && error.code == TransportErrorCode::INTERNAL_ERROR
        && error.frame.is_none()
        && error.reason == "endpoint driver future was dropped"
    {
        return true;
    }
    matches!(error, ConnectionError::LocallyClosed) || quinn_error(error)
}

/// RFC 9001 §4.8 maps a TLS alert to CRYPTO_ERROR. Only a locally
/// generated verification failure identifies a bad server. A peer's
/// CONNECTION_CLOSE could instead reject the client's credentials.
pub(crate) fn identity_failure(error: &AioductError) -> bool {
    let AioductError::Other(source) = error else {
        return false;
    };
    let Some(ConnectionError::TransportError(error)) = source.downcast_ref() else {
        return false;
    };
    let Some(alert) = u64::from(error.code)
        .checked_sub(0x100)
        .and_then(|value| u8::try_from(value).ok())
    else {
        return false;
    };
    matches!(
        AlertDescription::from(alert),
        AlertDescription::BadCertificate
            | AlertDescription::UnsupportedCertificate
            | AlertDescription::CertificateRevoked
            | AlertDescription::CertificateExpired
            | AlertDescription::CertificateUnknown
            | AlertDescription::UnknownCA
            | AlertDescription::BadCertificateStatusResponse
            // rustls maps failed certificate signatures to decrypt_error.
            | AlertDescription::DecryptError
            | AlertDescription::AccessDenied
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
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
    match error {
        AioductError::Io(error) => udp_error(error).into(),
        AioductError::Other(source) => {
            // H3 can lose the transport while opening its control streams,
            // after QUIC connected but before we submitted any request.
            if let Some(lifecycle::ConnectionFailure(cause)) = source.downcast_ref() {
                if let H3ConnectionError::Remote(ConnectionErrorIncoming::Undefined(cause)) = cause
                {
                    return retryable_transport(cause.as_ref());
                }
                return matches!(
                    cause,
                    H3ConnectionError::Timeout
                        | H3ConnectionError::Remote(ConnectionErrorIncoming::Timeout)
                )
                .into();
            }
            retryable_transport(source.as_ref())
        }
        _ => HandshakeFailure::Fatal,
    }
}

fn retryable_transport(source: &(dyn Error + 'static)) -> HandshakeFailure {
    if let Some(error) = source.downcast_ref::<ConnectionError>() {
        return quinn_error(error).into();
    }
    // The handshake boxes an Arc. H3 erases the same Arc to a trait object.
    let Some(mut exit) = source
        .downcast_ref::<DriverExit>()
        .or_else(|| source.downcast_ref::<Arc<DriverExit>>().map(Arc::as_ref))
    else {
        return HandshakeFailure::Fatal;
    };
    let endpoint_lost = matches!(exit, DriverExit::EndpointLost(_));
    while let DriverExit::EndpointLost(cause) = exit {
        exit = cause;
    }
    let retryable = match exit {
        DriverExit::Finished(Some(error)) => quinn_error(error),
        DriverExit::Io(error) => udp_error(error),
        _ => false,
    };
    if retryable && endpoint_lost {
        HandshakeFailure::EndpointLost
    } else {
        retryable.into()
    }
}

fn udp_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable
    ) && !io_error_contains::<RustlsError>(error)
        && !io_error_contains::<ConnectionError>(error)
        && !contains_quinn_payload(error, ConnectionError::TransportError)
}

// Quinn exposes the variant but does not re-export quinn-proto's transport
// error type. Infer it from the constructor to match the exact linked type.
fn contains_quinn_payload<E: Error + 'static>(
    error: &io::Error,
    _variant: fn(E) -> ConnectionError,
) -> bool {
    io_error_contains::<E>(error)
}

fn quinn_error(error: &ConnectionError) -> bool {
    // RFC 9000 §20.1. Only a transport CONNECTION_REFUSED permits fallback.
    // Application codes use a separate namespace, even for the same value.
    match error {
        ConnectionError::TimedOut | ConnectionError::Reset => true,
        ConnectionError::ConnectionClosed(close) => {
            close.error_code == TransportErrorCode::CONNECTION_REFUSED
        }
        ConnectionError::TransportError(error) => {
            error.code == TransportErrorCode::CONNECTION_REFUSED
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use quinn::{ApplicationClose, ConnectionClose};

    use super::*;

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
            let direct = AioductError::Other(Box::new(reason.clone()));
            let local_cert_error =
                matches!(&reason, ConnectionError::TransportError(err) if err.code == crypto);
            assert_eq!(identity_failure(&direct), local_cert_error, "{direct}");
            let setup = lifecycle::connection_error(lifecycle::transport_cause(reason.clone()));
            assert_eq!(retryable(&setup), allowed, "{setup}");
            let driver = Arc::new(DriverExit::Finished(Some(reason)));
            assert_eq!(retryable(&direct), allowed, "{direct}");
            assert_eq!(retryable(&AioductError::Other(Box::new(driver))), allowed);
        }
    }

    #[test]
    fn concurrent_driver_failure_preserves_version_mismatch_and_explains_local_close() {
        let exit = Arc::new(DriverExit::Io(Arc::new(
            ErrorKind::ConnectionRefused.into(),
        )));
        let mismatch = connect_error(ConnectionError::VersionMismatch, Some(exit.clone()));
        assert!(matches!(
            mismatch.root_cause().downcast_ref::<ConnectionError>(),
            Some(ConnectionError::VersionMismatch)
        ));
        assert!(!retryable(&mismatch));
        let local = connect_error(ConnectionError::LocallyClosed, Some(exit));
        assert!(retryable(&local));
        assert_eq!(
            local
                .root_cause()
                .downcast_ref::<io::Error>()
                .unwrap()
                .kind(),
            ErrorKind::ConnectionRefused
        );
    }

    #[test]
    fn endpoint_loss_explains_only_quinns_local_driver_shutdown() {
        let lost = Arc::new(DriverExit::EndpointLost(Arc::new(DriverExit::Io(
            Arc::new(io::Error::from(ErrorKind::PermissionDenied)),
        ))));
        let code = TransportErrorCode::INTERNAL_ERROR;
        let mut dropped = ConnectionError::TransportError(code.into());
        let ConnectionError::TransportError(transport) = &mut dropped else {
            unreachable!()
        };
        transport.reason = "endpoint driver future was dropped".into();

        let setup = lifecycle::setup_driver_cause(lost.clone(), Some(dropped.clone()));
        assert!(matches!(
            lifecycle::connection_error_source(&setup).downcast_ref::<DriverExit>(),
            Some(DriverExit::EndpointLost(_))
        ));
        let connecting = connect_error(dropped.clone(), Some(lost.clone()));
        assert_eq!(
            connecting
                .root_cause()
                .downcast_ref::<io::Error>()
                .unwrap()
                .kind(),
            ErrorKind::PermissionDenied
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
            (dropped, Arc::new(DriverExit::Stopped)),
        ] {
            let setup = lifecycle::setup_driver_cause(exit.clone(), Some(reason.clone()));
            assert_eq!(
                lifecycle::connection_error_source(&setup).downcast_ref(),
                Some(&reason)
            );
            let connecting = connect_error(reason.clone(), Some(exit));
            assert_eq!(connecting.root_cause().downcast_ref(), Some(&reason));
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
            assert!(!retryable(&AioductError::Io(direct)));
            let wrapped = io::Error::new(ErrorKind::HostUnreachable, io::Error::other(cause));
            let driver = Arc::new(DriverExit::Io(Arc::new(wrapped)));
            assert!(!retryable(&AioductError::Other(Box::new(driver))));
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
            assert_eq!(retryable(&AioductError::Io(io)), allowed);
            let exit = DriverExit::Io(Arc::new(kind.into()));
            let lost = Arc::new(DriverExit::EndpointLost(Arc::new(exit)));
            let setup = lifecycle::connection_error(lifecycle::quinn_cause(lost.clone()));
            assert_eq!(retryable(&setup), allowed, "{setup}");
            let dial = AioductError::Other(Box::new(lost));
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
            assert!(!retryable(&AioductError::Io(wrapped)));
        }
        for exit in [DriverExit::Stopped, DriverExit::Finished(None)] {
            assert!(!retryable(&AioductError::Other(Box::new(Arc::new(exit)))));
        }
        assert!(!retryable(&AioductError::ConnectTimeout));
    }
}
