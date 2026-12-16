//! Only explicitly recognized QUIC handshake failures allow a second address.

use std::error::Error;
use std::io::{self, ErrorKind};
use std::sync::Arc;

use futures_util::FutureExt;
use h3::error::ConnectionError as H3ConnectionError;
use h3::quic::ConnectionErrorIncoming;
use quinn::{ConnectionError, TransportErrorCode};
use rustls::Error as RustlsError;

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
        && driver_can_explain(&error)
    {
        return AioductError::Other(Box::new(exit));
    }
    AioductError::Other(Box::new(error))
}

pub(super) fn driver_can_explain(error: &ConnectionError) -> bool {
    matches!(error, ConnectionError::LocallyClosed) || quinn_error(error)
}

pub(super) fn retryable(error: &AioductError) -> bool {
    match error {
        AioductError::Io(error) => udp_error(error),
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
                );
            }
            retryable_transport(source.as_ref())
        }
        _ => false,
    }
}

fn retryable_transport(source: &(dyn Error + 'static)) -> bool {
    if let Some(error) = source.downcast_ref::<ConnectionError>() {
        return quinn_error(error);
    }
    // The handshake boxes an Arc. H3 erases the same Arc to a trait object.
    let Some(mut exit) = source
        .downcast_ref::<DriverExit>()
        .or_else(|| source.downcast_ref::<Arc<DriverExit>>().map(Arc::as_ref))
    else {
        return false;
    };
    while let DriverExit::EndpointLost(cause) = exit {
        exit = cause;
    }
    match exit {
        DriverExit::Finished(Some(error)) => quinn_error(error),
        DriverExit::Io(error) => udp_error(error),
        _ => false,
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
            assert_eq!(retryable(&AioductError::Other(Box::new(lost))), allowed);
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
