//! Only explicitly recognized QUIC handshake failures allow a second address.

#[cfg(all(feature = "http3", feature = "rustls"))]
use std::future::Future;
use std::io::ErrorKind;

#[cfg(all(feature = "http3", feature = "rustls"))]
use futures_util::FutureExt;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
use quinn_proto::ConnectionError;

use super::error::{from_driver_termination, map_connection_error};
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::lifecycle::{self, AsQuicConnection};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::QuicConnectErrorKind;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::quic::driver_state::Driver;
use crate::quic::driver_state::{DriverTermination, MappedConnectionClose};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::quic::{
    LocalQuicConnecting, LocalQuicConnection, QuicConnecting, QuicConnection, QuicZeroRttAccepted,
};
use crate::{
    AioductError, HttpProtocolError, HttpProtocolVersion, QuicCloseKind, QuicDriverErrorKind,
};

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) trait ModeQuicConnecting:
    Future<Output = Result<Self::Connection, ConnectionError>> + Unpin + Sized
{
    type Connection: AsQuicConnection;

    fn driver(&self) -> &Driver;

    fn into_0rtt(self) -> Result<(Self::Connection, QuicZeroRttAccepted), Self>;
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl ModeQuicConnecting for QuicConnecting {
    type Connection = QuicConnection;

    fn driver(&self) -> &Driver {
        QuicConnecting::driver(self)
    }

    fn into_0rtt(self) -> Result<(Self::Connection, QuicZeroRttAccepted), Self> {
        QuicConnecting::into_0rtt(self)
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl ModeQuicConnecting for LocalQuicConnecting {
    type Connection = LocalQuicConnection;

    fn driver(&self) -> &Driver {
        LocalQuicConnecting::driver(self)
    }

    fn into_0rtt(self) -> Result<(Self::Connection, QuicZeroRttAccepted), Self> {
        LocalQuicConnecting::into_0rtt(self)
    }
}

/// Outcome of establishing a QUIC connection when 0-RTT early data is enabled.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) enum ConnectedQuicHandshake<Conn> {
    ZeroRtt {
        connection: Conn,
        accepted: QuicZeroRttAccepted,
    },
    OneRtt(Conn),
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) async fn finish_connect<C: ModeQuicConnecting>(
    mut connecting: C,
) -> Result<C::Connection, AioductError> {
    let driver = connecting.driver().clone();
    match lifecycle::until_driver_ends(&driver, &mut connecting).await {
        Ok(Err(error)) => Err(connect_error(error, driver.outcome().as_deref())),
        Ok(Ok(connection)) => match driver.outcome() {
            Some(exit) => Err(AioductError::HttpProtocol(lifecycle::setup_driver_cause(
                &exit,
                connection.as_quic().close_reason(),
            ))),
            None => {
                verify_h3_alpn(connection.as_quic()).map_err(AioductError::HttpProtocol)?;
                Ok(connection)
            }
        },
        // A driver can exit after QUIC has already delivered a TLS alert.
        // Check once without waiting for work the driver can no longer do.
        Err(exit) => match connecting.now_or_never() {
            Some(Err(error)) => Err(connect_error(error, Some(&exit))),
            Some(Ok(connection)) => Err(AioductError::HttpProtocol(lifecycle::setup_driver_cause(
                &exit,
                connection.as_quic().close_reason(),
            ))),
            None => Err(AioductError::HttpProtocol(from_driver_termination(&exit))),
        },
    }
}

/// Attempt to promote `connecting` into a 0-RTT connection immediately; falls
/// back transparently to 1-RTT [`finish_connect`] when 0-RTT keys are absent
/// or already rejected.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) async fn finish_connect_0rtt<C: ModeQuicConnecting>(
    connecting: C,
) -> Result<ConnectedQuicHandshake<C::Connection>, AioductError> {
    match connecting.into_0rtt() {
        Ok((connection, accepted)) => {
            let driver = connection.as_quic().driver().clone();
            if let Some(exit) = driver.outcome() {
                connection.as_quic().close(
                    quinn_proto::VarInt::from_u32(HttpProtocolError::H3_NO_ERROR as u32),
                    b"H3 0-RTT driver exited",
                );
                return Err(AioductError::HttpProtocol(lifecycle::setup_driver_cause(
                    &exit,
                    connection.as_quic().close_reason(),
                )));
            }
            Ok(ConnectedQuicHandshake::ZeroRtt {
                connection,
                accepted,
            })
        }
        Err(connecting) => finish_connect(connecting)
            .await
            .map(ConnectedQuicHandshake::OneRtt),
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn check_h3_alpn(
    connection: &QuicConnection,
) -> Result<(), crate::h3_proto::error::H3ConnectionClose> {
    //= references/rfc/rfc9114.txt#section-3.2
    //# During connection establishment, HTTP/3 support is indicated by
    //# selecting the ALPN token "h3" in the TLS handshake.
    //
    //= references/rfc/rfc7838.txt#section-2.4
    //# If the connection to the alternative
    //# service does not negotiate the expected protocol (for example, ALPN
    //# fails to negotiate h2, or an Upgrade request to h2c is not accepted),
    //# the connection to the alternative service MUST be considered to have
    //# failed.
    let negotiated = connection.alpn_protocol();
    if negotiated.as_deref() == Some(b"h3") {
        return Ok(());
    }
    let message = match negotiated {
        Some(protocol) => format!(
            "QUIC handshake negotiated non-HTTP/3 ALPN {:?}",
            String::from_utf8_lossy(&protocol)
        ),
        None => "QUIC handshake completed without negotiating HTTP/3 ALPN".to_owned(),
    };
    // RFC 9001 §8.1 prescribes closing with CRYPTO_ERROR(no_application_protocol)
    // (0x0178) when ALPN negotiation fails; `quinn_proto::Connection::close`
    // emits application-layer close frames, so fail closed with
    // `H3_GENERAL_PROTOCOL_ERROR` (0x101).
    Err(crate::h3_proto::error::H3ConnectionClose::new(
        crate::h3_proto::error::H3ErrorCode::H3_GENERAL_PROTOCOL_ERROR,
        message,
    ))
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn verify_h3_alpn(connection: &QuicConnection) -> Result<(), HttpProtocolError> {
    let Err(close) = check_h3_alpn(connection) else {
        return Ok(());
    };
    connection.close(
        quinn_proto::VarInt::from_u32(close.code.value() as u32),
        b"unexpected ALPN",
    );
    Err(close.into_protocol_error())
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn connect_error(error: ConnectionError, exit: Option<&DriverTermination>) -> AioductError {
    connect_error_mapped(MappedConnectionClose::from(error), exit)
}

pub(super) fn connect_error_mapped(
    error: MappedConnectionClose,
    exit: Option<&DriverTermination>,
) -> AioductError {
    // Local closure can be a consequence of driver failure. Keep a concrete
    // driver cause in that case, and never downgrade a fatal protocol error.
    if let Some(exit) = exit
        && !matches!(exit, DriverTermination::Finished(_))
        && driver_can_explain_mapped(&error)
    {
        return AioductError::HttpProtocol(from_driver_termination(exit));
    }
    AioductError::HttpProtocol(map_connection_error(error))
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(all(feature = "http3", feature = "rustls"), feature = "__fuzz")
))]
#[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(dead_code))]
pub(super) fn driver_can_explain(error: &ConnectionError) -> bool {
    driver_can_explain_mapped(&MappedConnectionClose::from(error))
}

pub(super) fn driver_can_explain_mapped(error: &MappedConnectionClose) -> bool {
    // Only local closure or retryable peer refusal/timeout/reset can be
    // superseded by a concurrent driver failure; fatal protocol/crypto errors
    // are never masked.
    matches!(error, MappedConnectionClose::LocallyClosed) || quic_error_mapped(error)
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

/// Returns `true` when a local address-family or remote-address error allows
/// trying another QUIC candidate or falling back to TCP on an opportunistic
/// `Alt-Svc` route without isolating the peer endpoint.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) fn is_local_candidate_retryable(error: &AioductError) -> bool {
    match error.unwrap_context() {
        AioductError::Io(io_err) => {
            super::endpoint::is_family_unavailable(io_err.kind(), io_err.raw_os_error())
        }
        AioductError::HttpProtocol(HttpProtocolError::QuicConnect {
            kind: QuicConnectErrorKind::InvalidRemoteAddress,
            ..
        }) => true,
        _ => false,
    }
}

/// Returns `true` when a single QUIC candidate failure permits trying another
/// address or falling back to TCP on an opportunistic `Alt-Svc` route.
///
/// Includes transport-retryable peer/UDP errors plus per-candidate address or
/// local address-family unavailability (`AddrNotAvailable`, `Unsupported`,
/// `EAFNOSUPPORT`/`EPROTONOSUPPORT`, `InvalidRemoteAddress`), while keeping
/// TLS certificate, identity, ALPN, config, and protocol errors fatal.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn is_candidate_retryable(error: &AioductError) -> bool {
    retryable(error) || is_local_candidate_retryable(error)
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

fn quic_error_mapped(error: &MappedConnectionClose) -> bool {
    // RFC 9000 §20.1. Only a transport CONNECTION_REFUSED permits fallback.
    // Application codes use a separate namespace, even for the same value.
    match error {
        MappedConnectionClose::TimedOut | MappedConnectionClose::Reset => true,
        MappedConnectionClose::ConnectionClosed { code, .. }
        | MappedConnectionClose::TransportError { code, .. } => {
            *code == HttpProtocolError::QUIC_CONNECTION_REFUSED
        }
        _ => false,
    }
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
mod tests {
    use std::error::Error;
    use std::io;
    use std::sync::Arc;

    use bytes::Bytes;
    use quinn_proto::{ApplicationClose, ConnectionClose, TransportErrorCode};
    use rustls::Error as RustlsError;

    use super::super::error::from_quic_connection_error;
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
            let direct = AioductError::HttpProtocol(from_quic_connection_error(reason.clone()));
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
        let exit = DriverTermination::Io(ErrorKind::ConnectionRefused.into());
        let mismatch = connect_error(ConnectionError::VersionMismatch, Some(&exit));
        assert!(matches!(
            mismatch.http_protocol(),
            Some(HttpProtocolError::QuicClosed {
                kind: QuicCloseKind::VersionMismatch,
                ..
            })
        ));
        assert!(!retryable(&mismatch));
        let local = connect_error(ConnectionError::LocallyClosed, Some(&exit));
        assert!(retryable(&local));
        assert_eq!(
            local.http_protocol().and_then(HttpProtocolError::io_kind),
            Some(ErrorKind::ConnectionRefused)
        );
    }

    #[test]
    fn endpoint_loss_explains_only_local_shutdown_and_preserves_protocol_errors() {
        let lost = DriverTermination::EndpointLost(Arc::new(DriverTermination::Io(
            io::Error::from(ErrorKind::PermissionDenied),
        )));
        let local = ConnectionError::LocallyClosed;

        let setup = lifecycle::setup_driver_cause(&lost, Some(local.clone()));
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
        let connecting = connect_error(local, Some(&lost));
        assert_eq!(
            connecting
                .http_protocol()
                .and_then(HttpProtocolError::io_kind),
            Some(ErrorKind::PermissionDenied)
        );
        assert!(!retryable(&connecting));

        let code = TransportErrorCode::INTERNAL_ERROR;
        let peer = ConnectionError::ConnectionClosed(ConnectionClose {
            error_code: code,
            frame_type: None,
            reason: Bytes::from_static(b"peer internal error"),
        });
        for reason in [
            peer,
            ConnectionError::TransportError(code.into()),
            ConnectionError::TransportError(TransportErrorCode::crypto(42).into()),
        ] {
            let expected = from_quic_connection_error(reason.clone());
            let setup = lifecycle::setup_driver_cause(&lost, Some(reason.clone()));
            assert_eq!(setup, expected);
            let connecting = connect_error(reason, Some(&lost));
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
            let driver = DriverTermination::Io(wrapped);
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
            let exit = DriverTermination::Io(kind.into());
            let lost = DriverTermination::EndpointLost(Arc::new(exit));
            let setup = lifecycle::connection_error(lifecycle::driver_cause(&lost));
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

    #[cfg(feature = "tokio")]
    async fn run_alpn_handshake(
        server_alpn: Vec<Vec<u8>>,
        client_alpn: Option<Vec<Vec<u8>>>,
    ) -> (AioductError, Option<quinn_proto::ConnectionError>) {
        aioduct_test_server::tls::install_crypto_provider();
        let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert_der.clone()).unwrap();
        let provider = crate::tls::crypto_provider();

        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
            .unwrap();
        server_tls.alpn_protocols = server_alpn;
        let server_cfg = aioduct_test_server::h3::ServerConfig::with_crypto(Arc::new(
            aioduct_test_server::h3::QuicServerConfig::try_from(server_tls).unwrap(),
        ));
        let server_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let server = aioduct_test_server::h3::Endpoint::new(
            aioduct_test_server::h3::EndpointConfig::default(),
            Some(server_cfg),
            server_sock,
            Arc::new(aioduct_test_server::h3::TokioServerRuntime),
        )
        .unwrap();

        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client_cfg = match client_alpn {
            Some(alpns) => {
                client_tls.alpn_protocols = alpns;
                quinn_proto::ClientConfig::new(Arc::new(
                    quinn_proto::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
                ))
            }
            None => {
                client_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                super::super::quic_client_config(Arc::new(client_tls)).unwrap()
            }
        };

        let runtime: Arc<dyn crate::quic::QuicRuntime> =
            Arc::new(crate::quic::RuntimePollQuic::<crate::runtime::TokioRuntime>::new());
        let client_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut client = crate::quic::QuicEndpoint::new(
            quinn_proto::EndpointConfig::default(),
            Arc::from(runtime.wrap_udp_socket(client_sock).unwrap()),
            runtime,
        );
        client.set_default_client_config(client_cfg);

        let server_task = tokio::spawn(async move {
            let incoming = server.accept().await?;
            let conn = incoming.await.ok()?;
            Some(conn.closed().await)
        });

        let connecting = client.connect(server_addr, "localhost").unwrap();
        let err = finish_connect(connecting)
            .await
            .expect_err("non-h3 ALPN handshake must fail");
        let peer_close = tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
            .await
            .unwrap()
            .unwrap();
        (err, peer_close)
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn finish_connect_rejects_missing_or_non_h3_alpn_as_fatal_protocol_error() {
        //= references/rfc/rfc9114.txt#section-3.2
        //= type=test
        //# During connection establishment, HTTP/3 support is indicated by
        //# selecting the ALPN token "h3" in the TLS handshake.
        //
        //= references/rfc/rfc7838.txt#section-2.4
        //= type=test
        //# If the connection to the alternative
        //# service does not negotiate the expected protocol (for example, ALPN
        //# fails to negotiate h2, or an Upgrade request to h2c is not accepted),
        //# the connection to the alternative service MUST be considered to have
        //# failed.
        for (server_alpn, client_alpn) in [
            (vec![], Some(vec![])),
            (vec![b"hq-29".to_vec()], Some(vec![b"hq-29".to_vec()])),
        ] {
            let (err, peer_close) = run_alpn_handshake(server_alpn, client_alpn).await;
            assert!(
                matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::Http3Connection {
                        origin: PeerOrigin::Local,
                        code: Some(HttpProtocolError::H3_GENERAL_PROTOCOL_ERROR),
                        ..
                    })
                ),
                "expected local H3_GENERAL_PROTOCOL_ERROR, got {err:?}"
            );
            assert_eq!(classify(&err), HandshakeFailure::Fatal);
            assert!(
                matches!(
                    peer_close,
                    Some(ConnectionError::ApplicationClosed(ApplicationClose {
                        error_code,
                        ..
                    })) if error_code.into_inner() == HttpProtocolError::H3_GENERAL_PROTOCOL_ERROR
                ),
                "expected peer to observe H3_GENERAL_PROTOCOL_ERROR close, got {peer_close:?}"
            );
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn quic_client_config_never_negotiates_h2_or_missing_alpn_over_quic() {
        for server_alpn in [vec![b"h2".to_vec()], vec![]] {
            let (err, peer_close) = run_alpn_handshake(server_alpn, None).await;
            assert_eq!(classify(&err), HandshakeFailure::Fatal);
            assert!(
                matches!(
                    err.http_protocol(),
                    Some(HttpProtocolError::QuicTransport {
                        error_code: 0x0178,
                        ..
                    })
                ),
                "expected TLS ALPN no_application_protocol (0x0178) rejection, got {err:?}"
            );
            assert!(
                peer_close.is_none(),
                "server must not accept a QUIC connection without h3 ALPN: {peer_close:?}"
            );
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn tokio_h3_ready_crypto_error_survives_concurrent_udp_refusal() {
        aioduct_test_server::tls::install_crypto_provider();
        let tls = crate::tls::RustlsConnector::with_webpki_roots();
        let config = super::super::quic_client_config(tls.config().clone()).unwrap();
        let server = super::super::test_peer::endpoint::<crate::runtime::TokioRuntime>(16, 16);
        let remote = server.local_addr().unwrap();
        let runtime: Arc<dyn crate::quic::QuicRuntime> =
            Arc::new(crate::quic::RuntimePollQuic::<crate::runtime::TokioRuntime>::new());
        let sock: Arc<dyn crate::quic::H3UdpSocket> = Arc::from(
            runtime
                .wrap_udp_socket(std::net::UdpSocket::bind((remote.ip(), 0)).unwrap())
                .unwrap(),
        );
        let mut client =
            crate::quic::QuicEndpoint::new(quinn_proto::EndpointConfig::default(), sock, runtime);
        client.set_default_client_config(config);
        let connecting = client.connect(remote, "localhost").unwrap();
        // Leave Connecting unpolled until the peer sees the certificate alert.
        let peer_error = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            server.accept().await.unwrap().await.unwrap_err()
        })
        .await
        .unwrap();
        assert!(
            matches!(peer_error, quinn_proto::ConnectionError::ConnectionClosed(c) if (0x100..0x200).contains(&u64::from(c.error_code)))
        );
        assert!(connecting.driver().outcome().is_none());
        client
            .driver()
            .record_io(io::Error::from(ErrorKind::ConnectionRefused));
        let error = finish_connect(connecting).await.unwrap_err();
        assert_eq!(
            classify(&error),
            HandshakeFailure::Fatal,
            "retryable TLS failure: {error:?}"
        );
        assert!(matches!(
            error.http_protocol(),
            Some(HttpProtocolError::QuicTransport {
                origin: PeerOrigin::Local,
                error_code,
                ..
            }) if (0x100..0x200).contains(error_code)
        ));
    }

    #[test]
    fn setup_preserves_a_fatal_quic_close_in_either_driver_poll_order() {
        let driver = crate::quic::driver_state::Driver::endpoint();
        driver.record_for_test(DriverTermination::Io(ErrorKind::ConnectionRefused.into()));
        let exit = driver.outcome().unwrap();
        let crypto = ConnectionError::TransportError(TransportErrorCode::crypto(42).into());
        for cause in [
            lifecycle::setup_driver_cause(&exit, Some(crypto.clone())),
            lifecycle::prefer_driver_cause(lifecycle::transport_cause(crypto), &driver),
        ] {
            let error = lifecycle::connection_error(cause);
            assert!(!super::super::permits_tcp_fallback(&error));
            assert!(matches!(
                error.http_protocol(),
                Some(HttpProtocolError::QuicTransport {
                    origin: PeerOrigin::Local,
                    error_code,
                    ..
                }) if *error_code == u64::from(TransportErrorCode::crypto(42))
            ));
        }
        let local = lifecycle::setup_driver_cause(&exit, Some(ConnectionError::LocallyClosed));
        assert!(super::super::permits_tcp_fallback(
            &lifecycle::connection_error(local)
        ));
    }

    #[test]
    fn candidate_retryable_allows_address_family_unavailability_but_keeps_tls_and_protocol_fatal() {
        for retryable_err in [
            AioductError::Io(crate::error::IoError::new(
                ErrorKind::AddrNotAvailable,
                "no compatible HTTP/3 addresses found",
            )),
            AioductError::Io(crate::error::IoError::new(
                ErrorKind::Unsupported,
                "address family unsupported",
            )),
            AioductError::HttpProtocol(HttpProtocolError::QuicConnect {
                kind: QuicConnectErrorKind::InvalidRemoteAddress,
                message: "invalid remote address".to_owned(),
            }),
        ] {
            assert!(
                is_candidate_retryable(&retryable_err),
                "expected candidate-retryable: {retryable_err:?}"
            );
            assert!(
                super::super::permits_tcp_fallback(&retryable_err),
                "expected TCP fallback permission: {retryable_err:?}"
            );
        }

        for fatal_err in [
            AioductError::HttpProtocol(from_quic_connection_error(
                ConnectionError::TransportError(TransportErrorCode::crypto(42).into()),
            )),
            AioductError::HttpProtocol(from_quic_connection_error(
                ConnectionError::TransportError(TransportErrorCode::crypto(120).into()),
            )),
            AioductError::HttpProtocol(from_quic_connection_error(
                ConnectionError::VersionMismatch,
            )),
            AioductError::Io(crate::error::IoError::new(
                ErrorKind::PermissionDenied,
                "permission denied",
            )),
            AioductError::InvalidConfig {
                field: "tls_sni",
                message: "SNI required".to_owned(),
            },
        ] {
            assert!(
                !is_candidate_retryable(&fatal_err),
                "expected fatal candidate error: {fatal_err:?}"
            );
            assert!(
                !super::super::permits_tcp_fallback(&fatal_err),
                "expected fatal non-fallback error: {fatal_err:?}"
            );
        }
    }
}
