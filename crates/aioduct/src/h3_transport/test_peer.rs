#[cfg(feature = "tokio")]
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aioduct_test_server::tls::TlsCert;
#[cfg(feature = "tokio")]
use bytes::Bytes;

#[cfg(feature = "tokio")]
use super::error::from_driver_termination;
#[cfg(feature = "tokio")]
use crate::AioductError;
#[cfg(feature = "tokio")]
use crate::quic::driver_state::DriverTermination;
use crate::quic::{QuicConnecting, QuicEndpoint, QuicRuntime, RuntimePollQuic};

fn localhost_cert() -> &'static TlsCert {
    static CERT: OnceLock<TlsCert> = OnceLock::new();
    CERT.get_or_init(|| aioduct_test_server::tls::generate_self_signed(&["localhost"]))
}

#[cfg(feature = "tokio")]
pub(crate) fn udp_endpoint_loss() -> AioductError {
    let exit = DriverTermination::Io(ErrorKind::HostUnreachable.into());
    let lost = DriverTermination::EndpointLost(Arc::new(exit));
    AioductError::HttpProtocol(from_driver_termination(&lost))
}

fn matching_client_runtime(server_runtime: &Arc<dyn quinn::Runtime>) -> Arc<dyn QuicRuntime> {
    let name = format!("{server_runtime:?}");
    #[cfg(feature = "smol")]
    if name.contains("Smol") {
        return Arc::new(RuntimePollQuic::<crate::runtime::SmolRuntime>::new());
    }
    #[cfg(feature = "tokio")]
    {
        let _ = name;
        Arc::new(RuntimePollQuic::<crate::runtime::TokioRuntime>::new())
    }
    #[cfg(all(not(feature = "tokio"), feature = "smol"))]
    {
        let _ = name;
        Arc::new(RuntimePollQuic::<crate::runtime::SmolRuntime>::new())
    }
}

/// Paired QUIC test peer: a `quinn::Endpoint` server (for `h3_quinn` server
/// handlers) and an `aioduct` [`QuicEndpoint`] client talking over loopback UDP.
pub(crate) struct TestPeer {
    server: quinn::Endpoint,
    client: QuicEndpoint,
}

impl TestPeer {
    pub(crate) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.server.local_addr()
    }

    pub(crate) fn connect(
        &self,
        addr: SocketAddr,
        name: &str,
    ) -> Result<QuicConnecting, crate::AioductError> {
        super::endpoint::connect_endpoint(&self.client, addr, name)
    }

    pub(crate) fn accept(&self) -> quinn::Accept<'_> {
        self.server.accept()
    }

    pub(crate) fn driver(&self) -> &crate::quic::driver_state::Driver {
        self.client.driver()
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn client(&self) -> &QuicEndpoint {
        &self.client
    }
}

impl std::ops::Deref for TestPeer {
    type Target = quinn::Endpoint;
    fn deref(&self) -> &Self::Target {
        &self.server
    }
}

pub(crate) fn endpoint(
    server_runtime: Arc<dyn quinn::Runtime>,
    uni_credit: u32,
    bidi_credit: u32,
) -> TestPeer {
    endpoint_with_timeout(server_runtime, uni_credit, bidi_credit, None)
}

pub(crate) fn endpoint_with_timeout(
    server_runtime: Arc<dyn quinn::Runtime>,
    uni_credit: u32,
    bidi_credit: u32,
    idle_timeout: Option<std::time::Duration>,
) -> TestPeer {
    endpoint_on(
        server_runtime,
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        uni_credit,
        bidi_credit,
        idle_timeout,
    )
}

pub(crate) fn endpoint_on(
    server_runtime: Arc<dyn quinn::Runtime>,
    server_socket: UdpSocket,
    uni_credit: u32,
    bidi_credit: u32,
    idle_timeout: Option<std::time::Duration>,
) -> TestPeer {
    let client_runtime = matching_client_runtime(&server_runtime);
    endpoint_with_client_runtime(
        server_runtime,
        client_runtime,
        server_socket,
        uni_credit,
        bidi_credit,
        idle_timeout,
    )
}

pub(crate) fn endpoint_with_client_runtime(
    server_runtime: Arc<dyn quinn::Runtime>,
    client_runtime: Arc<dyn QuicRuntime>,
    server_socket: UdpSocket,
    uni_credit: u32,
    bidi_credit: u32,
    idle_timeout: Option<std::time::Duration>,
) -> TestPeer {
    let cert = localhost_cert();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_der.clone()).unwrap();
    let provider = crate::tls::crypto_provider();
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    if let Some(timeout) = idle_timeout {
        transport.max_idle_timeout(Some(timeout.try_into().unwrap()));
    }
    transport.max_concurrent_uni_streams(uni_credit.into());
    transport.max_concurrent_bidi_streams(bidi_credit.into());
    // Keep a request's HEADERS write parkable by a peer that does not read it.
    transport.stream_receive_window(4096u32.into());
    server_cfg.transport_config(Arc::new(transport));

    let server = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        server_socket,
        server_runtime,
    )
    .unwrap();

    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];

    let client_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut client = QuicEndpoint::new(
        quinn_proto::EndpointConfig::default(),
        Arc::from(client_runtime.wrap_udp_socket(client_socket).unwrap()),
        client_runtime,
    );
    let mut client_config = quinn_proto::ClientConfig::new(Arc::new(
        quinn_proto::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
    ));
    let mut client_transport = quinn_proto::TransportConfig::default();
    client_transport.initial_rtt(Duration::from_millis(10));
    client_config.transport_config(Arc::new(client_transport));
    client.set_default_client_config(client_config);

    TestPeer { server, client }
}

#[cfg(feature = "tokio")]
pub(crate) async fn accept_request(
    server: &quinn::Endpoint,
) -> (
    quinn::Connection,
    h3::server::Connection<h3_quinn::Connection, Bytes>,
    h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
) {
    let conn = server.accept().await.unwrap().await.unwrap();
    let mut h3: h3::server::Connection<_, Bytes> =
        h3::server::Connection::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
    let request = h3.accept().await.unwrap().unwrap();
    (conn, h3, request)
}

#[cfg(feature = "tokio")]
pub(crate) async fn accept_sse(
    server: &quinn::Endpoint,
) -> (
    quinn::Connection,
    h3::server::Connection<h3_quinn::Connection, Bytes>,
    aioduct_test_server::h3::H3RequestStream,
) {
    let (conn, h3, request) = accept_request(server).await;
    let (head, mut stream) = request.resolve_request().await.unwrap();
    assert_eq!(head.uri().path(), "/events");
    assert!(stream.recv_data().await.unwrap().is_none());
    stream
        .send_response(
            http::Response::builder()
                .header("content-type", "text/event-stream")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    stream
        .send_data(Bytes::from_static(b"data: first\n\n"))
        .await
        .unwrap();
    (conn, h3, stream)
}
