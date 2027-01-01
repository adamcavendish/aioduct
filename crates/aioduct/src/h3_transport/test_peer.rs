use std::io::ErrorKind;
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use aioduct_test_server::h3::quic::{
    Accept, BoxUnitFuture, EcnCodepoint as ServerEcn, Endpoint as ServerEndpoint, EndpointConfig,
    QuicServerConfig, ServerConfig, ServerRuntime, ServerUdpSender, ServerUdpSocket,
    TransportConfig, UdpRecvMeta as ServerUdpRecvMeta, UdpTransmit as ServerUdpTransmit,
};
use aioduct_test_server::h3::{
    Connection as ServerConnection, H3RequestStream, RequestResolver,
    ServerConnection as H3ServerConnection,
};
use aioduct_test_server::tls::TlsCert;
use bytes::Bytes;

use super::error::from_driver_termination;
use crate::AioductError;
#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::quic::QuicConnecting;
use crate::quic::driver_state::DriverTermination;
use crate::quic::{
    EcnCodepoint, H3UdpSender, H3UdpSocket, QuicEndpoint, QuicRuntime, RuntimePollQuic,
    UdpRecvMeta, UdpTransmit,
};
use crate::runtime::RuntimePoll;

fn localhost_cert() -> &'static TlsCert {
    static CERT: OnceLock<TlsCert> = OnceLock::new();
    CERT.get_or_init(|| aioduct_test_server::tls::generate_self_signed(&["localhost"]))
}

pub(crate) fn udp_endpoint_loss() -> AioductError {
    let exit = DriverTermination::Io(ErrorKind::HostUnreachable.into());
    let lost = DriverTermination::EndpointLost(Arc::new(exit));
    AioductError::HttpProtocol(from_driver_termination(&lost))
}

#[derive(Debug)]
struct QuicUdpSenderAdapter(Pin<Box<dyn H3UdpSender>>);

impl ServerUdpSender for QuicUdpSenderAdapter {
    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &ServerUdpTransmit<'_>,
    ) -> Poll<io::Result<()>> {
        let tx = UdpTransmit {
            destination: transmit.destination,
            ecn: transmit.ecn.map(|code| match code {
                ServerEcn::Ect0 => EcnCodepoint::Ect0,
                ServerEcn::Ect1 => EcnCodepoint::Ect1,
                ServerEcn::Ce => EcnCodepoint::Ce,
            }),
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        self.0.as_mut().poll_send(cx, &tx)
    }
}

#[derive(Debug)]
struct QuicUdpSocketAdapter(Arc<dyn H3UdpSocket>);

impl ServerUdpSocket for QuicUdpSocketAdapter {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn ServerUdpSender>> {
        Box::pin(QuicUdpSenderAdapter(Arc::clone(&self.0).create_sender()))
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [ServerUdpRecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut local_meta = vec![UdpRecvMeta::default(); meta.len()];
        let count = ready!(self.0.poll_recv(cx, bufs, &mut local_meta))?;
        for (dst, src) in meta.iter_mut().zip(local_meta.iter()).take(count) {
            *dst = ServerUdpRecvMeta {
                addr: src.addr,
                len: src.len,
                stride: src.stride,
                ecn: src.ecn.map(|code| match code {
                    EcnCodepoint::Ect0 => ServerEcn::Ect0,
                    EcnCodepoint::Ect1 => ServerEcn::Ect1,
                    EcnCodepoint::Ce => ServerEcn::Ce,
                }),
                dst_ip: src.dst_ip,
            };
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}

struct QuicServerRuntimeAdapter<R: RuntimePoll>(std::marker::PhantomData<fn() -> R>);

impl<R: RuntimePoll> std::fmt::Debug for QuicServerRuntimeAdapter<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("QuicServerRuntimeAdapter")
            .field(&std::any::type_name::<R>())
            .finish()
    }
}

impl<R: RuntimePoll> ServerRuntime for QuicServerRuntimeAdapter<R> {
    fn now(&self) -> Instant {
        R::now()
    }

    fn sleep_until(&self, deadline: Instant) -> BoxUnitFuture {
        Box::pin(R::sleep_until(deadline))
    }

    fn spawn(&self, future: BoxUnitFuture) {
        R::spawn_send(future);
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn ServerUdpSocket>> {
        let wrapped: Arc<dyn H3UdpSocket> =
            Arc::from(crate::quic::wrap_h3_udp_socket::<R>(socket)?);
        Ok(Arc::new(QuicUdpSocketAdapter(wrapped)))
    }
}

/// Paired QUIC test peer: a `quinn-proto` server endpoint from
/// `aioduct-test-server` and an `aioduct` [`QuicEndpoint`] client talking over
/// loopback UDP on the same [`RuntimePoll`].
pub(crate) struct TestPeer {
    server: ServerEndpoint,
    // Kept alive alongside the paired server endpoint; client-side helpers are
    // currently exercised only when `tokio` or `smol` `h3_transport` tests run.
    #[cfg_attr(not(any(feature = "tokio", feature = "smol")), allow(dead_code))]
    client: QuicEndpoint,
}

impl TestPeer {
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.server.local_addr()
    }

    #[cfg(any(feature = "tokio", feature = "smol"))]
    pub(crate) fn connect(
        &self,
        addr: SocketAddr,
        name: &str,
    ) -> Result<QuicConnecting, crate::AioductError> {
        super::endpoint::connect_endpoint(&self.client, addr, name)
    }

    pub(crate) fn accept(&self) -> Accept<'_> {
        self.server.accept()
    }

    #[cfg(any(feature = "tokio", feature = "smol"))]
    pub(crate) fn driver(&self) -> &crate::quic::driver_state::Driver {
        self.client.driver()
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn client(&self) -> &QuicEndpoint {
        &self.client
    }
}

impl std::ops::Deref for TestPeer {
    type Target = ServerEndpoint;
    fn deref(&self) -> &Self::Target {
        &self.server
    }
}

pub(crate) fn endpoint<R: RuntimePoll>(uni_credit: u32, bidi_credit: u32) -> TestPeer {
    endpoint_with_timeout::<R>(uni_credit, bidi_credit, None)
}

pub(crate) fn endpoint_with_timeout<R: RuntimePoll>(
    uni_credit: u32,
    bidi_credit: u32,
    idle_timeout: Option<Duration>,
) -> TestPeer {
    endpoint_on::<R>(
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        uni_credit,
        bidi_credit,
        idle_timeout,
    )
}

pub(crate) fn endpoint_on<R: RuntimePoll>(
    server_socket: UdpSocket,
    uni_credit: u32,
    bidi_credit: u32,
    idle_timeout: Option<Duration>,
) -> TestPeer {
    let client_runtime: Arc<dyn QuicRuntime> = Arc::new(RuntimePollQuic::<R>::new());
    endpoint_with_client_runtime::<R>(
        client_runtime,
        server_socket,
        uni_credit,
        bidi_credit,
        idle_timeout,
    )
}

pub(crate) fn endpoint_with_client_runtime<R: RuntimePoll>(
    client_runtime: Arc<dyn QuicRuntime>,
    server_socket: UdpSocket,
    uni_credit: u32,
    bidi_credit: u32,
    idle_timeout: Option<Duration>,
) -> TestPeer {
    let server_runtime: Arc<dyn ServerRuntime> =
        Arc::new(QuicServerRuntimeAdapter::<R>(std::marker::PhantomData));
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
    let mut server_cfg =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap()));
    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    if let Some(timeout) = idle_timeout {
        transport.max_idle_timeout(Some(timeout.try_into().unwrap()));
    }
    transport.max_concurrent_uni_streams(uni_credit.into());
    transport.max_concurrent_bidi_streams(bidi_credit.into());
    // Keep a request's HEADERS write parkable by a peer that does not read it.
    transport.stream_receive_window(4096u32.into());
    server_cfg.transport_config(Arc::new(transport));

    let server = ServerEndpoint::new(
        EndpointConfig::default(),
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

pub(crate) async fn accept_request(
    server: &ServerEndpoint,
) -> (ServerConnection, H3ServerConnection, RequestResolver) {
    let conn = server.accept().await.unwrap().await.unwrap();
    let mut h3 = H3ServerConnection::new(conn.clone()).await.unwrap();
    let request = h3.accept().await.unwrap().unwrap();
    (conn, h3, request)
}

pub(crate) async fn accept_sse(
    server: &ServerEndpoint,
) -> (ServerConnection, H3ServerConnection, H3RequestStream) {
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
