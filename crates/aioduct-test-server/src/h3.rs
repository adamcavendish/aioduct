use std::future::Future;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Connection, Endpoint, EndpointConfig, ServerConfig, TokioRuntime, TransportConfig};
use rustls::pki_types::CertificateDer;
use tokio::net::{TcpListener, UdpSocket as TokioUdpSocket};

use crate::ConnectionCounter;
use crate::tls::{crypto_provider, generate_self_signed, install_crypto_provider};

/// Reserve a common loopback port before starting either the TLS or the QUIC peer.
pub async fn bind_tcp_and_udp() -> (TcpListener, TokioUdpSocket) {
    let mut busy = Vec::new();
    for _ in 0..64 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        match TokioUdpSocket::bind(addr).await {
            Ok(udp) => return (tcp, udp),
            Err(err) if err.kind() == ErrorKind::AddrInUse => busy.push(tcp),
            Err(err) => panic!("failed to bind UDP socket on {addr}: {err}"),
        }
    }
    panic!("failed to bind a matching TCP/UDP loopback port pair after 64 attempts");
}

pub type H3RequestStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

pub type H3Handler = dyn Fn(Request<()>, Bytes) -> (StatusCode, Bytes) + Send + Sync + 'static;

type BoxH3StreamingFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type ErasedH3StreamingHandler =
    Arc<dyn Fn(Request<()>, H3RequestStream, Connection) -> BoxH3StreamingFuture + Send + Sync>;
type ErasedH3StopSendingHandler = Arc<dyn Fn(Request<()>) -> (StatusCode, Bytes) + Send + Sync>;

fn loopback_transport() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(25));
    Arc::new(transport)
}

pub async fn h3_server() -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    h3_server_with(|_req, _body| (StatusCode::OK, Bytes::new())).await
}

pub async fn h3_server_with(
    handler: impl Fn(Request<()>, Bytes) -> (StatusCode, Bytes) + Send + Sync + Clone + 'static,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    h3_server_on_erased("127.0.0.1:0".parse().unwrap(), Arc::new(handler)).await
}

pub async fn h3_server_on(
    bind: SocketAddr,
    handler: impl Fn(Request<()>, Bytes) -> (StatusCode, Bytes) + Send + Sync + Clone + 'static,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    h3_server_on_erased(bind, Arc::new(handler)).await
}

async fn h3_server_on_erased(
    bind: SocketAddr,
    handler: Arc<H3Handler>,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    h3_server_on_socket_erased(UdpSocket::bind(bind).unwrap(), handler).await
}

/// Bind a QUIC peer whose test controls when to accept or refuse each handshake.
pub fn server_endpoint(
    socket: UdpSocket,
    transport: Arc<TransportConfig>,
) -> (Endpoint, CertificateDer<'static>) {
    install_crypto_provider();

    let cert = generate_self_signed(&["localhost"]);
    let cert_der = cert.cert_der.clone();

    let mut server_tls_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der], cert.key_der)
        .unwrap();
    server_tls_config.alpn_protocols = vec![b"h3".to_vec()];
    server_tls_config.max_early_data_size = 0;

    let mut server_config = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_tls_config).unwrap(),
    ));
    server_config.transport_config(transport);
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(TokioRuntime),
    )
    .unwrap();
    (endpoint, cert_der)
}

/// Start an HTTP/3 peer on a socket reserved alongside another listener.
pub async fn h3_server_on_socket(
    socket: UdpSocket,
    handler: impl Fn(Request<()>, Bytes) -> (StatusCode, Bytes) + Send + Sync + Clone + 'static,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    h3_server_on_socket_erased(socket, Arc::new(handler)).await
}

async fn h3_server_on_socket_erased(
    socket: UdpSocket,
    handler: Arc<H3Handler>,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    let (endpoint, cert_der) = server_endpoint(socket, loopback_transport());
    let addr = endpoint.local_addr().unwrap();

    let counter = ConnectionCounter::new();
    let counter2 = counter.clone();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let handler = handler.clone();
            counter2.inc_connections();
            let counter3 = counter2.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
                    match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
                        Ok(c) => c,
                        Err(_) => return,
                    };

                loop {
                    let resolver = match h3_conn.accept().await {
                        Ok(Some(r)) => r,
                        Ok(None) => break,
                        Err(_) => break,
                    };
                    let handler = handler.clone();
                    counter3.inc_requests();
                    tokio::spawn(async move {
                        let (req, mut stream) = match resolver.resolve_request().await {
                            Ok(r) => r,
                            Err(_) => return,
                        };

                        let mut body_buf = Vec::new();
                        while let Some(mut chunk) = stream.recv_data().await.unwrap_or(None) {
                            body_buf.extend_from_slice(chunk.chunk());
                            chunk.advance(chunk.remaining());
                        }
                        let req_body = Bytes::from(body_buf);

                        let (status, resp_body) = handler(req, req_body);

                        let resp = Response::builder().status(status).body(()).unwrap();
                        if stream.send_response(resp).await.is_err() {
                            return;
                        }
                        if !resp_body.is_empty() {
                            let _ = stream.send_data(resp_body).await;
                        }
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    (addr, cert_der, counter)
}

pub async fn h3_server_streaming<H, F>(
    handler: H,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter)
where
    H: Fn(Request<()>, H3RequestStream) -> F + Send + Sync + Clone + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let erased: ErasedH3StreamingHandler =
        Arc::new(move |request, stream, _connection| Box::pin(handler(request, stream)));
    h3_server_streaming_on_socket_with_transport_erased(
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        erased,
        loopback_transport(),
    )
    .await
}

/// Start a streaming HTTP/3 peer on a reserved UDP socket.
pub async fn h3_server_streaming_on_socket<H, F>(
    socket: UdpSocket,
    handler: H,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter)
where
    H: Fn(Request<()>, H3RequestStream) -> F + Send + Sync + Clone + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let erased: ErasedH3StreamingHandler =
        Arc::new(move |request, stream, _connection| Box::pin(handler(request, stream)));
    h3_server_streaming_on_socket_with_transport_erased(socket, erased, loopback_transport()).await
}

pub async fn h3_server_streaming_with_transport<H, F>(
    transport: Arc<TransportConfig>,
    handler: H,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter)
where
    H: Fn(Request<()>, H3RequestStream, Connection) -> F + Send + Sync + Clone + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let erased: ErasedH3StreamingHandler =
        Arc::new(move |request, stream, connection| Box::pin(handler(request, stream, connection)));
    h3_server_streaming_on_socket_with_transport_erased(
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        erased,
        transport,
    )
    .await
}

/// Start a streaming HTTP/3 peer on a reserved socket with custom QUIC limits.
pub async fn h3_server_streaming_on_socket_with_transport<H, F>(
    socket: UdpSocket,
    handler: H,
    transport: Arc<TransportConfig>,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter)
where
    H: Fn(Request<()>, H3RequestStream, Connection) -> F + Send + Sync + Clone + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let erased: ErasedH3StreamingHandler =
        Arc::new(move |request, stream, connection| Box::pin(handler(request, stream, connection)));
    h3_server_streaming_on_socket_with_transport_erased(socket, erased, transport).await
}

async fn h3_server_streaming_on_socket_with_transport_erased(
    socket: UdpSocket,
    handler: ErasedH3StreamingHandler,
    transport: Arc<TransportConfig>,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    let (endpoint, cert_der) = server_endpoint(socket, transport);
    let addr = endpoint.local_addr().unwrap();

    let counter = ConnectionCounter::new();
    let counter2 = counter.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let handler = handler.clone();
            counter2.inc_connections();
            let counter3 = counter2.clone();
            tokio::spawn(async move {
                let quinn_connection = match incoming.await {
                    Ok(connection) => connection,
                    Err(_) => return,
                };
                let connection_control = quinn_connection.clone();
                let mut connection =
                    match h3::server::Connection::new(h3_quinn::Connection::new(quinn_connection))
                        .await
                    {
                        Ok(connection) => connection,
                        Err(_) => return,
                    };

                loop {
                    let resolver = match connection.accept().await {
                        Ok(Some(resolver)) => resolver,
                        Ok(None) | Err(_) => break,
                    };
                    let handler = handler.clone();
                    let connection_control = connection_control.clone();
                    counter3.inc_requests();
                    tokio::spawn(async move {
                        if let Ok((request, stream)) = resolver.resolve_request().await {
                            handler(request, stream, connection_control).await;
                        }
                    });
                }
            });
        }
    });

    (addr, cert_der, counter)
}

pub async fn h3_server_stop_sending(
    handler: impl Fn(Request<()>) -> (StatusCode, Bytes) + Send + Sync + Clone + 'static,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    h3_server_stop_sending_erased(Arc::new(handler)).await
}

async fn h3_server_stop_sending_erased(
    handler: ErasedH3StopSendingHandler,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (endpoint, cert_der) = server_endpoint(socket, loopback_transport());
    let addr = endpoint.local_addr().unwrap();

    let counter = ConnectionCounter::new();
    let counter2 = counter.clone();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let handler = handler.clone();
            counter2.inc_connections();
            let counter3 = counter2.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
                    match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
                        Ok(c) => c,
                        Err(_) => return,
                    };

                loop {
                    let resolver = match h3_conn.accept().await {
                        Ok(Some(r)) => r,
                        Ok(None) => break,
                        Err(_) => break,
                    };
                    let handler = handler.clone();
                    counter3.inc_requests();
                    tokio::spawn(async move {
                        let (req, mut stream) = match resolver.resolve_request().await {
                            Ok(r) => r,
                            Err(_) => return,
                        };

                        stream.stop_sending(h3::error::Code::H3_NO_ERROR);

                        let (status, resp_body) = handler(req);

                        let resp = Response::builder().status(status).body(()).unwrap();
                        if stream.send_response(resp).await.is_err() {
                            return;
                        }
                        if !resp_body.is_empty() {
                            let _ = stream.send_data(resp_body).await;
                        }
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    (addr, cert_der, counter)
}
