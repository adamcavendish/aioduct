//! Zero-`unsafe` HTTP/3 + QUIC test and probe server harness built directly on
//! `quinn-proto` and `quinn-udp` (no upstream `quinn`, `h3`, or `h3-quinn`).

#![forbid(unsafe_code)]

mod proto;
pub mod quic;
pub mod server;

use std::future::Future;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, UdpSocket as TokioUdpSocket};

use crate::ConnectionCounter;
use crate::tls::{crypto_provider, generate_self_signed, install_crypto_provider};

pub use quic::{
    Connecting, Connection, Endpoint, EndpointConfig, HandshakeData, Incoming, QuicServerConfig,
    RecvStream, SendStream, ServerConfig, ServerRuntime, ServerUdpSender, ServerUdpSocket,
    TokioServerRuntime, TransportConfig, VarInt, ZeroRttAccepted,
};
pub use server::{
    Code, H3RequestStream, RequestResolver, SETTINGS_ENABLE_CONNECT_PROTOCOL, ServerConnection,
    StreamError, encode_settings_pairs,
};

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

/// Build a QUIC `ServerConfig` for `"h3"` using the provided certificate, private
/// key, transport config, and `max_early_data_size` (`u32::MAX` enables 0-RTT,
/// `0` disables/rejects 0-RTT).
pub fn server_config_with_cert(
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
    transport: Arc<TransportConfig>,
    max_early_data_size: u32,
) -> ServerConfig {
    install_crypto_provider();
    let mut server_tls_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_tls_config.alpn_protocols = vec![b"h3".to_vec()];
    server_tls_config.max_early_data_size = max_early_data_size;

    let mut server_config = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_tls_config).unwrap(),
    ));
    server_config.transport_config(transport);
    server_config
}

/// Bind a QUIC peer whose test controls 0-RTT acceptance, server `SETTINGS`, and
/// dynamic `ServerConfig` rotation via [`Endpoint::set_server_config`].
pub fn server_endpoint_with_zero_rtt(
    socket: UdpSocket,
    transport: Arc<TransportConfig>,
    max_early_data_size: u32,
) -> (Endpoint, CertificateDer<'static>, PrivateKeyDer<'static>) {
    install_crypto_provider();
    let cert = generate_self_signed(&["localhost"]);
    let cert_der = cert.cert_der.clone();
    let key_der = cert.key_der.clone_key();
    let server_config =
        server_config_with_cert(cert.cert_der, cert.key_der, transport, max_early_data_size);
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(TokioServerRuntime),
    )
    .unwrap();
    (endpoint, cert_der, key_der)
}

/// Bind a QUIC peer whose test controls when to accept or refuse each handshake.
pub fn server_endpoint(
    socket: UdpSocket,
    transport: Arc<TransportConfig>,
) -> (Endpoint, CertificateDer<'static>) {
    let (endpoint, cert_der, _key_der) = server_endpoint_with_zero_rtt(socket, transport, 0);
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
                let mut h3_conn = match ServerConnection::new(conn).await {
                    Ok(c) => c,
                    Err(_) => return,
                };

                loop {
                    let resolver = match h3_conn.accept().await {
                        Ok(Some(r)) => r,
                        Ok(None) | Err(_) => break,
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
                let quic_connection = match incoming.await {
                    Ok(connection) => connection,
                    Err(_) => return,
                };
                let connection_control = quic_connection.clone();
                let mut connection = match ServerConnection::new(quic_connection).await {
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
                let mut h3_conn = match ServerConnection::new(conn).await {
                    Ok(c) => c,
                    Err(_) => return,
                };

                loop {
                    let resolver = match h3_conn.accept().await {
                        Ok(Some(r)) => r,
                        Ok(None) | Err(_) => break,
                    };
                    let handler = handler.clone();
                    counter3.inc_requests();
                    tokio::spawn(async move {
                        let (req, mut stream) = match resolver.resolve_request().await {
                            Ok(r) => r,
                            Err(_) => return,
                        };

                        stream.stop_sending(Code::H3_NO_ERROR);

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

#[cfg(test)]
mod tests {
    use super::proto::{huffman, qpack};
    use http::{HeaderMap, HeaderValue, Response, StatusCode};

    #[test]
    fn huffman_roundtrips_all_byte_values_and_rejects_bad_padding() {
        let all_bytes: Vec<u8> = (0..=255u8).collect();
        let encoded = huffman::encode(&all_bytes);
        assert_eq!(huffman::decode(&encoded).unwrap(), all_bytes);
        assert_eq!(huffman::decode(&[]).unwrap(), Vec::<u8>::new());
        // Invalid non-1 padding or >7 bits of 1s.
        assert!(huffman::decode(&[0xff]).is_err());
        assert!(huffman::decode(&[0x00]).is_err());
        // Explicit EOS (30 ones + 2 padding ones).
        assert!(huffman::decode(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn qpack_decodes_request_with_huffman_and_encodes_response_and_trailers() {
        // Static :method GET (0xd1), :scheme https (0xd7), :path / (0xc1),
        // literal :authority with Huffman "localhost".
        let mut req_buf = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1];
        // Name ref index 0 (:authority): 0x50 | 0
        req_buf.push(0x50);
        let huff_host = huffman::encode(b"localhost");
        req_buf.push(0x80 | (huff_host.len() as u8));
        req_buf.extend_from_slice(&huff_host);
        // Literal custom header x-test: hello
        let huff_name = huffman::encode(b"x-test");
        req_buf.push(0x20 | 0x08 | (huff_name.len() as u8));
        req_buf.extend_from_slice(&huff_name);
        let huff_val = huffman::encode(b"hello");
        req_buf.push(0x80 | (huff_val.len() as u8));
        req_buf.extend_from_slice(&huff_val);

        let req = qpack::decode_request_headers(&req_buf).unwrap();
        assert_eq!(req.method(), http::Method::GET);
        assert_eq!(req.uri().scheme_str(), Some("https"));
        assert_eq!(req.uri().authority().unwrap().as_str(), "localhost");
        assert_eq!(req.uri().path(), "/");
        assert_eq!(req.headers()["x-test"], "hello");
        assert!(!req.headers().contains_key("host"));

        let resp = Response::builder()
            .status(StatusCode::ACCEPTED)
            .header("x-resp", "ok")
            .body(())
            .unwrap();
        let encoded_resp = qpack::encode_response_headers(&resp);
        assert!(encoded_resp.starts_with(&[0x00, 0x00]));

        let mut trailers = HeaderMap::new();
        trailers.insert("x-checksum", HeaderValue::from_static("sha256:abc"));
        let encoded_trailers = qpack::encode_trailers(&trailers);
        let decoded_trailers = qpack::decode_trailers(&encoded_trailers).unwrap();
        assert_eq!(decoded_trailers["x-checksum"], "sha256:abc");
    }
}
