use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rustls::pki_types::CertificateDer;

use crate::ConnectionCounter;
use crate::tls::{crypto_provider, generate_self_signed, install_crypto_provider};

pub type H3RequestStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

pub type H3Handler =
    dyn Fn(http::Request<()>, Bytes) -> (http::StatusCode, Bytes) + Send + Sync + 'static;

fn loopback_transport() -> Arc<h3_quinn::quinn::TransportConfig> {
    let mut transport = h3_quinn::quinn::TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(25));
    Arc::new(transport)
}

pub async fn h3_server() -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    h3_server_with(|_req, _body| (http::StatusCode::OK, Bytes::new())).await
}

pub async fn h3_server_with(
    handler: impl Fn(http::Request<()>, Bytes) -> (http::StatusCode, Bytes)
    + Send
    + Sync
    + Clone
    + 'static,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    h3_server_on("127.0.0.1:0".parse().unwrap(), handler).await
}

pub async fn h3_server_on(
    bind: SocketAddr,
    handler: impl Fn(http::Request<()>, Bytes) -> (http::StatusCode, Bytes)
    + Send
    + Sync
    + Clone
    + 'static,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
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

    let mut server_config = h3_quinn::quinn::ServerConfig::with_crypto(Arc::new(
        h3_quinn::quinn::crypto::rustls::QuicServerConfig::try_from(server_tls_config).unwrap(),
    ));
    server_config.transport_config(loopback_transport());

    let endpoint = h3_quinn::quinn::Endpoint::server(server_config, bind).unwrap();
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
                            use bytes::Buf;
                            body_buf.extend_from_slice(chunk.chunk());
                            chunk.advance(chunk.remaining());
                        }
                        let req_body = Bytes::from(body_buf);

                        let (status, resp_body) = handler(req, req_body);

                        let resp = http::Response::builder().status(status).body(()).unwrap();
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
    H: Fn(http::Request<()>, H3RequestStream) -> F + Send + Sync + Clone + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    h3_server_streaming_with_transport_config(
        move |request, stream, _connection| handler(request, stream),
        None,
    )
    .await
}

pub async fn h3_server_streaming_with_transport<H, F>(
    transport: Arc<h3_quinn::quinn::TransportConfig>,
    handler: H,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter)
where
    H: Fn(http::Request<()>, H3RequestStream, h3_quinn::quinn::Connection) -> F
        + Send
        + Sync
        + Clone
        + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    h3_server_streaming_with_transport_config(handler, Some(transport)).await
}

async fn h3_server_streaming_with_transport_config<H, F>(
    handler: H,
    transport: Option<Arc<h3_quinn::quinn::TransportConfig>>,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter)
where
    H: Fn(http::Request<()>, H3RequestStream, h3_quinn::quinn::Connection) -> F
        + Send
        + Sync
        + Clone
        + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
{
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

    let mut server_config = h3_quinn::quinn::ServerConfig::with_crypto(Arc::new(
        h3_quinn::quinn::crypto::rustls::QuicServerConfig::try_from(server_tls_config).unwrap(),
    ));
    if let Some(transport) = transport {
        server_config.transport_config(transport);
    } else {
        server_config.transport_config(loopback_transport());
    }
    let endpoint =
        h3_quinn::quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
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
    handler: impl Fn(http::Request<()>) -> (http::StatusCode, Bytes) + Send + Sync + Clone + 'static,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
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

    let mut server_config = h3_quinn::quinn::ServerConfig::with_crypto(Arc::new(
        h3_quinn::quinn::crypto::rustls::QuicServerConfig::try_from(server_tls_config).unwrap(),
    ));
    server_config.transport_config(loopback_transport());

    let endpoint =
        h3_quinn::quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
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

                        let resp = http::Response::builder().status(status).body(()).unwrap();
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
