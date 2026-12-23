use std::convert::Infallible;
use std::future::Future;
use std::io::Write;
use std::net::{SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::pin::pin;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use http::Method;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Request, Response};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConnection, StreamOwned};
use tokio::io::{AsyncWriteExt, copy, copy_bidirectional, sink};
use tokio::net::{TcpListener, TcpStream};
use tokio::select;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use crate::ConnectionCounter;
use crate::TokioExec;
use crate::h1::ErasedH1Handler;
use crate::h2::preface::{SETTINGS, expect_headers, read_preface, send_ok};

pub struct TlsCert {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
}

pub fn generate_self_signed(domains: &[&str]) -> TlsCert {
    let names: Vec<String> = domains.iter().map(|s| s.to_string()).collect();
    let cert = rcgen::generate_simple_self_signed(names).unwrap();
    TlsCert {
        cert_der: CertificateDer::from(cert.cert.der().to_vec()),
        key_der: PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
    }
}

pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(crypto_provider_value())
}

pub fn crypto_provider_value() -> rustls::crypto::CryptoProvider {
    #[allow(deprecated, reason = "the TLS test peer explicitly uses ring")]
    rustls::crypto::ring::default_provider()
}

pub fn install_crypto_provider() {
    let _ = crypto_provider_value().install_default();
}

fn make_server_config(cert: &TlsCert, alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
    let mut config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider does not support the default TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(config)
}

pub async fn tls_h1_server(
    alpn: &[&[u8]],
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    let cert = generate_self_signed(&["localhost"]);
    let counter = ConnectionCounter::new();
    let counter2 = counter.clone();
    let cert_der = cert.cert_der.clone();
    let config = make_server_config(&cert, alpn);
    let acceptor = TlsAcceptor::from(config);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => continue,
            };
            counter2.inc_connections();
            let acceptor = acceptor.clone();
            let counter3 = counter2.clone();
            tokio::spawn(async move {
                let tls_stream = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let io = crate::TokioIo::new(tls_stream);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |_req| {
                            counter3.inc_requests();
                            async {
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                    "hello tls",
                                ))))
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    (addr, cert_der, counter)
}

/// Pause a TLS connection at ClientHello. Send on the returned channel
/// to relay it to the target, or drop the sender to return EOF instead.
pub async fn tls_gate(
    target: SocketAddr,
) -> (SocketAddr, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (accepted, observed) = oneshot::channel();
    let (resume, wait) = oneshot::channel();
    tokio::spawn(async move {
        let (mut incoming, _) = listener.accept().await.unwrap();
        incoming.set_nodelay(true).unwrap();
        // Receiving the beginning of ClientHello proves TCP is established.
        assert_ne!(incoming.peek(&mut [0u8; 1]).await.unwrap(), 0);
        accepted.send(()).unwrap();
        if wait.await.is_ok() {
            let mut outgoing = TcpStream::connect(target).await.unwrap();
            outgoing.set_nodelay(true).unwrap();
            let _ = copy_bidirectional(&mut incoming, &mut outgoing).await;
        } else {
            // Send EOF during TLS without resetting a socket with unread data.
            let _ = incoming.shutdown().await;
            let _ = copy(&mut incoming, &mut sink()).await;
        }
    });
    (addr, observed, resume)
}

/// End TLS after ClientHello and an optional action, such as a DNS refresh.
/// Fail promptly if the request completes without reaching the gate.
pub async fn with_tls_eof<T>(
    request: impl Future<Output = T>,
    accepted: oneshot::Receiver<()>,
    resume: oneshot::Sender<()>,
    before_eof: impl Future<Output = ()>,
) -> T {
    let mut request = pin!(request);
    select! {
        () = async {
            accepted.await.unwrap();
            before_eof.await;
        } => drop(resume),
        _ = &mut request => panic!("request finished before the TLS gate was released"),
    }
    request.await
}

/// Withhold SETTINGS until two requests arrive on the same ALPN h2 connection.
pub fn tls_h2_before_settings(
    first_headers: oneshot::Sender<()>,
) -> (
    SocketAddr,
    CertificateDer<'static>,
    JoinHandle<StdTcpStream>,
) {
    let cert = generate_self_signed(&["localhost"]);
    let config = make_server_config(&cert, &[b"h2"]);
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket.set_nodelay(true).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(config).unwrap(), socket);
        read_preface(&mut stream);
        assert_eq!(stream.conn.alpn_protocol(), Some(b"h2".as_slice()));
        expect_headers(&mut stream, 1);
        first_headers.send(()).unwrap();
        expect_headers(&mut stream, 3);
        stream.write_all(SETTINGS).unwrap();
        send_ok(&mut stream, 1);
        send_ok(&mut stream, 3);
        stream.flush().unwrap();
        stream.sock
    });
    (addr, cert.cert_der, peer)
}

/// Echo a streaming POST so the caller can verify the entire upload.
pub async fn tls_h2_post_echo() -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    tls_h2_server_with(|req| async {
        assert_eq!(req.method(), Method::POST);
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        Ok(Response::new(Full::new(bytes)))
    })
    .await
}

pub async fn tls_h2_server() -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    tls_h2_server_with(|_req| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("hello tls"))))
    })
    .await
}

pub async fn tls_h2_server_with<F, Fut>(
    handler: F,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter)
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
    Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send + 'static,
{
    tls_h2_server_erased(ErasedH1Handler::new(handler)).await
}

async fn tls_h2_server_erased(
    handler: ErasedH1Handler,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    let cert = generate_self_signed(&["localhost"]);
    let counter = ConnectionCounter::new();
    let counter2 = counter.clone();
    let cert_der = cert.cert_der.clone();
    let config = make_server_config(&cert, &[b"h2", b"http/1.1"]);
    let acceptor = TlsAcceptor::from(config);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => continue,
            };
            stream.set_nodelay(true).unwrap();
            counter2.inc_connections();
            let acceptor = acceptor.clone();
            let handler = handler.clone();
            let counter3 = counter2.clone();
            tokio::spawn(async move {
                let tls_stream = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let io = crate::TokioIo::new(tls_stream);
                let _ = hyper::server::conn::http2::Builder::new(TokioExec)
                    .serve_connection(
                        io,
                        service_fn(move |req| {
                            counter3.inc_requests();
                            handler.call(req)
                        }),
                    )
                    .await;
            });
        }
    });

    (addr, cert_der, counter)
}

pub async fn tls_server_with<F, Fut>(
    alpn: &[&[u8]],
    handler: F,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter)
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
    Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send + 'static,
{
    tls_server_erased(alpn, ErasedH1Handler::new(handler)).await
}

pub(crate) async fn tls_server_erased(
    alpn: &[&[u8]],
    handler: ErasedH1Handler,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    tls_server_on_listener_erased(listener, alpn, handler).await
}

pub async fn tls_server_on_listener<F, Fut>(
    listener: TcpListener,
    alpn: &[&[u8]],
    handler: F,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter)
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
    Fut: Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send + 'static,
{
    tls_server_on_listener_erased(listener, alpn, ErasedH1Handler::new(handler)).await
}

async fn tls_server_on_listener_erased(
    listener: TcpListener,
    alpn: &[&[u8]],
    handler: ErasedH1Handler,
) -> (SocketAddr, CertificateDer<'static>, ConnectionCounter) {
    let cert = generate_self_signed(&["localhost"]);
    let counter = ConnectionCounter::new();
    let counter2 = counter.clone();
    let cert_der = cert.cert_der.clone();
    let config = make_server_config(&cert, alpn);
    let acceptor = TlsAcceptor::from(config);

    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => continue,
            };
            stream.set_nodelay(true).unwrap();
            counter2.inc_connections();
            let acceptor = acceptor.clone();
            let handler = handler.clone();
            let counter3 = counter2.clone();
            tokio::spawn(async move {
                let tls_stream = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let use_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                let io = crate::TokioIo::new(tls_stream);
                if use_h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExec)
                        .serve_connection(
                            io,
                            service_fn(move |req| {
                                counter3.inc_requests();
                                handler.call(req)
                            }),
                        )
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req| {
                                counter3.inc_requests();
                                handler.call(req)
                            }),
                        )
                        .await;
                }
            });
        }
    });

    (addr, cert_der, counter)
}

pub fn make_client_config(cert_der: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(cert_der.clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider does not support the default TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}
