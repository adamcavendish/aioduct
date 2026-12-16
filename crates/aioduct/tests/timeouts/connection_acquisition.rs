use std::future::Future;
#[cfg(feature = "rustls")]
use std::future::pending;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(feature = "rustls")]
use aioduct::ProxyConfig;
use aioduct::runtime::tokio_rt::{TcpConnector, TokioIo};
use aioduct::runtime::{ConnectorSend, TokioRuntime};
use aioduct::{AioductError, HttpEngine, Resolve, ResolvePlan, ResolveRequest};
use bytes::Bytes;
use http_body_util::Full;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn assert_connect_timeout(error: &aioduct::AioductError) {
    assert!(
        matches!(error.inner().unwrap_or(error), AioductError::ConnectTimeout),
        "expected ConnectTimeout, got: {error:?}"
    );
}

#[derive(Clone, Copy)]
struct DelayedResolver {
    addr: SocketAddr,
    delay: Duration,
}

impl Resolve for DelayedResolver {
    fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
        let addr = self.addr;
        let delay = self.delay;
        ResolvePlan::from_future(async move {
            tokio::time::sleep(delay).await;
            Ok(vec![addr])
        })
    }
}

#[derive(Clone, Default)]
struct PendingConnector {
    attempts: Arc<AtomicUsize>,
}

impl PendingConnector {
    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

impl ConnectorSend for PendingConnector {
    type Stream = TokioIo<TcpStream>;

    fn connect(
        &self,
        _addr: SocketAddr,
        mut lifetime: aioduct::runtime::TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let attempts = Arc::clone(&self.attempts);
        async move {
            attempts.fetch_add(1, Ordering::SeqCst);
            lifetime.close_requested().await;
            lifetime.finish(Ok(()));
            Err(std::io::ErrorKind::Interrupted.into())
        }
    }
}

#[derive(Clone, Copy)]
struct DelayedConnector {
    inner: TcpConnector,
    delay: Duration,
}

#[derive(Clone)]
struct DelayAfterFirstConnector {
    inner: TcpConnector,
    attempts: Arc<AtomicUsize>,
    delay: Duration,
}

impl ConnectorSend for DelayAfterFirstConnector {
    type Stream = <TcpConnector as ConnectorSend>::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: aioduct::runtime::TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner;
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
        let delay = self.delay;
        async move {
            if attempt > 0 {
                tokio::time::sleep(delay).await;
            }
            inner.connect(addr, lifetime).await
        }
    }
}

impl ConnectorSend for DelayedConnector {
    type Stream = <TcpConnector as ConnectorSend>::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: aioduct::runtime::TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner;
        let delay = self.delay;
        async move {
            tokio::time::sleep(delay).await;
            inner.connect(addr, lifetime).await
        }
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: aioduct::runtime::TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner;
        let delay = self.delay;
        async move {
            tokio::time::sleep(delay).await;
            inner.connect_bound(addr, local, lifetime).await
        }
    }
}

#[cfg(feature = "rustls")]
async fn start_stalled_tcp_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut byte = [0u8; 1];
        let _ = stream.read(&mut byte).await;
        pending::<()>().await;
    });
    (addr, task)
}

#[cfg(feature = "rustls")]
async fn start_connect_then_stall() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        if read_headers(&mut stream).await.is_err() {
            return;
        }
        if stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let mut byte = [0u8; 1];
        let _ = stream.read(&mut byte).await;
        pending::<()>().await;
    });
    (addr, task)
}

#[cfg(feature = "rustls")]
async fn start_tls_connect_then_stall() -> (
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
    tokio::task::JoinHandle<()>,
) {
    aioduct_test_server::tls::install_crypto_provider();
    let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
    let cert_der = cert.cert_der.clone();
    let mut config =
        rustls::ServerConfig::builder_with_provider(aioduct_test_server::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("configured rustls provider supports default protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der], cert.key_der)
            .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("localhost:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        read_headers(&mut stream).await.unwrap();
        pending::<()>().await;
    });
    (addr, cert_der, task)
}

async fn read_headers<S>(stream: &mut S) -> io::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut headers = Vec::with_capacity(512);
    let mut buf = [0u8; 256];
    while headers.len() < 16 * 1024 {
        let read = stream.read(&mut buf).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before headers completed",
            ));
        }
        headers.extend_from_slice(&buf[..read]);
        if headers.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(headers);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "headers exceeded test limit",
    ))
}

async fn start_delayed_stale_h1_server(
    stale_delay: Duration,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stale, _) = listener.accept().await.unwrap();
        read_headers(&mut stale).await.unwrap();
        stale
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        read_headers(&mut stale).await.unwrap();
        tokio::time::sleep(stale_delay).await;
        drop(stale);

        let (mut fresh, _) = listener.accept().await.unwrap();
        read_headers(&mut fresh).await.unwrap();
        fresh
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfresh")
            .await
            .unwrap();
    });
    (addr, task)
}

mod coordination;
mod direct;
#[cfg(feature = "rustls")]
mod proxy;
