use std::future::Future;
#[cfg(feature = "rustls")]
use std::future::pending;
use std::io;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aioduct::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, TransportLifetime};
use aioduct::{AioductError, Resolve, ResolvePlan, ResolveRequest};
use aioduct_test_support::LoopbackThread;
use futures_channel::oneshot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn assert_connect_timeout(error: &AioductError) {
    assert!(
        matches!(error.inner().unwrap_or(error), AioductError::ConnectTimeout),
        "expected ConnectTimeout, got: {error:?}"
    );
}

async fn wait_until<R: RuntimeCompletion>(
    timeout: Duration,
    poll_interval: Duration,
    mut condition: impl FnMut() -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        R::sleep(poll_interval).await;
    }
    true
}

struct DelayedResolver<R> {
    addr: SocketAddr,
    delay: Duration,
    _runtime: PhantomData<fn() -> R>,
}

impl<R> Clone for DelayedResolver<R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R> Copy for DelayedResolver<R> {}

impl<R> DelayedResolver<R> {
    fn new(addr: SocketAddr, delay: Duration) -> Self {
        Self {
            addr,
            delay,
            _runtime: PhantomData,
        }
    }
}

impl<R> Resolve for DelayedResolver<R>
where
    R: RuntimeCompletion + 'static,
    R::Sleep: Send + 'static,
{
    fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
        let addr = self.addr;
        let delay = self.delay;
        ResolvePlan::from_future(async move {
            R::sleep(delay).await;
            Ok(vec![addr])
        })
    }
}

struct DelayedConnector<R, C> {
    inner: C,
    delay: Duration,
    _runtime: PhantomData<fn() -> R>,
}

impl<R, C: Copy> Clone for DelayedConnector<R, C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R, C: Copy> Copy for DelayedConnector<R, C> {}

impl<R, C: Default> DelayedConnector<R, C> {
    fn new(delay: Duration) -> Self {
        Self {
            inner: C::default(),
            delay,
            _runtime: PhantomData,
        }
    }
}

impl<R, C> ConnectorSend for DelayedConnector<R, C>
where
    R: RuntimeCompletion + 'static,
    R::Sleep: Send,
    C: ConnectorSend + Copy + Send + Sync + 'static,
{
    type Stream = C::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner;
        let delay = self.delay;
        async move {
            R::sleep(delay).await;
            inner.connect(addr, lifetime).await
        }
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner;
        let delay = self.delay;
        async move {
            R::sleep(delay).await;
            inner.connect_bound(addr, local, lifetime).await
        }
    }
}

impl<R, C> ConnectorLocal for DelayedConnector<R, C>
where
    R: RuntimeCompletion + 'static,
    C: ConnectorLocal + Copy + 'static,
{
    type Stream = C::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        let inner = self.inner;
        let delay = self.delay;
        async move {
            R::sleep(delay).await;
            inner.connect(addr, lifetime).await
        }
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        let inner = self.inner;
        let delay = self.delay;
        async move {
            R::sleep(delay).await;
            inner.connect_bound(addr, local, lifetime).await
        }
    }
}

struct DelayAfterFirstConnector<R, C> {
    inner: C,
    attempts: Arc<AtomicUsize>,
    delay: Duration,
    _runtime: PhantomData<fn() -> R>,
}

impl<R, C: Copy> Clone for DelayAfterFirstConnector<R, C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner,
            attempts: Arc::clone(&self.attempts),
            delay: self.delay,
            _runtime: PhantomData,
        }
    }
}

impl<R, C: Default> DelayAfterFirstConnector<R, C> {
    fn new(delay: Duration) -> Self {
        Self {
            inner: C::default(),
            attempts: Arc::new(AtomicUsize::new(0)),
            delay,
            _runtime: PhantomData,
        }
    }
}

impl<R, C> ConnectorSend for DelayAfterFirstConnector<R, C>
where
    R: RuntimeCompletion + 'static,
    R::Sleep: Send,
    C: ConnectorSend + Copy + Send + Sync + 'static,
{
    type Stream = C::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let inner = self.inner;
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
        let delay = self.delay;
        async move {
            if attempt > 0 {
                R::sleep(delay).await;
            }
            inner.connect(addr, lifetime).await
        }
    }
}

impl<R, C> ConnectorLocal for DelayAfterFirstConnector<R, C>
where
    R: RuntimeCompletion + 'static,
    C: ConnectorLocal + Copy + 'static,
{
    type Stream = C::Stream;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        let inner = self.inner;
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
        let delay = self.delay;
        async move {
            if attempt > 0 {
                R::sleep(delay).await;
            }
            inner.connect(addr, lifetime).await
        }
    }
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

fn start_delayed_stale_h1_server(
    stale_delay: Duration,
) -> (LoopbackThread, SocketAddr, oneshot::Receiver<()>) {
    let (done_tx, done_rx) = oneshot::channel();
    let (server, addr) = LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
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
            let _ = done_tx.send(());
        });
        addr
    });
    (server, addr, done_rx)
}

#[cfg(feature = "rustls")]
fn start_stalled_tcp_server() -> (LoopbackThread, SocketAddr) {
    LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte).await;
            pending::<()>().await;
        });
        addr
    })
}

#[cfg(feature = "rustls")]
fn start_connect_then_stall() -> (LoopbackThread, SocketAddr) {
    LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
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
        addr
    })
}

#[cfg(feature = "rustls")]
fn start_tls_connect_then_stall() -> (
    LoopbackThread,
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
) {
    let (server, (addr, cert_der)) = LoopbackThread::spawn(async move {
        aioduct_test_server::tls::install_crypto_provider();
        let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
        let cert_der = cert.cert_der.clone();
        let mut config = rustls::ServerConfig::builder_with_provider(
            aioduct_test_server::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider supports default protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der], cert.key_der)
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut stream) = acceptor.accept(stream).await else {
                return;
            };
            if read_headers(&mut stream).await.is_err() {
                return;
            }
            pending::<()>().await;
        });
        (addr, cert_der)
    });
    (server, addr, cert_der)
}

macro_rules! connection_acquisition_contract {
    ($name:ident, $runtime:ty, $client:ident, $connector:ty, $mode:ty) => {
        pub mod $name {
            pub mod core {
                use std::time::Duration;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct::{HttpEngine, NoopObserver};
                use aioduct_test_server::h1::H1Server;
                use bytes::Bytes;
                use http_body_util::Full;

                use super::super::super::{
                    DelayAfterFirstConnector, DelayedConnector, DelayedResolver,
                    assert_connect_timeout, start_delayed_stale_h1_server, wait_until,
                };

                #[test]
                fn dns_and_tcp_share_one_connection_budget() {
                    let server = H1Server::spawn(|_request| async {
                        Ok(hyper::Response::new(Full::new(Bytes::from_static(b"ok"))))
                    });
                    let server_addr = server.addr;
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let phase_delay = Duration::from_millis(100);
                        let connector = DelayedConnector::<$runtime, $connector>::new(phase_delay);
                        let client = HttpEngine::<
                            $runtime,
                            DelayedConnector<$runtime, $connector>,
                            NoopObserver,
                            $mode,
                        >::builder_with_connector(connector)
                        .resolver(DelayedResolver::<$runtime>::new(server_addr, phase_delay))
                        .connect_timeout(Duration::from_millis(150))
                        .timeout(Duration::from_secs(2))
                        .build()
                        .unwrap();

                        let error = client
                            .get(&format!("http://delayed.test:{}/", server_addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();

                        assert_connect_timeout(&error);
                    })
                    .unwrap();
                }

                #[test]
                fn connection_deadline_ends_before_response_waiting() {
                    const CONNECT_TIMEOUT: Duration = Duration::from_millis(120);
                    let server = H1Server::spawn(|_request| async {
                        // The peer has received the request. Hold its headers past the full setup budget.
                        tokio::time::sleep(CONNECT_TIMEOUT + Duration::from_millis(60)).await;
                        Ok(hyper::Response::new(Full::new(Bytes::from_static(b"ok"))))
                    });
                    let addr = server.addr;
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .connect_timeout(CONNECT_TIMEOUT)
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.text().await.unwrap(), "ok");
                        assert_eq!(server.counter.requests(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn stale_pooled_fallback_starts_a_fresh_connection_budget() {
                    let phase_delay = Duration::from_millis(90);
                    let (_server, addr, done) = start_delayed_stale_h1_server(phase_delay);
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector =
                            DelayAfterFirstConnector::<$runtime, $connector>::new(phase_delay);
                        let client = HttpEngine::<
                            $runtime,
                            DelayAfterFirstConnector<$runtime, $connector>,
                            NoopObserver,
                            $mode,
                        >::builder_with_connector(connector)
                        .connect_timeout(Duration::from_millis(150))
                        .timeout(Duration::from_secs(2))
                        .build()
                        .unwrap();
                        let url = format!("http://{addr}/");

                        let warm = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(warm.text().await.unwrap(), "ok");
                        assert!(
                            wait_until::<$runtime>(
                                Duration::from_secs(2),
                                Duration::from_millis(1),
                                || client.pool_stats().reusable_connections > 0
                                    && client.pool_stats().in_flight_requests == 0,
                            )
                            .await,
                            "warm connection did not return to pool"
                        );

                        let response = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(response.text().await.unwrap(), "fresh");
                        done.await.unwrap();
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "rustls")]
            pub mod tls {
                use std::future::pending;
                use std::time::Duration;

                use aioduct::ProxyConfig;
                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct_test_support::LoopbackThread;
                use aioduct_test_support::observation::TestObserver as RecordingObserver;

                use super::super::super::{
                    assert_connect_timeout, start_connect_then_stall, start_stalled_tcp_server,
                    start_tls_connect_then_stall,
                };

                #[test]
                fn coalescing_dns_uses_the_connection_deadline() {
                    let (_server, (addr, der, peer)) =
                        LoopbackThread::spawn(aioduct_test_server::tls::tls_h2_server());
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let observer = RecordingObserver::default();
                        let client = Client::builder()
                            .add_root_certificates(&[aioduct::tls::Certificate::from_der(
                                der.to_vec(),
                            )])
                            .resolver(move |request: aioduct::ResolveRequest| async move {
                                if request.port == addr.port() {
                                    Ok(vec![addr])
                                } else {
                                    pending().await
                                }
                            })
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();

                        let warm = client
                            .get(&format!("https://localhost:{}/", addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(warm.version(), http::Version::HTTP_2);
                        warm.bytes().await.unwrap();
                        let observed = observer.phases().len();
                        let misses = client.pool_stats().checkout_misses;
                        let other_port = if addr.port() > 1 {
                            addr.port() - 1
                        } else {
                            addr.port() + 1
                        };
                        // The same certificate name on a different port is a different origin.
                        // It has a real SAN candidate, but its DNS resolution never completes.
                        let error = client
                            .get(&format!("https://localhost:{other_port}/"))
                            .unwrap()
                            .connect_timeout(Duration::from_millis(60))
                            .send()
                            .await
                            .unwrap_err();

                        assert_connect_timeout(&error);
                        assert!(
                            observer.phases()[observed..]
                                .iter()
                                .any(|phase| phase == "PoolLookup(Miss)"),
                            "coalescing timeout must complete the pool checkout observer phase"
                        );
                        assert_eq!(
                            client.pool_stats().checkout_misses,
                            misses,
                            "alias DNS expired before a fresh dial"
                        );
                        assert_eq!(peer.connections(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn https_proxy_tls_handshake_uses_the_connection_deadline() {
                    let (_server, proxy_addr) = start_stalled_tcp_server();
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
                            .proxy(ProxyConfig::https(&format!("https://{proxy_addr}")).unwrap())
                            .connect_timeout(Duration::from_millis(80))
                            .timeout(Duration::from_secs(1))
                            .build()
                            .unwrap();

                        let error = client
                            .get("http://origin.test/")
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();

                        assert_connect_timeout(&error);
                    })
                    .unwrap();
                }

                #[test]
                fn completed_https_proxy_phases_survive_connection_deadline_cancellation() {
                    let (_server, proxy_addr, proxy_cert) = start_tls_connect_then_stall();
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let observer = RecordingObserver::default();
                        let connector = aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&proxy_cert),
                        );
                        let client = Client::builder()
                            .tls(connector)
                            .resolve_to_addrs("localhost", &[proxy_addr])
                            .proxy(
                                ProxyConfig::https(&format!(
                                    "https://localhost:{}",
                                    proxy_addr.port()
                                ))
                                .unwrap(),
                            )
                            .observer(observer.clone())
                            .connect_timeout(Duration::from_millis(220))
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        let error = client
                            .get("http://origin.test/")
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();

                        assert_connect_timeout(&error);
                        let phases = observer.phases();
                        assert!(
                            phases
                                .iter()
                                .any(|phase| phase == "EstablishmentComplete(TcpConnect)"),
                            "completed proxy TCP phase was lost on cancellation: {phases:?}"
                        );
                        assert!(
                            phases
                                .iter()
                                .any(|phase| phase == "EstablishmentComplete(TlsHandshake)"),
                            "completed proxy TLS phase was lost on cancellation: {phases:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn proxied_origin_tls_handshake_uses_the_connection_deadline() {
                    let (_server, proxy_addr) = start_connect_then_stall();
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
                            .proxy(ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
                            .connect_timeout(Duration::from_millis(80))
                            .timeout(Duration::from_secs(1))
                            .build()
                            .unwrap();

                        let error = client
                            .get("https://origin.test/")
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();

                        assert_connect_timeout(&error);
                    })
                    .unwrap();
                }
            }

            #[cfg(all(feature = "rustls", feature = "http3"))]
            pub mod http3 {
                use std::time::Duration;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct_test_support::LoopbackThread;

                use super::super::super::assert_connect_timeout;

                #[test]
                fn h3_handshake_uses_the_connection_deadline() {
                    aioduct_test_server::tls::install_crypto_provider();
                    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                    let addr = blackhole.local_addr().unwrap();
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
                            .http3(aioduct::Http3Mode::Strict)
                            .connect_timeout(Duration::from_millis(100))
                            .timeout(Duration::from_secs(1))
                            .build()
                            .unwrap();

                        let error = client
                            .get(&format!("https://127.0.0.1:{}/", addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();

                        assert_connect_timeout(&error);
                    })
                    .unwrap();
                    drop(blackhole);
                }

                #[test]
                fn h3_force_addr_uses_the_connection_deadline_path() {
                    let (_server, (addr, _cert, _counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h3::h3_server());
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
                            .http3(aioduct::Http3Mode::Strict)
                            .connect_timeout(Duration::from_secs(2))
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("https://forced.test:{}/", addr.port()))
                            .unwrap()
                            .force_addr(addr)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.status(), http::StatusCode::OK);
                        assert_eq!(response.version(), http::Version::HTTP_3);
                    })
                    .unwrap();
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    connection_acquisition_contract!(
        tokio,
        aioduct::runtime::TokioRuntime,
        TokioClient,
        aioduct::runtime::tokio_rt::TcpConnector,
        aioduct::SendMode
    );

    #[cfg(feature = "smol")]
    connection_acquisition_contract!(
        smol,
        aioduct::runtime::SmolRuntime,
        SmolClient,
        aioduct::runtime::smol_rt::TcpConnector,
        aioduct::SendMode
    );

    #[cfg(feature = "compio")]
    connection_acquisition_contract!(
        compio,
        aioduct::runtime::CompioRuntime,
        CompioClient,
        aioduct::runtime::compio_rt::TcpConnector,
        aioduct::LocalMode
    );
}
