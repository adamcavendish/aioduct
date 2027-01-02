#[cfg(any(feature = "tokio", feature = "smol"))]
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
use aioduct::io::{PollRead, PollWrite};
#[cfg(feature = "compio")]
use aioduct::runtime::ConnectorLocal;
#[cfg(any(feature = "tokio", feature = "smol"))]
use aioduct::runtime::ConnectorSend;
use aioduct::runtime::{RuntimeCompletion, SocketConfig, TransportLifetime};
use aioduct::{
    AioductError, ConnectionEstablishmentPhase, ConnectionObservation, ConnectionObservationEvent,
};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(50);
const TEST_TIMEOUT: Duration = Duration::from_secs(2);

fn assert_connect_timeout(error: &AioductError) {
    assert!(
        matches!(error.inner().unwrap_or(error), AioductError::ConnectTimeout),
        "expected ConnectTimeout, got: {error:?}"
    );
}

struct PendingConnector<S> {
    attempts: Arc<AtomicUsize>,
    _stream: PhantomData<fn() -> S>,
}

impl<S> Default for PendingConnector<S> {
    fn default() -> Self {
        Self {
            attempts: Arc::new(AtomicUsize::new(0)),
            _stream: PhantomData,
        }
    }
}

impl<S> Clone for PendingConnector<S> {
    fn clone(&self) -> Self {
        Self {
            attempts: Arc::clone(&self.attempts),
            _stream: PhantomData,
        }
    }
}

impl<S> PendingConnector<S> {
    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<S> ConnectorSend for PendingConnector<S>
where
    S: PollRead + PollWrite + Send + Unpin + SocketConfig + 'static,
{
    type Stream = S;

    fn connect(
        &self,
        _addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let attempts = Arc::clone(&self.attempts);
        async move {
            attempts.fetch_add(1, Ordering::SeqCst);
            lifetime.close_requested().await;
            lifetime.finish(Ok(()));
            Err(io::ErrorKind::Interrupted.into())
        }
    }
}

#[cfg(feature = "compio")]
impl<S> ConnectorLocal for PendingConnector<S>
where
    S: PollRead + PollWrite + Unpin + SocketConfig + 'static,
{
    type Stream = S;

    async fn connect(
        &self,
        _addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        lifetime.close_requested().await;
        lifetime.finish(Ok(()));
        Err(io::ErrorKind::Interrupted.into())
    }
}

#[derive(Clone, Default)]
struct DeadlineProxyObserver(Arc<Mutex<Vec<&'static str>>>);

aioduct_test_support::impl_connection_observer!(DeadlineProxyObserver);
impl ConnectionObservation for DeadlineProxyObserver {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        if matches!(
            event,
            ConnectionObservationEvent::PhaseCompleted {
                phase: ConnectionEstablishmentPhase::TcpConnect,
                ..
            }
        ) {
            self.0.lock().unwrap().push("tcp");
        }
    }
}

async fn wait_for_connection_attempt<R: RuntimeCompletion, S>(connector: &PendingConnector<S>) {
    for _ in 0..200 {
        if connector.attempts() != 0 {
            return;
        }
        R::sleep(Duration::from_millis(1)).await;
    }
    panic!("connection attempt did not start");
}

fn join_server(server: std::thread::JoinHandle<()>, description: &str) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    while !server.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(server.is_finished(), "timed out waiting for {description}");
    server.join().unwrap();
}

async fn read_headers_tokio(stream: &mut tokio::net::TcpStream) -> io::Result<Vec<u8>> {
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

fn start_stalled_server() -> (SocketAddr, Arc<Mutex<Vec<u8>>>, std::thread::JoinHandle<()>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let received = Arc::new(Mutex::new(Vec::new()));
    let server_received = Arc::clone(&received);
    let server = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = [0u8; 256];
            loop {
                let read = stream.read(&mut bytes).await.unwrap_or(0);
                if read == 0 {
                    break;
                }
                server_received
                    .lock()
                    .unwrap()
                    .extend_from_slice(&bytes[..read]);
            }
        });
    });
    (rx.recv().unwrap(), received, server)
}

fn start_delayed_chain_proxy(
    delay: Duration,
) -> (
    SocketAddr,
    SocketAddr,
    Arc<AtomicUsize>,
    std::thread::JoinHandle<()>,
) {
    let (tx, rx) = std::sync::mpsc::channel();
    let negotiations = Arc::new(AtomicUsize::new(0));
    let server_negotiations = Arc::clone(&negotiations);
    let server = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let first_addr = listener.local_addr().unwrap();
            let second_addr = SocketAddr::from(([127, 0, 0, 1], 65_534));
            tx.send((first_addr, second_addr)).unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();

            let first = read_headers_tokio(&mut stream).await.unwrap();
            assert!(
                first.starts_with(format!("CONNECT {second_addr} HTTP/1.1\r\n").as_bytes()),
                "unexpected first-hop request: {}",
                String::from_utf8_lossy(&first)
            );
            server_negotiations.fetch_add(1, Ordering::SeqCst);
            let mut eof = [0u8; 1];
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = stream.read(&mut eof) => return,
            }
            if stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }

            let second = read_headers_tokio(&mut stream).await.unwrap();
            assert!(
                second.starts_with(b"CONNECT origin.test:80 HTTP/1.1\r\n"),
                "unexpected second-hop request: {}",
                String::from_utf8_lossy(&second)
            );
            server_negotiations.fetch_add(1, Ordering::SeqCst);
            let mut eof = [0u8; 1];
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = stream.read(&mut eof) => return,
            }
            if stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }

            if read_headers_tokio(&mut stream).await.is_ok() {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });
    });
    let (first_addr, second_addr) = rx.recv().unwrap();
    (first_addr, second_addr, negotiations, server)
}

macro_rules! connection_deadline_contract {
    ($name:ident, $runtime:ty, $client:ident, $stream:ty, $mode:ty, $spawn:expr) => {
        pub mod $name {
            pub mod core {
                use std::sync::atomic::Ordering;
                use std::time::Duration;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct::{HttpEngine, NoopObserver, ProxyChain, ProxyConfig};

                use super::super::super::{
                    CONNECT_TIMEOUT, DeadlineProxyObserver, PendingConnector,
                    assert_connect_timeout, join_server, start_delayed_chain_proxy,
                    start_stalled_server, wait_for_connection_attempt,
                };

                #[test]
                fn tcp_connect_uses_the_connection_deadline() {
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = PendingConnector::<$stream>::default();
                        let client = HttpEngine::<
                            $runtime,
                            PendingConnector<$stream>,
                            NoopObserver,
                            $mode,
                        >::builder_with_connector(connector.clone())
                        .connect_timeout(CONNECT_TIMEOUT)
                        .timeout(Duration::from_secs(1))
                        .build()
                        .unwrap();

                        let error = client
                            .get("http://127.0.0.1:9/")
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();

                        assert_connect_timeout(&error);
                        assert_eq!(connector.attempts(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn pool_coordination_uses_the_connection_deadline() {
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let connector = PendingConnector::<$stream>::default();
                        let client = HttpEngine::<
                            $runtime,
                            PendingConnector<$stream>,
                            NoopObserver,
                            $mode,
                        >::builder_with_connector(connector.clone())
                        .timeout(Duration::from_secs(1))
                        .build()
                        .unwrap();
                        let url = "http://127.0.0.1:9/";

                        let (first_tx, first_rx) = futures_channel::oneshot::channel();
                        let first_client = client.clone();
                        $spawn(async move {
                            let result = first_client
                                .get(url)
                                .unwrap()
                                .h2c_prior_knowledge()
                                .connect_timeout(Duration::from_millis(160))
                                .send()
                                .await;
                            let _ = first_tx.send(result);
                        });
                        wait_for_connection_attempt::<$runtime, _>(&connector).await;

                        let error = client
                            .get(url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .connect_timeout(CONNECT_TIMEOUT)
                            .send()
                            .await
                            .unwrap_err();

                        assert_connect_timeout(&error);
                        assert_eq!(
                            connector.attempts(),
                            1,
                            "pool waiter must not start a second connection"
                        );
                        let first_error = first_rx.await.unwrap().unwrap_err();
                        assert_connect_timeout(&first_error);
                    })
                    .unwrap();
                }

                #[test]
                fn connect_response_uses_the_connection_deadline() {
                    let (proxy_addr, received, server) = start_stalled_server();
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let observer = DeadlineProxyObserver::default();
                        let client = Client::builder()
                            .proxy(ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
                            .observer(observer.clone())
                            .connect_timeout(CONNECT_TIMEOUT)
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
                        assert_eq!(
                            observer.0.lock().unwrap().as_slice(),
                            &["tcp"],
                            "completed proxy TCP phase was lost on cancellation"
                        );
                    })
                    .unwrap();
                    join_server(server, "stalled CONNECT server");
                    assert!(
                        received
                            .lock()
                            .unwrap()
                            .starts_with(b"CONNECT origin.test:80 HTTP/1.1\r\n"),
                        "proxy did not receive the CONNECT request"
                    );
                }

                #[test]
                fn socks4_negotiation_uses_the_connection_deadline() {
                    let (proxy_addr, received, server) = start_stalled_server();
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(ProxyConfig::socks4(&format!("socks4a://{proxy_addr}")).unwrap())
                            .connect_timeout(CONNECT_TIMEOUT)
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
                    join_server(server, "stalled SOCKS4 server");
                    assert_eq!(
                        received.lock().unwrap().first(),
                        Some(&0x04),
                        "proxy did not receive a SOCKS4 negotiation"
                    );
                }

                #[test]
                fn socks5_negotiation_uses_the_connection_deadline() {
                    let (proxy_addr, received, server) = start_stalled_server();
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .proxy(
                                ProxyConfig::socks5h(&format!("socks5h://{proxy_addr}")).unwrap(),
                            )
                            .connect_timeout(CONNECT_TIMEOUT)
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
                    join_server(server, "stalled SOCKS5 server");
                    assert_eq!(
                        received.lock().unwrap().first(),
                        Some(&0x05),
                        "proxy did not receive a SOCKS5 negotiation"
                    );
                }

                #[test]
                fn chained_proxy_hops_share_one_connection_budget() {
                    let delay = Duration::from_millis(90);
                    let (first_addr, second_addr, negotiations, server) =
                        start_delayed_chain_proxy(delay);
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let chain = ProxyChain::new(vec![
                            ProxyConfig::http(&format!("http://{first_addr}")).unwrap(),
                            ProxyConfig::http(&format!("http://{second_addr}")).unwrap(),
                        ]);
                        let client = Client::builder()
                            .proxy_chain(chain)
                            .connect_timeout(Duration::from_millis(140))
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
                        assert_eq!(
                            negotiations.load(Ordering::SeqCst),
                            2,
                            "the shared budget expired before the second proxy negotiation began"
                        );
                    })
                    .unwrap();
                    join_server(server, "delayed proxy-chain server");
                }
            }

            #[cfg(feature = "rustls")]
            pub mod tls {
                use std::time::Duration;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;

                use super::super::super::{
                    CONNECT_TIMEOUT, assert_connect_timeout, join_server, start_stalled_server,
                };

                #[test]
                fn origin_tls_handshake_uses_the_connection_deadline() {
                    let (addr, received, server) = start_stalled_server();
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
                            .connect_timeout(CONNECT_TIMEOUT)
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
                    join_server(server, "stalled origin TLS server");
                    assert_eq!(
                        received.lock().unwrap().first(),
                        Some(&0x16),
                        "origin did not receive a TLS handshake record"
                    );
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    connection_deadline_contract!(
        tokio,
        aioduct::runtime::TokioRuntime,
        TokioClient,
        aioduct::runtime::tokio_rt::TokioIo<tokio::net::TcpStream>,
        aioduct::SendMode,
        <aioduct::runtime::TokioRuntime as aioduct::runtime::RuntimePoll>::spawn_send
    );

    #[cfg(feature = "smol")]
    connection_deadline_contract!(
        smol,
        aioduct::runtime::SmolRuntime,
        SmolClient,
        aioduct::runtime::smol_rt::SmolIo<smol::net::TcpStream>,
        aioduct::SendMode,
        <aioduct::runtime::SmolRuntime as aioduct::runtime::RuntimePoll>::spawn_send
    );

    #[cfg(feature = "compio")]
    connection_deadline_contract!(
        compio,
        aioduct::runtime::CompioRuntime,
        CompioClient,
        aioduct::runtime::compio_rt::CompioTcpStream,
        aioduct::LocalMode,
        <aioduct::runtime::CompioRuntime as aioduct::runtime::RuntimeLocal>::spawn_local
    );
}
