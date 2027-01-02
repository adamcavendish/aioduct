use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::io::{PollRead, PollWrite, ReadStatus};
use aioduct::runtime::RuntimeCompletion;
use aioduct_test_server::upgrade::{hyper_read, hyper_read_exact, hyper_write_all};
use bytes::Bytes;
use futures_channel::oneshot;
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::Full;
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;

use crate::forwarding::common::LoopbackThread;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_GREETING: &[u8] = b"upstream-to-downstream";
const DOWNSTREAM_PAYLOAD: &[u8] = b"downstream-to-upstream";
const UPSTREAM_ACK: &[u8] = b"upstream-received-downstream";

type TunnelReport<T> = oneshot::Receiver<Result<T, String>>;
type TunnelSender<T> = Arc<Mutex<Option<oneshot::Sender<Result<T, String>>>>>;

struct FuturesIo<T>(T);

impl<T: futures_io::AsyncRead + Unpin> hyper::rt::Read for FuturesIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut scratch = [0_u8; 8192];
        let limit = scratch.len().min(buf.remaining());
        match Pin::new(&mut self.0).poll_read(cx, &mut scratch[..limit]) {
            Poll::Ready(Ok(n)) => {
                buf.put_slice(&scratch[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: futures_io::AsyncWrite + Unpin> hyper::rt::Write for FuturesIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_close(cx)
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
struct PollExec<R>(std::marker::PhantomData<fn() -> R>);

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<R> Clone for PollExec<R> {
    fn clone(&self) -> Self {
        *self
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<R> Copy for PollExec<R> {}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<R> Default for PollExec<R> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<R, F> hyper::rt::Executor<F> for PollExec<R>
where
    R: aioduct::runtime::RuntimePoll,
    F: Future + Send + 'static,
{
    fn execute(&self, fut: F) {
        R::spawn_send(async move {
            let _ = fut.await;
        });
    }
}

#[cfg(feature = "compio")]
#[derive(Clone, Copy, Default)]
struct LocalExec;

#[cfg(feature = "compio")]
impl<F> hyper::rt::Executor<F> for LocalExec
where
    F: Future + 'static,
{
    fn execute(&self, fut: F) {
        <aioduct::runtime::CompioRuntime as aioduct::runtime::RuntimeLocal>::spawn_local(
            async move {
                let _ = fut.await;
            },
        );
    }
}

async fn hyper_shutdown<T>(io: &mut T) -> Result<(), String>
where
    T: hyper::rt::Write + Unpin,
{
    std::future::poll_fn(|cx| hyper::rt::Write::poll_shutdown(Pin::new(&mut *io), cx))
        .await
        .map_err(|error| format!("tunnel shutdown failed: {error}"))
}

async fn poll_read<T: PollRead>(io: &mut T, bytes: &mut [u8]) -> Result<ReadStatus, String> {
    std::future::poll_fn(|cx| PollRead::poll_read(io, cx, bytes))
        .await
        .map_err(|error| format!("tunnel read failed: {error}"))
}

async fn poll_read_exact<T: PollRead>(io: &mut T, bytes: &mut [u8]) -> Result<(), String> {
    let mut filled = 0;
    while filled < bytes.len() {
        match poll_read(io, &mut bytes[filled..]).await? {
            ReadStatus::Eof => {
                return Err("tunnel closed before the expected bytes arrived".to_owned());
            }
            ReadStatus::Bytes(read) => filled += read,
        }
    }
    Ok(())
}

async fn poll_write_all<T: PollWrite>(io: &mut T, bytes: &[u8]) -> Result<(), String> {
    let mut written = 0;
    while written < bytes.len() {
        let count = std::future::poll_fn(|cx| PollWrite::poll_write(io, cx, &bytes[written..]))
            .await
            .map_err(|error| format!("tunnel write failed: {error}"))?;
        if count == 0 {
            return Err("tunnel write returned zero".to_owned());
        }
        written += count;
    }
    std::future::poll_fn(|cx| PollWrite::poll_flush(io, cx))
        .await
        .map_err(|error| format!("tunnel flush failed: {error}"))
}

async fn poll_shutdown<T: PollWrite>(io: &mut T) -> Result<(), String> {
    std::future::poll_fn(|cx| PollWrite::poll_shutdown(io, cx))
        .await
        .map_err(|error| format!("tunnel shutdown failed: {error}"))
}

async fn await_with_timeout<R, F>(future: F, description: &str) -> F::Output
where
    R: RuntimeCompletion,
    F: Future,
{
    let future = std::pin::pin!(future);
    let sleep = std::pin::pin!(R::sleep(TEST_TIMEOUT));
    match futures_util::future::select(future, sleep).await {
        futures_util::future::Either::Left((output, _)) => output,
        futures_util::future::Either::Right((_, _)) => {
            panic!("timed out waiting for {description}");
        }
    }
}

async fn await_report<R, T>(report: TunnelReport<T>, description: &str) -> T
where
    R: RuntimeCompletion,
{
    await_with_timeout::<R, _>(report, description)
        .await
        .unwrap_or_else(|_| panic!("{description} channel closed"))
        .unwrap_or_else(|error| panic!("{description} failed: {error}"))
}

fn send_report<T>(sender: &TunnelSender<T>, result: Result<T, String>) {
    if let Some(sender) = sender.lock().unwrap().take() {
        let _ = sender.send(result);
    }
}

async fn assert_upgrade_echo<R, T>(upgraded: &mut T, payload: &'static [u8])
where
    R: RuntimeCompletion,
    T: PollRead + PollWrite,
{
    await_with_timeout::<R, _>(
        async {
            poll_write_all(upgraded, payload).await.unwrap();
            let mut echoed = vec![0_u8; payload.len()];
            poll_read_exact(upgraded, &mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
        },
        "upgrade tunnel echo",
    )
    .await;
}

fn start_reusable_upgrade_server(
    protocol: &'static str,
) -> (LoopbackThread, SocketAddr, Arc<AtomicUsize>) {
    let connections = Arc::new(AtomicUsize::new(0));
    let server_connections = connections.clone();

    let (thread, addr) = LoopbackThread::spawn(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                server_connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let io = aioduct_test_server::TokioIo::new(stream);
                    let connection = server_http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(
                                move |mut request: Request<hyper::body::Incoming>| async move {
                                    if request.uri().path() == "/warm" {
                                        return Ok::<_, Infallible>(Response::new(Full::new(
                                            Bytes::from_static(b"warm"),
                                        )));
                                    }

                                    tokio::spawn(async move {
                                        if let Ok(mut upgraded) =
                                            hyper::upgrade::on(&mut request).await
                                        {
                                            let mut buffer = [0_u8; 64];
                                            if let Ok(size) =
                                                hyper_read(&mut upgraded, &mut buffer).await
                                            {
                                                let _ =
                                                    hyper_write_all(&mut upgraded, &buffer[..size])
                                                        .await;
                                            }
                                        }
                                    });
                                    Ok(Response::builder()
                                        .status(StatusCode::SWITCHING_PROTOCOLS)
                                        .header(http::header::CONNECTION, "upgrade")
                                        .header(http::header::UPGRADE, protocol)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap())
                                },
                            ),
                        )
                        .with_upgrades();
                    let _ = connection.await;
                });
            }
        });
        addr
    });

    (thread, addr, connections)
}

#[derive(Debug)]
struct H1UpgradeObservation {
    method: Method,
    path: String,
    version: Version,
    upgrade: Option<String>,
    protocol: Option<String>,
    bytes: Vec<u8>,
}

fn start_h1_upgrade_upstream() -> (
    LoopbackThread,
    SocketAddr,
    TunnelReport<H1UpgradeObservation>,
) {
    let (report_tx, report_rx) = oneshot::channel();
    let report_tx = Arc::new(Mutex::new(Some(report_tx)));

    let (thread, addr) = LoopbackThread::spawn(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let report_tx_for_service = report_tx.clone();
            let service = service_fn(move |mut request: Request<hyper::body::Incoming>| {
                let report_tx = report_tx_for_service.clone();
                async move {
                    let mut observation = H1UpgradeObservation {
                        method: request.method().clone(),
                        path: request.uri().path().to_owned(),
                        version: request.version(),
                        upgrade: request
                            .headers()
                            .get(http::header::UPGRADE)
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned),
                        protocol: request
                            .extensions()
                            .get::<hyper::ext::Protocol>()
                            .map(|protocol| protocol.as_str().to_owned()),
                        bytes: Vec::new(),
                    };
                    let upgrade = hyper::upgrade::on(&mut request);
                    tokio::spawn(async move {
                        let result = async {
                            let mut tunnel = upgrade
                                .await
                                .map_err(|error| format!("upstream upgrade failed: {error}"))?;
                            hyper_write_all(&mut tunnel, UPSTREAM_GREETING).await?;
                            let mut payload = vec![0_u8; DOWNSTREAM_PAYLOAD.len()];
                            hyper_read_exact(&mut tunnel, &mut payload).await?;
                            observation.bytes = payload;
                            hyper_write_all(&mut tunnel, UPSTREAM_ACK).await?;
                            hyper_shutdown(&mut tunnel).await?;
                            let mut extra = [0_u8; 1];
                            if hyper_read(&mut tunnel, &mut extra).await? != 0 {
                                return Err(
                                    "upstream received bytes after the expected payload".to_owned()
                                );
                            }
                            Ok(observation)
                        }
                        .await;
                        send_report(&report_tx, result);
                    });

                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header(http::header::CONNECTION, "upgrade")
                            .header(http::header::UPGRADE, "aioduct-test")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                }
            });
            let result = server_http1::Builder::new()
                .serve_connection(aioduct_test_server::TokioIo::new(stream), service)
                .with_upgrades()
                .await;
            if let Err(error) = result {
                send_report(&report_tx, Err(format!("upstream server failed: {error}")));
            }
        });
        addr
    });

    (thread, addr, report_rx)
}

async fn h2_connect_echo_response(
    mut request: Request<hyper::body::Incoming>,
    expected_protocol: Option<&'static str>,
    expected_authority: Option<String>,
    expected_path: Option<&'static str>,
    closed_tunnels: Arc<AtomicUsize>,
    initial_delay: Option<Duration>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if request.method() != Method::CONNECT {
        return Ok(Response::new(Full::new(Bytes::from_static(b"ordinary"))));
    }

    assert_eq!(
        request
            .extensions()
            .get::<hyper::ext::Protocol>()
            .map(hyper::ext::Protocol::as_str),
        expected_protocol
    );
    if expected_protocol.is_some() {
        assert_eq!(request.uri().scheme_str(), Some("http"));
        if let Some(expected_authority) = expected_authority {
            assert_eq!(
                request.uri().authority().map(http::uri::Authority::as_str),
                Some(expected_authority.as_str())
            );
        }
        if let Some(expected_path) = expected_path {
            assert_eq!(request.uri().path(), expected_path);
        }
    } else {
        assert_eq!(
            request.uri().authority().map(http::uri::Authority::as_str),
            Some("target.example:443")
        );
    }

    tokio::spawn(async move {
        let Ok(mut upgraded) = hyper::upgrade::on(&mut request).await else {
            return;
        };
        if let Some(delay) = initial_delay {
            tokio::time::sleep(delay).await;
        }
        let mut buffer = [0_u8; 64];
        loop {
            let read = match hyper_read(&mut upgraded, &mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            if hyper_write_all(&mut upgraded, &buffer[..read])
                .await
                .is_err()
            {
                break;
            }
        }
        closed_tunnels.fetch_add(1, Ordering::SeqCst);
    });
    Ok(Response::new(Full::new(Bytes::new())))
}

struct H2ConnectServer {
    _thread: LoopbackThread,
    address: SocketAddr,
    connections: Arc<AtomicUsize>,
    closed_tunnels: Arc<AtomicUsize>,
}

fn start_h2_connect_echo_server(
    expected_protocol: Option<&'static str>,
    expected_path: Option<&'static str>,
    initial_delay: Option<Duration>,
) -> H2ConnectServer {
    let connections = Arc::new(AtomicUsize::new(0));
    let server_connections = connections.clone();
    let closed_tunnels = Arc::new(AtomicUsize::new(0));
    let server_closed_tunnels = closed_tunnels.clone();

    let (thread, address) = LoopbackThread::spawn(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                server_connections.fetch_add(1, Ordering::SeqCst);
                let closed_tunnels = server_closed_tunnels.clone();
                let expected_authority = Some(addr.to_string());
                tokio::spawn(async move {
                    let io = aioduct_test_server::TokioIo::new(stream);
                    let _ = server_http2::Builder::new(aioduct_test_server::TokioExec)
                        .enable_connect_protocol()
                        .serve_connection(
                            io,
                            service_fn(move |request| {
                                h2_connect_echo_response(
                                    request,
                                    expected_protocol,
                                    expected_authority.clone(),
                                    expected_path,
                                    closed_tunnels.clone(),
                                    initial_delay,
                                )
                            }),
                        )
                        .await;
                });
            }
        });
        addr
    });

    H2ConnectServer {
        _thread: thread,
        address,
        connections,
        closed_tunnels,
    }
}

#[cfg(feature = "rustls")]
fn start_tls_h2_connect_echo_server(
    expected_protocol: Option<&'static str>,
) -> (
    LoopbackThread,
    SocketAddr,
    rustls::pki_types::CertificateDer<'static>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    aioduct_test_server::tls::install_crypto_provider();
    let certificate = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
    let certificate_der = certificate.cert_der.clone();
    let mut server_config =
        rustls::ServerConfig::builder_with_provider(aioduct_test_server::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert_der], certificate.key_der)
            .unwrap();
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let negotiated_h2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server_negotiated_h2 = negotiated_h2.clone();

    let (thread, addr) = LoopbackThread::spawn(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let server_negotiated_h2 = server_negotiated_h2.clone();
                let closed_tunnels = Arc::new(AtomicUsize::new(0));
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    assert_eq!(
                        stream.get_ref().1.alpn_protocol(),
                        Some(b"h2".as_slice()),
                        "TLS CONNECT must negotiate HTTP/2 with ALPN"
                    );
                    server_negotiated_h2.store(true, Ordering::Release);
                    let io = aioduct_test_server::TokioIo::new(stream);
                    let _ = server_http2::Builder::new(aioduct_test_server::TokioExec)
                        .enable_connect_protocol()
                        .serve_connection(
                            io,
                            service_fn(move |mut request: Request<hyper::body::Incoming>| {
                                let closed_tunnels = closed_tunnels.clone();
                                async move {
                                    assert_eq!(
                                        request
                                            .extensions()
                                            .get::<hyper::ext::Protocol>()
                                            .map(hyper::ext::Protocol::as_str),
                                        expected_protocol
                                    );
                                    tokio::spawn(async move {
                                        if let Ok(mut upgraded) =
                                            hyper::upgrade::on(&mut request).await
                                        {
                                            let mut buffer = [0_u8; 64];
                                            loop {
                                                let read =
                                                    match hyper_read(&mut upgraded, &mut buffer)
                                                        .await
                                                    {
                                                        Ok(0) | Err(_) => break,
                                                        Ok(read) => read,
                                                    };
                                                if hyper_write_all(&mut upgraded, &buffer[..read])
                                                    .await
                                                    .is_err()
                                                {
                                                    break;
                                                }
                                            }
                                            closed_tunnels.fetch_add(1, Ordering::SeqCst);
                                        }
                                    });
                                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        addr
    });

    (thread, addr, certificate_der, negotiated_h2)
}

fn h2_connect_request(expected_protocol: Option<&'static str>, path: &str) -> Request<Full<Bytes>> {
    let uri = if expected_protocol.is_some() {
        format!("http://downstream.test{path}")
    } else {
        "target.example:443".to_owned()
    };
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .version(Version::HTTP_2)
        .body(Full::new(Bytes::new()))
        .unwrap();
    if let Some(protocol) = expected_protocol {
        request
            .extensions_mut()
            .insert(aioduct::Protocol::from_static(protocol));
    }
    request
}

async fn open_raw_h1_upgrade(address: SocketAddr) -> FuturesIo<smol::net::TcpStream> {
    let mut stream = FuturesIo(smol::net::TcpStream::connect(address).await.unwrap());
    let request = format!(
        "GET /chat HTTP/1.1\r\nHost: {address}\r\nConnection: upgrade\r\nUpgrade: aioduct-test\r\n\r\n"
    );
    hyper_write_all(&mut stream, request.as_bytes())
        .await
        .unwrap();

    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        assert!(headers.len() < 16 * 1024, "response headers are too large");
        let mut byte = [0_u8; 1];
        hyper_read_exact(&mut stream, &mut byte).await.unwrap();
        headers.push(byte[0]);
    }
    let headers = String::from_utf8(headers).unwrap();
    assert!(
        headers.starts_with("HTTP/1.1 101 "),
        "unexpected upgrade response: {headers}"
    );
    stream
}

macro_rules! forwarding_upgrades_contract {
    ($name:ident, $runtime:ty, $client:ident, $spawn:expr, $exec:expr) => {
        pub mod $name {
            pub mod core {
                use std::convert::Infallible;
                use std::sync::atomic::Ordering;
                use std::sync::{Arc, Mutex};
                use std::time::Duration;

                use aioduct::io::ReadStatus;
                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct_test_server::upgrade::{
                    hyper_read, hyper_read_exact, hyper_write_all,
                };
                use bytes::Bytes;
                use futures_channel::oneshot;
                use http::{Method, Request, Response, StatusCode, Uri, Version};
                use http_body_util::Full;
                use hyper::client::conn::http2 as client_http2;
                use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
                use hyper::service::service_fn;

                use super::super::super::{
                    DOWNSTREAM_PAYLOAD, FuturesIo, H2ConnectServer, TEST_TIMEOUT, UPSTREAM_ACK,
                    UPSTREAM_GREETING, assert_upgrade_echo, await_report, await_with_timeout,
                    h2_connect_request, hyper_shutdown, open_raw_h1_upgrade, poll_read,
                    poll_read_exact, poll_shutdown, poll_write_all, send_report,
                    start_h1_upgrade_upstream, start_h2_connect_echo_server,
                    start_reusable_upgrade_server,
                };
                use crate::forwarding::common::valid_forward_request;

                #[test]
                fn rejects_invalid_or_hook_mutated_connect_protocol_before_io() {
                    #[derive(Clone, Copy)]
                    enum Case {
                        Create,
                        Remove,
                        Change,
                        Invalid,
                    }

                    for case in [Case::Create, Case::Remove, Case::Change, Case::Invalid] {
                        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                        listener.set_nonblocking(true).unwrap();
                        let addr = listener.local_addr().unwrap();

                        <$runtime as RuntimeCompletion>::block_on(async {
                            let mut request = Request::builder()
                                .method(Method::CONNECT)
                                .uri(if matches!(case, Case::Create) {
                                    "downstream.test:443"
                                } else {
                                    "http://downstream.test/tunnel"
                                })
                                .version(Version::HTTP_2)
                                .body(Full::new(Bytes::new()))
                                .unwrap();
                            if !matches!(case, Case::Create) {
                                request.extensions_mut().insert(
                                    if matches!(case, Case::Invalid) {
                                        aioduct::Protocol::from_static("two words")
                                    } else {
                                        aioduct::Protocol::from_static("websocket")
                                    },
                                );
                            }

                            let error = Client::new()
                                .forward(request)
                                .upstream(format!("http://{addr}").parse::<Uri>().unwrap())
                                .h2c()
                                .on_request(move |parts| match case {
                                    Case::Create => {
                                        parts
                                            .extensions
                                            .insert(aioduct::Protocol::from_static("websocket"));
                                    }
                                    Case::Remove => {
                                        parts.extensions.remove::<aioduct::Protocol>();
                                    }
                                    Case::Change => {
                                        parts
                                            .extensions
                                            .insert(aioduct::Protocol::from_static("connect-udp"));
                                    }
                                    Case::Invalid => {}
                                })
                                .send()
                                .await
                                .unwrap_err();
                            assert!(
                                matches!(
                                    error,
                                    aioduct::AioductError::Unsupported(_)
                                        | aioduct::AioductError::InvalidHeader(_)
                                ),
                                "{error}"
                            );
                        })
                        .unwrap();

                        assert_eq!(
                            listener.accept().unwrap_err().kind(),
                            std::io::ErrorKind::WouldBlock,
                            "invalid protocol metadata reached upstream I/O"
                        );
                    }
                }

                #[test]
                fn h1_upgrade_reuses_warm_connection_and_survives_response_hook_extension_clear() {
                    let (_server, upstream_addr, connections) =
                        start_reusable_upgrade_server("websocket");

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let upstream: Uri = format!("http://{upstream_addr}").parse().unwrap();

                        let warm = Request::builder()
                            .method(Method::GET)
                            .uri("/warm")
                            .version(Version::HTTP_2)
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let warm = client
                            .forward(warm)
                            .upstream(upstream.clone())
                            .on_request(|parts| parts.version = Version::HTTP_11)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(warm.text().await.unwrap(), "warm");
                        for _ in 0..100 {
                            if client.pool_stats().reusable_connections == 1 {
                                break;
                            }
                            <$runtime as RuntimeCompletion>::sleep(Duration::from_millis(1)).await;
                        }
                        assert_eq!(client.pool_stats().reusable_connections, 1);

                        let upgrade = Request::builder()
                            .method(Method::GET)
                            .uri("/ws")
                            .header(http::header::CONNECTION, "Upgrade")
                            .header(http::header::UPGRADE, "websocket")
                            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                            .header("sec-websocket-version", "13")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        let response = client
                            .forward(valid_forward_request(upgrade))
                            .upstream(upstream)
                            .on_response(|response| response.extensions_mut().clear())
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
                        assert!(response.headers().get(http::header::UPGRADE).is_some());
                        assert!(response.headers().get(http::header::CONNECTION).is_some());

                        let mut upgraded = response.upgrade().await.unwrap();
                        assert_upgrade_echo::<$runtime, _>(&mut upgraded, b"reused upgrade").await;
                    })
                    .unwrap();

                    assert_eq!(
                        connections.load(Ordering::SeqCst),
                        1,
                        "ordinary request and upgrade should share one HTTP/1.1 connection"
                    );
                }

                #[test]
                fn response_hook_cannot_change_selected_upgrade_protocol() {
                    let (_server, upstream_addr, _connections) =
                        start_reusable_upgrade_server("test");

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let request = Request::builder()
                            .method(Method::GET)
                            .uri("/upgrade")
                            .header(http::header::CONNECTION, "upgrade")
                            .header(http::header::UPGRADE, "test, alternate")
                            .body(Full::new(Bytes::new()))
                            .unwrap();

                        let error = client
                            .forward(valid_forward_request(request))
                            .upstream(format!("http://{upstream_addr}").parse::<Uri>().unwrap())
                            .on_response(|response| {
                                response.headers_mut().insert(
                                    http::header::UPGRADE,
                                    http::HeaderValue::from_static("alternate"),
                                );
                            })
                            .send()
                            .await
                            .unwrap_err();

                        assert!(
                            matches!(error, aioduct::AioductError::InvalidHeader(_)),
                            "{error}"
                        );
                        assert!(error.to_string().contains("upstream-selected"), "{error}");
                    })
                    .unwrap();
                }

                #[test]
                fn h2_extended_connect_survives_response_hook_extension_clear_and_retains_capacity()
                {
                    let server = start_h2_connect_echo_server(Some("websocket"), Some("/tunnel"), None);
                    let upstream_addr = server.address;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .pool_http2_expand_to(2)
                            .pool_max_in_flight_requests_per_connection(1)
                            .build()
                            .unwrap();

                        let response = client
                            .forward(h2_connect_request(Some("websocket"), "/tunnel"))
                            .upstream(format!("http://{upstream_addr}").parse::<Uri>().unwrap())
                            .h2c()
                            .on_response(|response| response.extensions_mut().clear())
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);

                        let mut upgraded = response.upgrade().await.unwrap();
                        assert_upgrade_echo::<$runtime, _>(&mut upgraded, b"h2 tunnel test").await;
                        let raw = upgraded.into_inner();

                        let ordinary = client
                            .get(&format!("http://{upstream_addr}/ordinary"))
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(ordinary.text().await.unwrap(), "ordinary");
                        assert_eq!(
                            server.connections.load(Ordering::SeqCst),
                            2,
                            "into_inner must retain the H2 CONNECT stream permit"
                        );
                        drop(raw);
                    })
                    .unwrap();
                }

                async fn assert_h2_connect_reuses_transport(expected_protocol: Option<&'static str>) {
                    let server = start_h2_connect_echo_server(expected_protocol, Some("/tunnel"), None);
                    let upstream = server.address;
                    let client = Client::builder()
                        .timeout(TEST_TIMEOUT)
                        .pool_max_in_flight_requests_per_connection(2)
                        .build()
                        .unwrap();

                    let mut forward = client
                        .forward(h2_connect_request(expected_protocol, "/tunnel"))
                        .upstream(format!("http://{upstream}").parse::<Uri>().unwrap())
                        .h2c();
                    if expected_protocol.is_some() {
                        forward = forward.on_response(|response| response.extensions_mut().clear());
                    }
                    let response = forward.send().await.unwrap();
                    assert_eq!(response.status(), StatusCode::OK);

                    let mut tunnel = await_with_timeout::<$runtime, _>(
                        response.upgrade(),
                        "H2 CONNECT upgrade",
                    )
                    .await
                    .unwrap()
                    .into_inner();
                    assert_upgrade_echo::<$runtime, _>(&mut tunnel, b"h2 connect live").await;

                    let ordinary = client
                        .get(&format!("http://{upstream}/ordinary"))
                        .unwrap()
                        .h2c_prior_knowledge()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(ordinary.text().await.unwrap(), "ordinary");
                    assert_eq!(
                        server.connections.load(Ordering::SeqCst),
                        1,
                        "an open H2 CONNECT tunnel must leave spare stream capacity reusable"
                    );
                    drop(client);
                    assert_upgrade_echo::<$runtime, _>(&mut tunnel, DOWNSTREAM_PAYLOAD).await;
                }

                #[test]
                fn h2_ordinary_connect_reuses_transport_while_tunnel_is_open() {
                    <$runtime as RuntimeCompletion>::block_on(assert_h2_connect_reuses_transport(
                        None,
                    ))
                    .unwrap();
                }

                #[test]
                fn h2_extended_connect_reuses_transport_while_tunnel_is_open() {
                    <$runtime as RuntimeCompletion>::block_on(assert_h2_connect_reuses_transport(
                        Some("websocket"),
                    ))
                    .unwrap();
                }

                async fn assert_h2_connect_clean_close_reuses_budget(
                    server: &H2ConnectServer,
                    expected_protocol: Option<&'static str>,
                ) {
                    let upstream = server.address;
                    let client = Client::builder()
                        .timeout(TEST_TIMEOUT)
                        .pool_max_in_flight_requests_per_connection(1)
                        .pool_idle_timeout(Duration::from_secs(60))
                        .build()
                        .unwrap();

                    for round in 0..3 {
                        let response = client
                            .forward(h2_connect_request(expected_protocol, "/tunnel"))
                            .upstream(format!("http://{upstream}").parse::<Uri>().unwrap())
                            .h2c()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);

                        let mut tunnel = await_with_timeout::<$runtime, _>(
                            response.upgrade(),
                            "H2 CONNECT upgrade",
                        )
                        .await
                        .unwrap()
                        .into_inner();
                        let payload = format!("clean-tunnel-round-{round}");
                        poll_write_all(&mut tunnel, payload.as_bytes())
                            .await
                            .unwrap();
                        poll_shutdown(&mut tunnel).await.unwrap();
                        let mut echoed = vec![0u8; payload.len()];
                        poll_read_exact(&mut tunnel, &mut echoed).await.unwrap();
                        assert_eq!(echoed, payload.as_bytes());
                        let mut eof = [0u8; 8];
                        assert_eq!(
                            poll_read(&mut tunnel, &mut eof).await.unwrap(),
                            ReadStatus::Eof,
                            "clean peer shutdown must deliver EOF"
                        );
                        drop(tunnel);
                    }

                    let ordinary = client
                        .get(&format!("http://{upstream}/ordinary"))
                        .unwrap()
                        .h2c_prior_knowledge()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(ordinary.text().await.unwrap(), "ordinary");
                    assert_eq!(
                        server.connections.load(Ordering::SeqCst),
                        1,
                        "cleanly closed H2 CONNECT tunnels must return ExchangeBudget slots and reuse 1 TCP connection"
                    );
                    assert_eq!(client.pool_stats().reusable_connections, 1);
                }

                #[test]
                fn h2_ordinary_connect_clean_close_releases_budget_and_reuses_connection() {
                    let server = start_h2_connect_echo_server(None, Some("/tunnel"), None);
                    <$runtime as RuntimeCompletion>::block_on(
                        assert_h2_connect_clean_close_reuses_budget(&server, None),
                    )
                    .unwrap();
                }

                #[test]
                fn h2_extended_connect_clean_close_releases_budget_and_reuses_connection() {
                    let server =
                        start_h2_connect_echo_server(Some("websocket"), Some("/tunnel"), None);
                    <$runtime as RuntimeCompletion>::block_on(
                        assert_h2_connect_clean_close_reuses_budget(&server, Some("websocket")),
                    )
                    .unwrap();
                }

                #[test]
                fn no_connection_reuse_keeps_h2_ordinary_connect_tunnel_alive() {
                    let server =
                        start_h2_connect_echo_server(None, None, Some(Duration::from_millis(50)));
                    let upstream_addr = server.address;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder().no_connection_reuse().build().unwrap();
                        let response = client
                            .forward(h2_connect_request(None, "/tunnel"))
                            .upstream(format!("http://{upstream_addr}").parse::<Uri>().unwrap())
                            .h2c()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);

                        let mut upgraded = await_with_timeout::<$runtime, _>(
                            response.upgrade(),
                            "unpooled H2 CONNECT upgrade",
                        )
                        .await
                        .unwrap()
                        .into_inner();
                        assert_upgrade_echo::<$runtime, _>(&mut upgraded, b"delayed tunnel").await;
                        assert_eq!(client.pool_stats().reusable_connections, 0);
                    })
                    .unwrap();

                    assert_eq!(
                        server.connections.load(Ordering::SeqCst),
                        1,
                        "the unpooled CONNECT should use exactly one live H2 connection"
                    );
                }

                async fn assert_converted_h2_response_closes_tunnel(
                    expected_protocol: Option<&'static str>,
                ) {
                    let server = start_h2_connect_echo_server(expected_protocol, Some("/tunnel"), None);
                    let upstream = server.address;
                    let client = Client::builder()
                        .timeout(TEST_TIMEOUT)
                        .pool_http2_expand_to(2)
                        .pool_max_in_flight_requests_per_connection(1)
                        .build()
                        .unwrap();

                    let response = client
                        .forward(h2_connect_request(expected_protocol, "/tunnel"))
                        .upstream(format!("http://{upstream}").parse::<Uri>().unwrap())
                        .h2c()
                        .send()
                        .await
                        .unwrap();

                    let extensions = response.extensions().clone();
                    let mut raw = response.into_http_response();
                    assert!(extensions.get::<hyper::upgrade::OnUpgrade>().is_none());
                    assert!(hyper::upgrade::on(&mut raw).await.is_err());
                    await_with_timeout::<$runtime, _>(
                        async {
                            while server.closed_tunnels.load(Ordering::SeqCst) == 0 {
                                <$runtime as RuntimeCompletion>::sleep(Duration::from_millis(1))
                                    .await;
                            }
                        },
                        "peer closure of the unclaimed H2 tunnel",
                    )
                    .await;

                    let ordinary = client
                        .get(&format!("http://{upstream}/ordinary"))
                        .unwrap()
                        .h2c_prior_knowledge()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(ordinary.text().await.unwrap(), "ordinary");
                    assert_eq!(
                        server.connections.load(Ordering::SeqCst),
                        2,
                        "abandoning the last tunnel retires its H2 connection"
                    );
                    drop((raw, extensions));
                }

                #[test]
                fn converted_h2_ordinary_connect_closes_tunnel_and_retires_transport() {
                    <$runtime as RuntimeCompletion>::block_on(
                        assert_converted_h2_response_closes_tunnel(None),
                    )
                    .unwrap();
                }

                #[test]
                fn converted_h2_extended_connect_closes_tunnel_and_retires_transport() {
                    <$runtime as RuntimeCompletion>::block_on(
                        assert_converted_h2_response_closes_tunnel(Some("websocket")),
                    )
                    .unwrap();
                }

                #[test]
                fn real_incoming_h1_upgrade_round_trips_tunnel_bytes() {
                    let (_upstream_thread, upstream_addr, upstream_report) =
                        start_h1_upgrade_upstream();

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder().timeout(TEST_TIMEOUT).build().unwrap();
                        let upstream: Uri = format!("http://{upstream_addr}").parse().unwrap();
                        let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let broker_addr = listener.local_addr().unwrap();
                        let (broker_tx, broker_rx) = oneshot::channel();
                        let broker_tx = Arc::new(Mutex::new(Some(broker_tx)));

                        $spawn(async move {
                            let (stream, _) = listener.accept().await.unwrap();
                            let broker_tx_for_service = broker_tx.clone();
                            let service = service_fn(
                                move |mut request: Request<hyper::body::Incoming>| {
                                    let client = client.clone();
                                    let upstream = upstream.clone();
                                    let broker_tx = broker_tx_for_service.clone();
                                    async move {
                                        let downstream_upgrade = hyper::upgrade::on(&mut request);
                                        let upstream_response = match client
                                            .forward(request)
                                            .upstream(upstream)
                                            .send()
                                            .await
                                        {
                                            Ok(response) => response,
                                            Err(error) => {
                                                return Ok::<_, Infallible>(
                                                    Response::builder()
                                                        .status(StatusCode::BAD_GATEWAY)
                                                        .body(Full::new(Bytes::from(
                                                            error.to_string(),
                                                        )))
                                                        .unwrap(),
                                                );
                                            }
                                        };
                                        let status = upstream_response.status();
                                        let version = upstream_response.version();
                                        let headers = upstream_response.headers().clone();

                                        $spawn(async move {
                                            let result = async {
                                                let mut downstream = downstream_upgrade
                                                    .await
                                                    .map_err(|error| {
                                                        format!("downstream upgrade failed: {error}")
                                                    })?;
                                                let mut upstream = upstream_response
                                                    .upgrade()
                                                    .await
                                                    .map_err(|error| {
                                                        format!("forwarded upgrade failed: {error}")
                                                    })?;

                                                let mut greeting = vec![0_u8; UPSTREAM_GREETING.len()];
                                                poll_read_exact(&mut upstream, &mut greeting)
                                                    .await?;
                                                hyper_write_all(&mut downstream, &greeting).await?;
                                                let mut payload = vec![0_u8; DOWNSTREAM_PAYLOAD.len()];
                                                hyper_read_exact(&mut downstream, &mut payload)
                                                    .await?;
                                                poll_write_all(&mut upstream, &payload).await?;
                                                let mut acknowledgement =
                                                    vec![0_u8; UPSTREAM_ACK.len()];
                                                poll_read_exact(
                                                    &mut upstream,
                                                    &mut acknowledgement,
                                                )
                                                .await?;
                                                hyper_write_all(&mut downstream, &acknowledgement)
                                                    .await?;
                                                poll_shutdown(&mut upstream).await?;
                                                hyper_shutdown(&mut downstream).await?;
                                                Ok(payload)
                                            }
                                            .await;
                                            send_report(&broker_tx, result);
                                        });

                                        let mut response = Response::new(Full::new(Bytes::new()));
                                        *response.status_mut() = status;
                                        *response.version_mut() = version;
                                        *response.headers_mut() = headers;
                                        Ok(response)
                                    }
                                },
                            );
                            let result = server_http1::Builder::new()
                                .serve_connection(FuturesIo(stream), service)
                                .with_upgrades()
                                .await;
                            if let Err(error) = result {
                                send_report(&broker_tx, Err(format!("broker server failed: {error}")));
                            }
                        });

                        let mut tunnel = open_raw_h1_upgrade(broker_addr).await;
                        let mut greeting = vec![0_u8; UPSTREAM_GREETING.len()];
                        hyper_read_exact(&mut tunnel, &mut greeting).await.unwrap();
                        assert_eq!(greeting, UPSTREAM_GREETING);
                        hyper_write_all(&mut tunnel, DOWNSTREAM_PAYLOAD)
                            .await
                            .unwrap();
                        let mut acknowledgement = vec![0_u8; UPSTREAM_ACK.len()];
                        hyper_read_exact(&mut tunnel, &mut acknowledgement)
                            .await
                            .unwrap();
                        assert_eq!(acknowledgement, UPSTREAM_ACK);
                        hyper_shutdown(&mut tunnel).await.unwrap();
                        drop(tunnel);

                        let observed =
                            await_report::<$runtime, _>(upstream_report, "H1 upgrade upstream report")
                                .await;
                        assert_eq!(observed.method, Method::GET);
                        assert_eq!(observed.path, "/chat");
                        assert_eq!(observed.version, Version::HTTP_11);
                        assert_eq!(observed.upgrade.as_deref(), Some("aioduct-test"));
                        assert_eq!(observed.protocol, None);
                        assert_eq!(observed.bytes, DOWNSTREAM_PAYLOAD);

                        assert_eq!(
                            await_report::<$runtime, _>(broker_rx, "H1 upgrade bridge report").await,
                            DOWNSTREAM_PAYLOAD
                        );
                    })
                    .unwrap();
                }

                async fn assert_real_incoming_h2_connect_round_trips(
                    expected_protocol: Option<&'static str>,
                ) {
                    let server = start_h2_connect_echo_server(expected_protocol, Some("/chat"), None);
                    let client = Client::builder().timeout(TEST_TIMEOUT).build().unwrap();
                    let upstream: Uri = format!("http://{}", server.address).parse().unwrap();

                    let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let broker_addr = listener.local_addr().unwrap();
                    let (broker_tx, broker_rx) = oneshot::channel();
                    let broker_tx = Arc::new(Mutex::new(Some(broker_tx)));

                    $spawn(async move {
                        let (stream, _) = listener.accept().await.unwrap();
                        let broker_tx_for_service = broker_tx.clone();
                        let service = service_fn(
                            move |mut request: Request<hyper::body::Incoming>| {
                                let client = client.clone();
                                let upstream = upstream.clone();
                                let broker_tx = broker_tx_for_service.clone();
                                async move {
                                    if let Some(protocol) = request
                                        .extensions_mut()
                                        .remove::<hyper::ext::Protocol>()
                                    {
                                        request
                                            .extensions_mut()
                                            .insert(aioduct::Protocol::from(protocol.as_str()));
                                    }
                                    let downstream_upgrade = hyper::upgrade::on(&mut request);
                                    let upstream_response = match client
                                        .forward(request)
                                        .upstream(upstream)
                                        .h2c()
                                        .send()
                                        .await
                                    {
                                        Ok(response) => response,
                                        Err(error) => {
                                            return Ok::<_, Infallible>(
                                                Response::builder()
                                                    .status(StatusCode::BAD_GATEWAY)
                                                    .body(Full::new(Bytes::from(error.to_string())))
                                                    .unwrap(),
                                            );
                                        }
                                    };
                                    let status = upstream_response.status();
                                    let headers = upstream_response.headers().clone();

                                    $spawn(async move {
                                        let result = async {
                                            let mut downstream = downstream_upgrade
                                                .await
                                                .map_err(|error| {
                                                    format!("downstream H2 upgrade failed: {error}")
                                                })?;
                                            let mut upstream = upstream_response
                                                .upgrade()
                                                .await
                                                .map_err(|error| {
                                                    format!("upstream H2 upgrade failed: {error}")
                                                })?;
                                            let mut payload = vec![0_u8; DOWNSTREAM_PAYLOAD.len()];
                                            hyper_read_exact(&mut downstream, &mut payload).await?;
                                            poll_write_all(&mut upstream, &payload).await?;
                                            let mut echoed = vec![0_u8; payload.len()];
                                            poll_read_exact(&mut upstream, &mut echoed).await?;
                                            hyper_write_all(&mut downstream, &echoed).await?;
                                            let mut extra = [0_u8; 1];
                                            if hyper_read(&mut downstream, &mut extra).await? != 0 {
                                                return Err(
                                                    "downstream sent bytes after the expected payload"
                                                        .to_owned(),
                                                );
                                            }
                                            poll_shutdown(&mut upstream).await?;
                                            hyper_shutdown(&mut downstream).await?;
                                            Ok(payload)
                                        }
                                        .await;
                                        send_report(&broker_tx, result);
                                    });

                                    let mut response = Response::new(Full::new(Bytes::new()));
                                    *response.status_mut() = status;
                                    *response.version_mut() = Version::HTTP_2;
                                    *response.headers_mut() = headers;
                                    Ok(response)
                                }
                            },
                        );
                        let result = server_http2::Builder::new($exec)
                            .enable_connect_protocol()
                            .serve_connection(FuturesIo(stream), service)
                            .await;
                        if let Err(error) = result {
                            send_report(&broker_tx, Err(format!("H2 broker server failed: {error}")));
                        }
                    });

                    let stream = smol::net::TcpStream::connect(broker_addr).await.unwrap();
                    let (mut sender, connection) = client_http2::Builder::new($exec)
                        .handshake(FuturesIo(stream))
                        .await
                        .unwrap();
                    $spawn(async move {
                        let _ = connection.await;
                    });
                    sender.ready().await.unwrap();

                    let mut client_request = h2_connect_request(expected_protocol, "/chat");
                    if let Some(protocol) = client_request
                        .extensions_mut()
                        .remove::<aioduct::Protocol>()
                    {
                        client_request
                            .extensions_mut()
                            .insert(hyper::ext::Protocol::from(protocol.as_str()));
                    }
                    let mut response = sender.send_request(client_request).await.unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    let mut tunnel = await_with_timeout::<$runtime, _>(
                        hyper::upgrade::on(&mut response),
                        "real-Incoming H2 CONNECT upgrade",
                    )
                    .await
                    .unwrap();
                    hyper_write_all(&mut tunnel, DOWNSTREAM_PAYLOAD)
                        .await
                        .unwrap();
                    let mut echoed = [0_u8; DOWNSTREAM_PAYLOAD.len()];
                    hyper_read_exact(&mut tunnel, &mut echoed).await.unwrap();
                    assert_eq!(&echoed, DOWNSTREAM_PAYLOAD);
                    hyper_shutdown(&mut tunnel).await.unwrap();

                    assert_eq!(
                        await_report::<$runtime, _>(broker_rx, "real-Incoming H2 CONNECT bridge")
                            .await,
                        DOWNSTREAM_PAYLOAD
                    );
                    drop(tunnel);
                    drop(sender);
                    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
                }

                #[test]
                fn real_incoming_h2_ordinary_connect_round_trips_tunnel_bytes() {
                    <$runtime as RuntimeCompletion>::block_on(
                        assert_real_incoming_h2_connect_round_trips(None),
                    )
                    .unwrap();
                }

                #[test]
                fn real_incoming_h2_extended_connect_round_trips_tunnel_bytes() {
                    <$runtime as RuntimeCompletion>::block_on(
                        assert_real_incoming_h2_connect_round_trips(Some("websocket")),
                    )
                    .unwrap();
                }
            }

            #[cfg(feature = "rustls")]
            pub mod tls {
                use std::sync::atomic::Ordering;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use bytes::Bytes;
                use http::{Method, Request, StatusCode, Uri, Version};
                use http_body_util::Full;

                use super::super::super::{
                    assert_upgrade_echo, await_with_timeout, start_tls_h2_connect_echo_server,
                };
                use crate::forwarding::common::valid_forward_request;

                fn assert_tls_h2_connect(
                    expected_protocol: Option<&'static str>,
                    payload: &'static [u8],
                ) {
                    let (_server, upstream_addr, certificate, negotiated_h2) =
                        start_tls_h2_connect_echo_server(expected_protocol);
                    let connector = aioduct::tls::RustlsConnector::new(
                        aioduct_test_server::tls::make_client_config(&certificate),
                    );

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder().tls(connector).build().unwrap();
                        let target = if expected_protocol.is_some() {
                            "https://downstream.test/tunnel"
                        } else {
                            "target.example:443"
                        };
                        let ingress_version = if expected_protocol.is_some() {
                            Version::HTTP_2
                        } else {
                            Version::HTTP_11
                        };
                        let mut request = Request::builder()
                            .method(Method::CONNECT)
                            .uri(target)
                            .version(ingress_version)
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        if expected_protocol.is_none() {
                            request.headers_mut().insert(
                                http::header::HOST,
                                http::HeaderValue::from_static("target.example:443"),
                            );
                        }
                        if let Some(protocol) = expected_protocol {
                            request
                                .extensions_mut()
                                .insert(aioduct::Protocol::from_static(protocol));
                        }

                        let response = await_with_timeout::<$runtime, _>(
                            client
                                .forward(valid_forward_request(request))
                                .upstream(
                                    format!("https://localhost:{}", upstream_addr.port())
                                        .parse::<Uri>()
                                        .unwrap(),
                                )
                                .on_request(|parts| parts.version = Version::HTTP_2)
                                .send(),
                            "TLS H2 CONNECT response",
                        )
                        .await
                        .unwrap();
                        assert_eq!(
                            response.version(),
                            ingress_version,
                            "forwarding preserves the downstream-facing response version"
                        );
                        assert_eq!(response.status(), StatusCode::OK);

                        let mut upgraded = await_with_timeout::<$runtime, _>(
                            response.upgrade(),
                            "TLS H2 CONNECT upgrade",
                        )
                        .await
                        .unwrap();
                        drop(client);
                        assert_upgrade_echo::<$runtime, _>(&mut upgraded, payload).await;
                    })
                    .unwrap();

                    assert!(
                        negotiated_h2.load(Ordering::Acquire),
                        "TLS server did not observe h2 ALPN"
                    );
                }

                #[test]
                fn tls_h2_ordinary_connect_negotiates_alpn_and_round_trips() {
                    assert_tls_h2_connect(None, b"TLS ordinary h2 tunnel");
                }

                #[test]
                fn tls_h2_extended_connect_negotiates_alpn_and_round_trips() {
                    assert_tls_h2_connect(Some("websocket"), b"TLS extended h2 tunnel");
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    forwarding_upgrades_contract!(
        tokio,
        aioduct::runtime::TokioRuntime,
        TokioClient,
        <aioduct::runtime::TokioRuntime as aioduct::runtime::RuntimePoll>::spawn_send,
        super::super::super::PollExec::<aioduct::runtime::TokioRuntime>::default()
    );

    #[cfg(feature = "smol")]
    forwarding_upgrades_contract!(
        smol,
        aioduct::runtime::SmolRuntime,
        SmolClient,
        <aioduct::runtime::SmolRuntime as aioduct::runtime::RuntimePoll>::spawn_send,
        super::super::super::PollExec::<aioduct::runtime::SmolRuntime>::default()
    );

    #[cfg(feature = "compio")]
    forwarding_upgrades_contract!(
        compio,
        aioduct::runtime::CompioRuntime,
        CompioClient,
        <aioduct::runtime::CompioRuntime as aioduct::runtime::RuntimeLocal>::spawn_local,
        super::super::super::LocalExec
    );
}
