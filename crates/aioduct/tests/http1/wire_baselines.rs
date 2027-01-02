use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(all(
    feature = "rustls",
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aioduct::RuntimeCompletion;
use aioduct::body::StreamingBody;
use aioduct_test_server::ConnectionCounter;
use bytes::Bytes;
use futures_channel::oneshot as futures_oneshot;
use futures_util::future::{Either, select};
use http::StatusCode;
use http_body::{Body as HttpBody, Frame, SizeHint};
use hyper::rt::{Read as HyperRead, ReadBuf, Write as HyperWrite};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

struct LoopbackThread {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl LoopbackThread {
    fn spawn<T: Send + 'static>(server: impl Future<Output = T> + Send + 'static) -> (Self, T) {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    ready.send(server.await).unwrap();
                    let _ = stopped.await;
                });
        });
        let info = started.recv().unwrap();
        (
            Self {
                stop: Some(stop),
                thread: Some(thread),
            },
            info,
        )
    }
}

impl Drop for LoopbackThread {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Encapsulated wire recorder keeping shared `Mutex` state private to the
/// recorder rather than exposing raw lock handles in test bodies.
#[derive(Clone, Default)]
struct WireRecorder {
    inner: Arc<Mutex<WireRecorderState>>,
}

#[derive(Default)]
struct WireRecorderState {
    head: String,
    body: Vec<u8>,
    saw_expect_100_continue: bool,
}

impl WireRecorder {
    fn new() -> Self {
        Self::default()
    }

    fn record_head(&self, head: String) {
        let mut guard = self.inner.lock().unwrap();
        if head.to_ascii_lowercase().contains("expect: 100-continue") {
            guard.saw_expect_100_continue = true;
        }
        guard.head = head;
    }

    fn record_body(&self, body: Vec<u8>) {
        self.inner.lock().unwrap().body = body;
    }

    fn head(&self) -> String {
        self.inner.lock().unwrap().head.clone()
    }

    fn body(&self) -> Vec<u8> {
        self.inner.lock().unwrap().body.clone()
    }

    fn saw_expect_100_continue(&self) -> bool {
        self.inner.lock().unwrap().saw_expect_100_continue
    }
}

/// Single-use slot wrapping a `futures_oneshot` endpoint so server tasks can
/// claim ownership on entry and automatically drop/unblock waiters on early exit.
struct OnceSlot<T> {
    inner: Arc<Mutex<Option<T>>>,
}

impl<T> Clone for OnceSlot<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> OnceSlot<T> {
    fn new(value: T) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Some(value))),
        }
    }

    fn take(&self) -> Option<T> {
        self.inner.lock().unwrap().take()
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

async fn read_request_head(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0_u8; 512];
    loop {
        if let Some(end) = find_header_end(&buf) {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let rest = buf[end..].to_vec();
            return Some((head, rest));
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() > 16 * 1024 {
            return None;
        }
    }
}

fn parse_content_length_from_head(head: &str) -> usize {
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0)
}

async fn read_exact_body(
    stream: &mut TcpStream,
    mut body: Vec<u8>,
    expected_len: usize,
) -> Option<Vec<u8>> {
    let mut chunk = [0_u8; 512];
    while body.len() < expected_len {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(expected_len);
    Some(body)
}

async fn drain_until_eof(stream: &mut TcpStream, timeout: Duration) -> bool {
    let mut buf = [0_u8; 512];
    tokio::time::timeout(timeout, async {
        while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
    })
    .await
    .is_ok()
}

async fn serve_keepalive_loop(
    stream: &mut TcpStream,
    counter: &ConnectionCounter,
    response: &'static [u8],
) {
    while read_request_head(stream).await.is_some() {
        counter.inc_requests();
        if stream.write_all(response).await.is_err() || stream.flush().await.is_err() {
            break;
        }
    }
}

fn reset_tcp_stream(stream: TcpStream) {
    if let Ok(std_stream) = stream.into_std() {
        let sock = socket2::Socket::from(std_stream);
        let _ = sock.set_linger(Some(Duration::ZERO));
        drop(sock);
    }
}

async fn recv_with_timeout<R: RuntimeCompletion, T>(
    rx: futures_oneshot::Receiver<T>,
    timeout: Duration,
    label: &str,
) -> T {
    let recv = std::pin::pin!(rx);
    let sleep = std::pin::pin!(R::sleep(timeout));
    match select(recv, sleep).await {
        Either::Left((res, _)) => {
            res.unwrap_or_else(|_| panic!("signal channel closed before receiving `{label}`"))
        }
        Either::Right(((), _)) => {
            panic!("timed out after {timeout:?} waiting for `{label}`")
        }
    }
}

async fn wait_until<R: RuntimeCompletion, F>(timeout: Duration, mut condition: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = R::now().saturating_add(timeout);
    while !condition() {
        if R::now() >= deadline {
            return false;
        }
        R::sleep(Duration::from_millis(2)).await;
    }
    true
}

struct ScriptedPeer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    _thread: LoopbackThread,
}

impl ScriptedPeer {
    fn spawn<F, Fut>(handler: F) -> Self
    where
        F: Fn(usize, TcpStream, ConnectionCounter) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let counter = ConnectionCounter::new();
        let server_counter = counter.clone();
        let handler = Arc::new(handler);

        let (thread, addr) = LoopbackThread::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            tokio::spawn(async move {
                let mut conn_index = 0_usize;
                while let Ok((stream, _)) = listener.accept().await {
                    let _ = stream.set_nodelay(true);
                    server_counter.inc_connections();
                    conn_index += 1;
                    let counter = server_counter.clone();
                    let handler = Arc::clone(&handler);
                    tokio::spawn(async move {
                        handler(conn_index, stream, counter).await;
                    });
                }
            });

            addr
        });

        Self {
            addr,
            counter,
            _thread: thread,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn connections(&self) -> usize {
        self.counter.connections()
    }

    fn requests(&self) -> usize {
        self.counter.requests()
    }
}

async fn read_exact_hyper<I: HyperRead + Unpin>(io: &mut I, len: usize) -> io::Result<Vec<u8>> {
    let mut out = vec![0_u8; len];
    let mut filled = 0_usize;
    while filled < len {
        let mut buf = ReadBuf::new(&mut out[filled..]);
        let before = buf.filled().len();
        poll_fn(|cx| Pin::new(&mut *io).poll_read(cx, buf.unfilled())).await?;
        let n = buf.filled().len() - before;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("unexpected EOF after {filled}/{len} tunnel bytes"),
            ));
        }
        filled += n;
    }
    Ok(out)
}

async fn write_all_hyper<I: HyperWrite + Unpin>(io: &mut I, data: &[u8]) -> io::Result<()> {
    let mut written = 0_usize;
    while written < data.len() {
        let n = poll_fn(|cx| Pin::new(&mut *io).poll_write(cx, &data[written..])).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "zero-byte write on upgraded tunnel",
            ));
        }
        written += n;
    }
    poll_fn(|cx| Pin::new(&mut *io).poll_flush(cx)).await
}

/// Streaming upload body that yields one initial chunk and then stays pending
/// until dropped, simulating a large upload still in flight when an origin
/// sends an early `413 Payload Too Large` response.
struct FirstChunkThenPendingBody {
    first: Option<Bytes>,
}

impl FirstChunkThenPendingBody {
    fn into_streaming(first: &'static [u8]) -> StreamingBody {
        StreamingBody::new(Self {
            first: Some(Bytes::from_static(first)),
        })
    }
}

impl HttpBody for FirstChunkThenPendingBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(chunk) = self.first.take() {
            Poll::Ready(Some(Ok(Frame::data(chunk))))
        } else {
            Poll::Pending
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

#[cfg(all(
    feature = "rustls",
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
struct RawTlsCloseDelimitedPeer {
    addr: SocketAddr,
    cert_der: Vec<u8>,
    stop: Arc<AtomicBool>,
    sent_response: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

#[cfg(all(
    feature = "rustls",
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
impl RawTlsCloseDelimitedPeer {
    fn spawn(send_close_notify: bool) -> Self {
        use std::io::{Read as StdRead, Write as StdWrite};
        use std::net::{Shutdown, TcpListener as StdTcpListener};

        let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
        let cert_der = cert.cert_der.to_vec();
        let mut server_config = rustls::ServerConfig::builder_with_provider(
            aioduct_test_server::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der], cert.key_der)
        .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_config = Arc::new(server_config);

        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let sent_response = Arc::new(AtomicBool::new(false));
        let peer_stop = Arc::clone(&stop);
        let peer_sent = Arc::clone(&sent_response);

        let thread = thread::spawn(move || {
            let Ok((mut tcp, _)) = listener.accept() else {
                return;
            };
            if peer_stop.load(Ordering::SeqCst) {
                return;
            }
            let _ = tcp.set_nodelay(true);
            let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));

            let mut conn = rustls::ServerConnection::new(server_config).unwrap();

            // Drive TLS handshake and read the HTTP/1.1 request head.
            let mut req_buf = Vec::with_capacity(512);
            let mut plain_chunk = [0_u8; 512];
            while find_header_end(&req_buf).is_none() {
                while conn.wants_write() {
                    if conn.write_tls(&mut tcp).is_err() {
                        return;
                    }
                }
                if conn.wants_read() {
                    match conn.read_tls(&mut tcp) {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
                loop {
                    match conn.reader().read(&mut plain_chunk) {
                        Ok(0) => return,
                        Ok(n) => req_buf.extend_from_slice(&plain_chunk[..n]),
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => return,
                    }
                }
                while conn.wants_write() {
                    if conn.write_tls(&mut tcp).is_err() {
                        return;
                    }
                }
            }

            // Write close-delimited HTTP/1.1 response over TLS.
            let response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello-tls";
            if conn.writer().write_all(response).is_err() {
                return;
            }
            while conn.wants_write() {
                if conn.write_tls(&mut tcp).is_err() {
                    return;
                }
            }

            if send_close_notify {
                conn.send_close_notify();
                while conn.wants_write() {
                    if conn.write_tls(&mut tcp).is_err() {
                        return;
                    }
                }
            }

            let _ = tcp.flush();
            peer_sent.store(true, Ordering::SeqCst);
            let _ = tcp.shutdown(Shutdown::Write);
            // Drain until peer FIN (bounded by IO_TIMEOUT read timeout) so unread
            // client bytes never convert our FIN into a TCP RST.
            let mut drain = [0_u8; 64];
            while matches!(tcp.read(&mut drain), Ok(n) if n > 0) {}
        });

        Self {
            addr,
            cert_der,
            stop,
            sent_response,
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.addr.port())
    }

    fn certificate(&self) -> aioduct::Certificate {
        aioduct::Certificate::from_der(self.cert_der.clone())
    }

    fn finish(mut self) -> bool {
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
        self.sent_response.load(Ordering::SeqCst)
    }
}

#[cfg(all(
    feature = "rustls",
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
impl Drop for RawTlsCloseDelimitedPeer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            // Wake `listener.accept()` if the test failed before connecting.
            let _ = std::net::TcpStream::connect(self.addr);
            let _ = thread.join();
        }
    }
}

fn assert_ok_body(status: StatusCode, body: &str, expected: &str) {
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, expected);
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! http1_wire_baselines_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::future::poll_fn;
                use std::pin::Pin;
                use std::sync::Arc;
                use std::sync::atomic::{AtomicUsize, Ordering};
                use std::time::Duration;

                use aioduct::$client as Client;
                use aioduct::AioductError;
                use aioduct::runtime::$runtime;
                use bytes::Bytes;
                use futures_util::future::{Either, select};
                use http::header::{CONNECTION, EXPECT, HOST, HeaderValue, LINK, UPGRADE};
                use http::{Method, Request, StatusCode, Version};
                use http_body_util::{BodyExt, Empty};
                use hyper::rt::Write as HyperWrite;
                use tokio::io::{AsyncReadExt, AsyncWriteExt};

                use super::super::super::{
                    FirstChunkThenPendingBody, IO_TIMEOUT, OnceSlot, RuntimeCompletion,
                    ScriptedPeer, WireRecorder, assert_ok_body, drain_until_eof, futures_oneshot,
                    parse_content_length_from_head, read_exact_body, read_exact_hyper,
                    read_request_head, recv_with_timeout, reset_tcp_stream, serve_keepalive_loop,
                    wait_until, write_all_hyper,
                };

                // ── 1. HTTP/1.0 wire baselines ───────────────────────────────

                #[test]
                fn http10_close_delimited_response_eof_and_no_reuse() {
                    let peer = ScriptedPeer::spawn(|conn_index, mut stream, counter| async move {
                        if conn_index == 1 {
                            if read_request_head(&mut stream).await.is_none() {
                                return;
                            }
                            counter.inc_requests();
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nclose-delimited-body",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            drain_until_eof(&mut stream, IO_TIMEOUT).await;
                        } else {
                            serve_keepalive_loop(
                                &mut stream,
                                &counter,
                                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nsecond",
                            )
                            .await;
                        }
                    });
                    let url = peer.url("/v10-close-delimited");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(first.version(), Version::HTTP_10);
                        assert_eq!(first.status(), StatusCode::OK);
                        assert_eq!(first.content_length(), None);
                        assert_eq!(first.text().await.unwrap(), "close-delimited-body");

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(second.version(), Version::HTTP_11);
                        let status = second.status();
                        let body = second.text().await.unwrap();
                        assert_ok_body(status, &body, "second");
                        assert_eq!(client.pool_stats().checkout_hits, 0);
                    })
                    .unwrap();

                    assert_eq!(peer.connections(), 2);
                    assert_eq!(peer.requests(), 2);
                }

                #[test]
                fn http10_explicit_request_version_emitted_on_wire() {
                    let recorder = WireRecorder::new();
                    let srv_recorder = recorder.clone();

                    let peer = ScriptedPeer::spawn(move |_conn_index, mut stream, counter| {
                        let srv_recorder = srv_recorder.clone();
                        async move {
                            let Some((head, _)) = read_request_head(&mut stream).await else {
                                return;
                            };
                            counter.inc_requests();
                            srv_recorder.record_head(head);
                            let _ = stream
                                .write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nv1.0")
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            drain_until_eof(&mut stream, IO_TIMEOUT).await;
                        }
                    });
                    let url = peer.url("/v10");

                    $runtime::block_on(async {
                        let client = Client::builder().timeout(IO_TIMEOUT).build().unwrap();
                        let resp = client
                            .get(&url)
                            .unwrap()
                            .version(Version::HTTP_10)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.version(), Version::HTTP_10);
                        assert_eq!(resp.text().await.unwrap(), "v1.0");
                    })
                    .unwrap();

                    let head = recorder.head();
                    assert!(
                        head.starts_with("GET /v10 HTTP/1.0\r\n"),
                        "expected HTTP/1.0 request line on wire, got: {head:?}"
                    );
                }

                #[test]
                fn http10_response_with_transfer_encoding_chunked_baseline() {
                    let peer = ScriptedPeer::spawn(|conn_index, mut stream, counter| async move {
                        if conn_index == 1 {
                            if read_request_head(&mut stream).await.is_none() {
                                return;
                            }
                            counter.inc_requests();
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            drain_until_eof(&mut stream, IO_TIMEOUT).await;
                        } else {
                            serve_keepalive_loop(
                                &mut stream,
                                &counter,
                                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nclean",
                            )
                            .await;
                        }
                    });
                    let url = peer.url("/v10-te");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let first = client.get(&url).unwrap().send().await;
                        // Hyper 1.13 rejects HTTP/1.0 responses carrying Transfer-Encoding: chunked
                        // (aligning with RFC 9112 §6.1 / §6.3) with an HttpProtocol parse error
                        // and evicts the connection cleanly.
                        let err = match first {
                            Ok(resp) => panic!(
                                "expected HTTP/1.0 + Transfer-Encoding: chunked to be rejected, got status {}",
                                resp.status()
                            ),
                            Err(err) => err,
                        };
                        assert!(
                            !err.is_timeout(),
                            "HTTP/1.0 + Transfer-Encoding must fail immediately rather than hang: {err:?}"
                        );
                        assert!(
                            matches!(
                                err.inner().unwrap_or(&err),
                                AioductError::HttpProtocol(_)
                            ),
                            "expected HttpProtocol error for HTTP/1.0 + Transfer-Encoding, got: {err:?}"
                        );

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        let s2 = second.status();
                        let b2 = second.text().await.unwrap();
                        assert_ok_body(s2, &b2, "clean");
                        assert_eq!(client.pool_stats().checkout_hits, 0);
                    })
                    .unwrap();

                    assert_eq!(peer.connections(), 2);
                    assert_eq!(peer.requests(), 2);
                }

                // ── 2. Body-less framing ─────────────────────────────────────

                #[test]
                fn head_response_with_chunked_transfer_encoding_reuses_connection() {
                    let peer = ScriptedPeer::spawn(|_conn_index, mut stream, counter| async move {
                        while let Some((head, _)) = read_request_head(&mut stream).await {
                            counter.inc_requests();
                            let resp: &[u8] = if head.starts_with("HEAD /head-chunked ") {
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                            } else {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                            };
                            if stream.write_all(resp).await.is_err() || stream.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    });
                    let head_url = peer.url("/head-chunked");
                    let after_url = peer.url("/after");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let head_resp = client.head(&head_url).unwrap().send().await.unwrap();
                        assert_eq!(head_resp.status(), StatusCode::OK);
                        assert!(head_resp.bytes().await.unwrap().is_empty());

                        let after_resp = client.get(&after_url).unwrap().send().await.unwrap();
                        let status = after_resp.status();
                        let body = after_resp.text().await.unwrap();
                        assert_ok_body(status, &body, "ok");
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();

                    assert_eq!(peer.connections(), 1);
                    assert_eq!(peer.requests(), 2);
                }

                #[test]
                fn status_205_reset_content_zero_cl_reuses_and_nonzero_cl_baseline() {
                    // Subcase A: 205 with Content-Length: 0 reuses connection.
                    let peer_zero =
                        ScriptedPeer::spawn(|_conn_index, mut stream, counter| async move {
                            while let Some((head, _)) = read_request_head(&mut stream).await {
                                counter.inc_requests();
                                let resp: &[u8] = if head.starts_with("GET /reset ") {
                                    b"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                } else {
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                                };
                                if stream.write_all(resp).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        });
                    let reset_url = peer_zero.url("/reset");
                    let after_url = peer_zero.url("/after");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let first = client.get(&reset_url).unwrap().send().await.unwrap();
                        assert_eq!(first.status(), StatusCode::RESET_CONTENT);
                        assert!(first.bytes().await.unwrap().is_empty());

                        let second = client.get(&after_url).unwrap().send().await.unwrap();
                        let status = second.status();
                        let body = second.text().await.unwrap();
                        assert_ok_body(status, &body, "ok");
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();

                    assert_eq!(peer_zero.connections(), 1);
                    assert_eq!(peer_zero.requests(), 2);

                    // Subcase B: 205 with non-zero Content-Length: 4.
                    // Hyper 1.13 baseline note (RFC 9110 §15.3.6):
                    // - Direct Hyper 1.13 HTTP/1.1 client does NOT reject a 205 Reset Content
                    //   response with non-zero Content-Length; it delivers status 205 and reads
                    //   the 4-byte body (a native HTTP/1.1 Sans-IO parser will tighten this to
                    //   reject per RFC 9110 §15.3.6, matching `h2_proto` and `h3_transport`).
                    // - Forwarding (`client.forward(...)`) runs `validate_response_content_length`
                    //   and already rejects 205 with non-zero Content-Length cleanly.
                    let peer_nonzero =
                        ScriptedPeer::spawn(|conn_index, mut stream, counter| async move {
                            if conn_index <= 2 {
                                if read_request_head(&mut stream).await.is_none() {
                                    return;
                                }
                                counter.inc_requests();
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 205 Reset Content\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                drain_until_eof(&mut stream, IO_TIMEOUT).await;
                            } else {
                                serve_keepalive_loop(
                                    &mut stream,
                                    &counter,
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                                )
                                .await;
                            }
                        });
                    let bad_205_url = peer_nonzero.url("/bad-205");
                    let upstream = peer_nonzero.url("");

                    $runtime::block_on(async {
                        let client = Client::builder().timeout(IO_TIMEOUT).build().unwrap();

                        // Pin current Hyper 1.13 direct-client baseline behavior.
                        let direct = client.get(&bad_205_url).unwrap().send().await.unwrap();
                        assert_eq!(direct.status(), StatusCode::RESET_CONTENT);
                        assert_eq!(direct.text().await.unwrap(), "body");

                        // Verify aioduct's forwarding layer already rejects 205 + non-zero CL.
                        let fwd_req = Request::builder()
                            .method(Method::GET)
                            .uri("/bad-205")
                            .header(HOST, "downstream.test")
                            .body(Empty::<Bytes>::new())
                            .unwrap();
                        let fwd_err = client
                            .forward(fwd_req)
                            .upstream(&upstream)
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                fwd_err.inner().unwrap_or(&fwd_err),
                                AioductError::InvalidHeader(_)
                            ),
                            "forwarded 205 with non-zero Content-Length must be rejected with InvalidHeader, got: {fwd_err:?}"
                        );

                        // Pool remains healthy for subsequent traffic.
                        let recovery = client
                            .get(&peer_nonzero.url("/ok"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        let s = recovery.status();
                        let b = recovery.text().await.unwrap();
                        assert_ok_body(s, &b, "ok");
                    })
                    .unwrap();

                    assert_eq!(peer_nonzero.connections(), 3);
                    assert_eq!(peer_nonzero.requests(), 3);
                }

                // ── 3. 1xx informational & Expect: 100-continue ──────────────

                #[test]
                fn multiple_1xx_informational_then_200_reuses_keepalive() {
                    let peer = ScriptedPeer::spawn(|_conn_index, mut stream, counter| async move {
                        let mut first = true;
                        while read_request_head(&mut stream).await.is_some() {
                            counter.inc_requests();
                            if first {
                                first = false;
                                for chunk in [
                                    b"HTTP/1.1 102 Processing\r\n\r\n".as_slice(),
                                    b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\n\r\n",
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nfinal",
                                ] {
                                    if stream.write_all(chunk).await.is_err()
                                        || stream.flush().await.is_err()
                                    {
                                        return;
                                    }
                                }
                            } else if stream
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nreused",
                                )
                                .await
                                .is_err()
                                || stream.flush().await.is_err()
                            {
                                return;
                            }
                        }
                    });
                    let url = peer.url("/informational");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert!(
                            !first.headers().contains_key(LINK),
                            "103 Early Hints Link header must not bleed onto the final 200 OK response"
                        );
                        let s1 = first.status();
                        let b1 = first.text().await.unwrap();
                        assert_ok_body(s1, &b1, "final");

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        let s2 = second.status();
                        let b2 = second.text().await.unwrap();
                        assert_ok_body(s2, &b2, "reused");
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();

                    assert_eq!(peer.connections(), 1);
                    assert_eq!(peer.requests(), 2);
                }

                #[test]
                fn expect_100_continue_accepted_and_early_413_baseline() {
                    // Subcase A: 100 Continue -> body uploaded -> 200 OK -> keep-alive reuse.
                    let recorder = WireRecorder::new();
                    let srv_recorder = recorder.clone();

                    let peer_ok = ScriptedPeer::spawn(move |_conn_index, mut stream, counter| {
                        let srv_recorder = srv_recorder.clone();
                        async move {
                            while let Some((head, initial_body)) =
                                read_request_head(&mut stream).await
                            {
                                counter.inc_requests();
                                if head.starts_with("POST /upload-100 ") {
                                    srv_recorder.record_head(head.clone());
                                    if stream
                                        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                                        .await
                                        .is_err()
                                        || stream.flush().await.is_err()
                                    {
                                        return;
                                    }
                                    let expected_len = parse_content_length_from_head(&head);
                                    let Some(body) =
                                        read_exact_body(&mut stream, initial_body, expected_len)
                                            .await
                                    else {
                                        return;
                                    };
                                    srv_recorder.record_body(body);
                                    if stream
                                        .write_all(
                                            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: keep-alive\r\n\r\nuploaded",
                                        )
                                        .await
                                        .is_err()
                                        || stream.flush().await.is_err()
                                    {
                                        return;
                                    }
                                } else if stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                                    )
                                    .await
                                    .is_err()
                                    || stream.flush().await.is_err()
                                {
                                    return;
                                }
                            }
                        }
                    });
                    let upload_url = peer_ok.url("/upload-100");
                    let after_url = peer_ok.url("/after");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let resp = client
                            .post(&upload_url)
                            .unwrap()
                            .header(EXPECT, HeaderValue::from_static("100-continue"))
                            .body("payload-100")
                            .send()
                            .await
                            .unwrap();
                        let status = resp.status();
                        let body = resp.text().await.unwrap();
                        assert_ok_body(status, &body, "uploaded");

                        // Wait deterministically for deferred H1 check-in after non-empty POST.
                        assert!(
                            wait_until::<$runtime, _>(IO_TIMEOUT, || {
                                client.pool_stats().reusable_connections >= 1
                            })
                            .await,
                            "expected H1 connection to return to idle pool after POST"
                        );

                        let after = client.get(&after_url).unwrap().send().await.unwrap();
                        let s2 = after.status();
                        let b2 = after.text().await.unwrap();
                        assert_ok_body(s2, &b2, "ok");
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();

                    assert!(recorder.saw_expect_100_continue());
                    assert_eq!(recorder.body(), b"payload-100");
                    assert_eq!(peer_ok.connections(), 1);
                    assert_eq!(peer_ok.requests(), 2);

                    // Subcase B: Expect: 100-continue with immediate early 413 Payload Too Large.
                    // Hyper 1.13 baseline note: Hyper's HTTP/1.1 client does not withhold
                    // buffered request bodies waiting for `100 Continue`, but it cleanly
                    // delivers an early `413 Payload Too Large` response across all runtimes.
                    let peer_413 =
                        ScriptedPeer::spawn(|_conn_index, mut stream, counter| async move {
                            if read_request_head(&mut stream).await.is_none() {
                                return;
                            }
                            counter.inc_requests();
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\nConnection: close\r\n\r\ntoo-large",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            // Drain any unread request body bytes so closing `stream` cannot emit
                            // TCP RST before the client finishes reading the 413 response.
                            drain_until_eof(&mut stream, IO_TIMEOUT).await;
                        });
                    let url_413 = peer_413.url("/reject-100");

                    $runtime::block_on(async {
                        let client = Client::builder().timeout(IO_TIMEOUT).build().unwrap();
                        let resp = client
                            .post(&url_413)
                            .unwrap()
                            .header(EXPECT, HeaderValue::from_static("100-continue"))
                            .body("large-body-payload")
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
                        assert_eq!(resp.text().await.unwrap(), "too-large");
                    })
                    .unwrap();
                    assert_eq!(peer_413.connections(), 1);
                    assert_eq!(peer_413.requests(), 1);
                }

                // ── 4. 101 Switching Protocols with coalesced tunnel bytes ───

                #[test]
                fn upgrade_101_coalesced_tunnel_bytes_echo_and_clean_shutdown() {
                    let (eof_tx, eof_rx) = futures_oneshot::channel();
                    let eof_slot = OnceSlot::new(eof_tx);

                    let peer = ScriptedPeer::spawn(move |_conn_index, mut stream, counter| {
                        let eof_slot = eof_slot.clone();
                        async move {
                            // Claim sender at task entry so any early exit drops it and unblocks waiter.
                            let eof_tx = eof_slot.take();
                            let Some((head, _)) = read_request_head(&mut stream).await else {
                                return;
                            };
                            counter.inc_requests();
                            assert!(
                                head.to_ascii_lowercase().contains("upgrade: custom-proto"),
                                "expected Upgrade: custom-proto header, got: {head}"
                            );
                            // Send 101 response headers AND coalesced tunnel bytes in ONE write.
                            if stream
                                .write_all(
                                    b"HTTP/1.1 101 Switching Protocols\r\n\
                                      Connection: Upgrade\r\n\
                                      Upgrade: custom-proto\r\n\
                                      \r\n\
                                      COALESCED-HELLO",
                                )
                                .await
                                .is_err()
                                || stream.flush().await.is_err()
                            {
                                return;
                            }

                            let mut ping = [0_u8; 16];
                            if stream.read_exact(&mut ping).await.is_err() {
                                return;
                            }
                            assert_eq!(&ping, b"PING-FROM-CLIENT");

                            if stream.write_all(b"PONG-FROM-SERVER").await.is_err()
                                || stream.flush().await.is_err()
                            {
                                return;
                            }

                            let mut eof_buf = [0_u8; 8];
                            let saw_eof = matches!(
                                tokio::time::timeout(IO_TIMEOUT, stream.read(&mut eof_buf)).await,
                                Ok(Ok(0))
                            );
                            if let Some(tx) = eof_tx {
                                let _ = tx.send(saw_eof);
                            }
                        }
                    });
                    let url = peer.url("/tunnel");

                    $runtime::block_on(async {
                        let client = Client::builder().timeout(IO_TIMEOUT).build().unwrap();
                        let resp = client
                            .get(&url)
                            .unwrap()
                            .header(CONNECTION, HeaderValue::from_static("Upgrade"))
                            .header(UPGRADE, HeaderValue::from_static("custom-proto"))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

                        let mut tunnel = resp.upgrade().await.unwrap();
                        let coalesced = read_exact_hyper(&mut tunnel, 15).await.unwrap();
                        assert_eq!(coalesced, b"COALESCED-HELLO");

                        write_all_hyper(&mut tunnel, b"PING-FROM-CLIENT")
                            .await
                            .unwrap();
                        let pong = read_exact_hyper(&mut tunnel, 16).await.unwrap();
                        assert_eq!(pong, b"PONG-FROM-SERVER");

                        poll_fn(|cx| Pin::new(&mut tunnel).poll_shutdown(cx))
                            .await
                            .unwrap();
                        drop(tunnel);

                        let saw_clean_eof =
                            recv_with_timeout::<$runtime, _>(eof_rx, IO_TIMEOUT, "clean tunnel EOF")
                                .await;
                        assert!(
                            saw_clean_eof,
                            "peer must observe clean EOF after upgraded tunnel shutdown"
                        );
                    })
                    .unwrap();

                    assert_eq!(peer.connections(), 1);
                    assert_eq!(peer.requests(), 1);
                }

                // ── 5. Content-Length & Chunked TE edges ─────────────────────

                #[test]
                fn content_length_identical_repeated_accepted_and_malformed_rejected() {
                    // Accepted identical repeated Content-Length (two separate header lines).
                    let peer_dup_lines =
                        ScriptedPeer::spawn(|_conn_index, mut stream, counter| async move {
                            let mut first = true;
                            while read_request_head(&mut stream).await.is_some() {
                                counter.inc_requests();
                                let resp: &[u8] = if first {
                                    first = false;
                                    b"HTTP/1.1 200 OK\r\n\
                                      Content-Length: 5\r\n\
                                      Content-Length: 5\r\n\
                                      Connection: keep-alive\r\n\
                                      \r\n\
                                      hello"
                                } else {
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                                };
                                if stream.write_all(resp).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        });
                    let dup_lines_url = peer_dup_lines.url("/dup-lines");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let first = client.get(&dup_lines_url).unwrap().send().await.unwrap();
                        assert_eq!(first.status(), StatusCode::OK);
                        assert_eq!(first.text().await.unwrap(), "hello");

                        let second = client.get(&dup_lines_url).unwrap().send().await.unwrap();
                        let s2 = second.status();
                        let b2 = second.text().await.unwrap();
                        assert_ok_body(s2, &b2, "ok");
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();
                    assert_eq!(peer_dup_lines.connections(), 1);
                    assert_eq!(peer_dup_lines.requests(), 2);

                    // Accepted identical comma-separated Content-Length: `Content-Length: 5, 5`
                    // (RFC 9112 §6.3 item 5) and reused on request 2.
                    let peer_comma =
                        ScriptedPeer::spawn(|_conn_index, mut stream, counter| async move {
                            let mut first = true;
                            while read_request_head(&mut stream).await.is_some() {
                                counter.inc_requests();
                                let resp: &[u8] = if first {
                                    first = false;
                                    b"HTTP/1.1 200 OK\r\n\
                                      Content-Length: 5, 5\r\n\
                                      Connection: keep-alive\r\n\
                                      \r\n\
                                      hello"
                                } else {
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                                };
                                if stream.write_all(resp).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        });
                    let comma_url = peer_comma.url("/comma-cl");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let first = client.get(&comma_url).unwrap().send().await.unwrap();
                        assert_eq!(first.status(), StatusCode::OK);
                        assert_eq!(first.text().await.unwrap(), "hello");

                        let second = client.get(&comma_url).unwrap().send().await.unwrap();
                        let s2 = second.status();
                        let b2 = second.text().await.unwrap();
                        assert_ok_body(s2, &b2, "ok");
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();
                    assert_eq!(peer_comma.connections(), 1);
                    assert_eq!(peer_comma.requests(), 2);

                    // Malformed and overflow Content-Length values MUST be rejected without
                    // poisoning the connection pool.
                    const BAD_CL_CASES: &[(&str, &[u8])] = &[
                        (
                            "signed positive (+5)",
                            b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\nConnection: keep-alive\r\n\r\nhello",
                        ),
                        (
                            "non-numeric (abc)",
                            b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\nConnection: keep-alive\r\n\r\nhello",
                        ),
                        (
                            "u64 overflow (99999999999999999999999)",
                            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\nConnection: keep-alive\r\n\r\nhello",
                        ),
                    ];

                    for &(label, bad_response) in BAD_CL_CASES {
                        let peer_bad = ScriptedPeer::spawn(
                            move |conn_index, mut stream, counter| async move {
                                if conn_index == 1 {
                                    if read_request_head(&mut stream).await.is_none() {
                                        return;
                                    }
                                    counter.inc_requests();
                                    let _ = stream.write_all(bad_response).await;
                                    let _ = stream.flush().await;
                                    let _ = stream.shutdown().await;
                                    drain_until_eof(&mut stream, IO_TIMEOUT).await;
                                } else {
                                    serve_keepalive_loop(
                                        &mut stream,
                                        &counter,
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\nhealthy",
                                    )
                                    .await;
                                }
                            },
                        );
                        let bad_url = peer_bad.url("/bad-cl");

                        $runtime::block_on(async {
                            let client = Client::builder()
                                .pool_idle_timeout(Duration::from_secs(60))
                                .pool_max_idle_connections_per_key(1)
                                .timeout(IO_TIMEOUT)
                                .build()
                                .unwrap();

                            let err = match client.get(&bad_url).unwrap().send().await {
                                Ok(resp) => panic!(
                                    "malformed Content-Length ({label}) must be rejected, got status {}",
                                    resp.status()
                                ),
                                Err(err) => err,
                            };
                            assert!(
                                !err.is_timeout(),
                                "malformed Content-Length ({label}) must fail immediately: {err:?}"
                            );
                            assert!(
                                matches!(
                                    err.inner().unwrap_or(&err),
                                    AioductError::HttpProtocol(_) | AioductError::Io(_)
                                ),
                                "expected HttpProtocol/Io error for malformed Content-Length ({label}), got: {err:?}"
                            );

                            let followup = client.get(&bad_url).unwrap().send().await.unwrap();
                            let s2 = followup.status();
                            let b2 = followup.text().await.unwrap();
                            assert_ok_body(s2, &b2, "healthy");
                            assert_eq!(client.pool_stats().checkout_hits, 0, "{label}");
                        })
                        .unwrap();

                        assert_eq!(peer_bad.connections(), 2, "{label}");
                        assert_eq!(peer_bad.requests(), 2, "{label}");
                    }
                }

                #[test]
                fn chunked_te_extensions_hex_case_trailers_zero_chunk_and_truncated_eof() {
                    // Subcase A: extensions + mixed-case hex + valid trailers + keep-alive reuse.
                    let peer_rich =
                        ScriptedPeer::spawn(|_conn_index, mut stream, counter| async move {
                            let mut first = true;
                            while read_request_head(&mut stream).await.is_some() {
                                counter.inc_requests();
                                let resp: &[u8] = if first {
                                    first = false;
                                    b"HTTP/1.1 200 OK\r\n\
                                      Transfer-Encoding: chunked\r\n\
                                      Trailer: X-Checksum\r\n\
                                      Connection: keep-alive\r\n\
                                      \r\n\
                                      5;ext=1;foo=\"bar\"\r\nhello\r\n\
                                      A\r\n0123456789\r\n\
                                      a;tail=yes\r\nabcdefghij\r\n\
                                      0;last=1\r\n\
                                      X-Checksum: ok\r\n\
                                      \r\n"
                                } else {
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nreused"
                                };
                                if stream.write_all(resp).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        });
                    let rich_url = peer_rich.url("/chunked-rich");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let first = client.get(&rich_url).unwrap().send().await.unwrap();
                        assert_eq!(first.status(), StatusCode::OK);
                        let mut body = first.into_body();
                        let mut data = Vec::new();
                        let mut trailers = None;
                        while let Some(frame) = body.frame().await {
                            let frame = frame.unwrap();
                            if let Some(chunk) = frame.data_ref() {
                                data.extend_from_slice(chunk);
                            }
                            if let Some(tr) = frame.trailers_ref() {
                                trailers = Some(tr.clone());
                            }
                        }
                        assert_eq!(data, b"hello0123456789abcdefghij");
                        let trailers = trailers.expect("expected RFC 9112 §7.1.2 trailer frame");
                        assert_eq!(
                            trailers.get("x-checksum").map(|v| v.as_bytes()),
                            Some(b"ok".as_slice())
                        );

                        let second = client.get(&rich_url).unwrap().send().await.unwrap();
                        let s2 = second.status();
                        let b2 = second.text().await.unwrap();
                        assert_ok_body(s2, &b2, "reused");
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();
                    assert_eq!(peer_rich.connections(), 1);
                    assert_eq!(peer_rich.requests(), 2);

                    // Subcase B: zero-length chunk (`0\r\n\r\n`) + keep-alive reuse.
                    let peer_zero =
                        ScriptedPeer::spawn(|_conn_index, mut stream, counter| async move {
                            let mut first = true;
                            while read_request_head(&mut stream).await.is_some() {
                                counter.inc_requests();
                                let resp: &[u8] = if first {
                                    first = false;
                                    b"HTTP/1.1 200 OK\r\n\
                                      Transfer-Encoding: chunked\r\n\
                                      Connection: keep-alive\r\n\
                                      \r\n\
                                      0\r\n\r\n"
                                } else {
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                                };
                                if stream.write_all(resp).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        });
                    let zero_url = peer_zero.url("/chunked-zero");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let first = client.get(&zero_url).unwrap().send().await.unwrap();
                        assert_eq!(first.status(), StatusCode::OK);
                        assert!(first.bytes().await.unwrap().is_empty());

                        let second = client.get(&zero_url).unwrap().send().await.unwrap();
                        let s2 = second.status();
                        let b2 = second.text().await.unwrap();
                        assert_ok_body(s2, &b2, "ok");
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();
                    assert_eq!(peer_zero.connections(), 1);
                    assert_eq!(peer_zero.requests(), 2);

                    // Subcase C: truncated chunk EOF fails cleanly without poisoning pool.
                    let peer_trunc =
                        ScriptedPeer::spawn(|conn_index, mut stream, counter| async move {
                            if conn_index == 1 {
                                if read_request_head(&mut stream).await.is_none() {
                                    return;
                                }
                                counter.inc_requests();
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\n\
                                          Transfer-Encoding: chunked\r\n\
                                          Connection: keep-alive\r\n\
                                          \r\n\
                                          5\r\nhel",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                drain_until_eof(&mut stream, IO_TIMEOUT).await;
                            } else {
                                serve_keepalive_loop(
                                    &mut stream,
                                    &counter,
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\nhealthy",
                                )
                                .await;
                            }
                        });
                    let trunc_url = peer_trunc.url("/chunked-trunc");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let outcome = match client.get(&trunc_url).unwrap().send().await {
                            Ok(resp) => resp.text().await,
                            Err(err) => Err(err),
                        };
                        let err = outcome.expect_err("truncated chunked EOF must error");
                        assert!(
                            !err.is_timeout(),
                            "truncated chunked EOF must not hang: {err:?}"
                        );
                        assert!(
                            matches!(
                                err.inner().unwrap_or(&err),
                                AioductError::HttpProtocol(_) | AioductError::Io(_)
                            ),
                            "expected HttpProtocol/Io error for truncated chunk EOF, got: {err:?}"
                        );

                        let followup = client.get(&trunc_url).unwrap().send().await.unwrap();
                        let s2 = followup.status();
                        let b2 = followup.text().await.unwrap();
                        assert_ok_body(s2, &b2, "healthy");
                        assert_eq!(client.pool_stats().checkout_hits, 0);
                    })
                    .unwrap();
                    assert_eq!(peer_trunc.connections(), 2);
                    assert_eq!(peer_trunc.requests(), 2);
                }

                // ── 6. Idle connection hygiene & streaming upload early 413 ─

                #[test]
                fn idle_unsolicited_bytes_evicts_dirty_socket_before_next_request() {
                    let (inject_tx, inject_rx) = futures_oneshot::channel::<()>();
                    let inject_slot = OnceSlot::new(inject_rx);
                    let (injected_tx, injected_rx) = futures_oneshot::channel::<()>();
                    let injected_slot = OnceSlot::new(injected_tx);
                    let (client_closed_tx, client_closed_rx) = futures_oneshot::channel::<bool>();
                    let client_closed_slot = OnceSlot::new(client_closed_tx);

                    let peer = ScriptedPeer::spawn(move |conn_index, mut stream, counter| {
                        let inject_slot = inject_slot.clone();
                        let injected_slot = injected_slot.clone();
                        let client_closed_slot = client_closed_slot.clone();
                        async move {
                            if conn_index == 1 {
                                // Claim all channel endpoints upfront so early exit drops them cleanly.
                                let inject_rx = inject_slot.take();
                                let injected_tx = injected_slot.take();
                                let client_closed_tx = client_closed_slot.take();

                                if read_request_head(&mut stream).await.is_none() {
                                    return;
                                }
                                counter.inc_requests();
                                if stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nfirst",
                                    )
                                    .await
                                    .is_err()
                                    || stream.flush().await.is_err()
                                {
                                    return;
                                }
                                // Wait until response 1 is fully consumed and pooled idle.
                                if let Some(rx) = inject_rx {
                                    let _ = rx.await;
                                }
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nX-Injected: idle\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nEVIL",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                if let Some(tx) = injected_tx {
                                    let _ = tx.send(());
                                }
                                // Wait until the client observes the unsolicited bytes and closes Conn 1.
                                let closed = drain_until_eof(&mut stream, IO_TIMEOUT).await;
                                if let Some(tx) = client_closed_tx {
                                    let _ = tx.send(closed);
                                }
                            } else {
                                serve_keepalive_loop(
                                    &mut stream,
                                    &counter,
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nclean",
                                )
                                .await;
                            }
                        }
                    });
                    let url = peer.url("/idle-unsolicited");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(first.text().await.unwrap(), "first");

                        assert!(
                            wait_until::<$runtime, _>(IO_TIMEOUT, || {
                                client.pool_stats().reusable_connections >= 1
                            })
                            .await,
                            "expected Conn 1 to enter idle pool"
                        );
                        assert_eq!(client.pool_stats().reusable_connections, 1);

                        // Inject unsolicited bytes onto the idle pooled socket.
                        let _ = inject_tx.send(());
                        recv_with_timeout::<$runtime, _>(injected_rx, IO_TIMEOUT, "injected").await;

                        // Wait deterministically for either Conn 1's EOF or pool eviction before
                        // issuing Request 2 (no hardcoded sleeps).
                        let eof_wait = std::pin::pin!(client_closed_rx);
                        let pool_wait = std::pin::pin!(wait_until::<$runtime, _>(IO_TIMEOUT, || {
                            let stats = client.pool_stats();
                            stats.connections == 0 && stats.reusable_connections == 0
                        }));
                        match select(eof_wait, pool_wait).await {
                            Either::Left((res, _)) => {
                                let closed =
                                    res.expect("Conn 1 closed signal unexpectedly dropped");
                                assert!(
                                    closed,
                                    "Conn 1 peer drain timed out before observing client socket close"
                                );
                            }
                            Either::Right((evicted, _)) => {
                                assert!(
                                    evicted,
                                    "dirty idle socket neither closed nor evicted within timeout"
                                );
                            }
                        }

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(second.status(), StatusCode::OK);
                        assert!(
                            !second.headers().contains_key("x-injected"),
                            "unsolicited idle bytes must never be returned as request 2's response"
                        );
                        assert_eq!(second.text().await.unwrap(), "clean");
                    })
                    .unwrap();

                    assert!(
                        peer.connections() >= 2,
                        "dirty idle socket must be evicted and replaced, got {} connections",
                        peer.connections()
                    );
                }

                #[test]
                fn idle_peer_close_retries_transparently_vs_midflight_post_rst_no_retry() {
                    // Subcase A: idle peer FIN and idle peer RST before request 2 write.
                    for use_rst in [false, true] {
                        let (close_tx, close_rx) = futures_oneshot::channel::<()>();
                        let close_slot = OnceSlot::new(close_rx);
                        let (closed_tx, closed_rx) = futures_oneshot::channel::<()>();
                        let closed_slot = OnceSlot::new(closed_tx);

                        let peer = ScriptedPeer::spawn(move |conn_index, mut stream, counter| {
                            let close_slot = close_slot.clone();
                            let closed_slot = closed_slot.clone();
                            async move {
                                if conn_index == 1 {
                                    // Claim channel endpoints upfront to avoid hanging on early exit.
                                    let close_rx = close_slot.take();
                                    let closed_tx = closed_slot.take();

                                    if read_request_head(&mut stream).await.is_none() {
                                        return;
                                    }
                                    counter.inc_requests();
                                    let _ = stream
                                        .write_all(
                                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nfirst",
                                        )
                                        .await;
                                    let _ = stream.flush().await;

                                    if let Some(rx) = close_rx {
                                        let _ = rx.await;
                                    }
                                    if use_rst {
                                        reset_tcp_stream(stream);
                                    } else {
                                        let _ = stream.shutdown().await;
                                        drop(stream);
                                    }
                                    if let Some(tx) = closed_tx {
                                        let _ = tx.send(());
                                    }
                                } else {
                                    serve_keepalive_loop(
                                        &mut stream,
                                        &counter,
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nsecond",
                                    )
                                    .await;
                                }
                            }
                        });
                        let url = peer.url("/idle-close");

                        $runtime::block_on(async {
                            let client = Client::builder()
                                .pool_idle_timeout(Duration::from_secs(60))
                                .pool_max_idle_connections_per_key(1)
                                .timeout(IO_TIMEOUT)
                                .build()
                                .unwrap();

                            let first = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(first.text().await.unwrap(), "first");

                            assert!(
                                wait_until::<$runtime, _>(IO_TIMEOUT, || {
                                    client.pool_stats().reusable_connections >= 1
                                })
                                .await,
                                "expected Conn 1 in idle pool (use_rst={use_rst})"
                            );
                            assert_eq!(client.pool_stats().reusable_connections, 1);

                            let _ = close_tx.send(());
                            recv_with_timeout::<$runtime, _>(
                                closed_rx,
                                IO_TIMEOUT,
                                "peer idle close",
                            )
                            .await;

                            // Issue Request 2 directly once the peer socket is closed (no sleep):
                            // whether the background driver already evicted Conn 1 or checkout
                            // hits a stale socket and triggers stale-reuse retry, Request 2 must
                            // succeed cleanly on Conn 2.
                            let second = client.get(&url).unwrap().send().await.unwrap();
                            let s2 = second.status();
                            let b2 = second.text().await.unwrap();
                            assert_ok_body(s2, &b2, "second");
                        })
                        .unwrap();

                        assert_eq!(
                            peer.connections(),
                            2,
                            "idle peer close (use_rst={use_rst}) must transparently dial a fresh socket"
                        );
                        assert_eq!(peer.requests(), 2);
                    }

                    // Subcase B: mid-flight RST after non-idempotent POST bytes written on a
                    // reused pooled connection must NOT trigger stale-reuse retry.
                    let posts_received = Arc::new(AtomicUsize::new(0));
                    let srv_posts = Arc::clone(&posts_received);
                    let peer_rst = ScriptedPeer::spawn(move |_conn_index, mut stream, counter| {
                        let srv_posts = Arc::clone(&srv_posts);
                        async move {
                            // Request 1: warm the pool with GET /warm over keep-alive.
                            let Some((warm_head, _)) = read_request_head(&mut stream).await else {
                                return;
                            };
                            assert!(warm_head.starts_with("GET /warm "));
                            counter.inc_requests();
                            if stream
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nwarm",
                                )
                                .await
                                .is_err()
                                || stream.flush().await.is_err()
                            {
                                return;
                            }

                            // Request 2: reused Conn 1 receives full POST body, then resets.
                            let Some((post_head, initial_body)) =
                                read_request_head(&mut stream).await
                            else {
                                return;
                            };
                            assert!(post_head.starts_with("POST /submit "));
                            let expected_len = parse_content_length_from_head(&post_head);
                            let Some(body) =
                                read_exact_body(&mut stream, initial_body, expected_len).await
                            else {
                                return;
                            };
                            assert_eq!(body, b"non-idempotent-payload");
                            counter.inc_requests();
                            srv_posts.fetch_add(1, Ordering::SeqCst);
                            reset_tcp_stream(stream);
                        }
                    });
                    let warm_url = peer_rst.url("/warm");
                    let post_url = peer_rst.url("/submit");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let warm = client.get(&warm_url).unwrap().send().await.unwrap();
                        assert_eq!(warm.text().await.unwrap(), "warm");
                        assert!(
                            wait_until::<$runtime, _>(IO_TIMEOUT, || {
                                client.pool_stats().reusable_connections >= 1
                            })
                            .await,
                            "expected warm connection to enter idle pool before POST"
                        );

                        let err = client
                            .post(&post_url)
                            .unwrap()
                            .body("non-idempotent-payload")
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            !err.is_timeout(),
                            "mid-flight POST RST must fail promptly rather than hang: {err:?}"
                        );
                        let stats = client.pool_stats();
                        assert_eq!(
                            stats.checkout_hits, 1,
                            "POST must have reused the warm pooled connection"
                        );
                        assert_eq!(
                            stats.stale_reuse_retries, 0,
                            "mid-flight RST after non-idempotent POST bytes written must never trigger stale-reuse retry"
                        );
                    })
                    .unwrap();

                    assert_eq!(
                        posts_received.load(Ordering::SeqCst),
                        1,
                        "non-idempotent POST must not be retried after server received the request"
                    );
                    assert_eq!(peer_rst.connections(), 1);
                    assert_eq!(peer_rst.requests(), 2);
                }

                #[test]
                fn streaming_upload_early_413_close_and_keepalive() {
                    const CASES: &[(&str, &[u8], &str)] = &[
                        (
                            "Connection: close",
                            b"HTTP/1.1 413 Payload Too Large\r\n\
                              Content-Length: 11\r\n\
                              Connection: close\r\n\
                              \r\n\
                              body-closed",
                            "body-closed",
                        ),
                        (
                            "Connection: keep-alive",
                            b"HTTP/1.1 413 Payload Too Large\r\n\
                              Content-Length: 14\r\n\
                              Connection: keep-alive\r\n\
                              \r\n\
                              body-keepalive",
                            "body-keepalive",
                        ),
                    ];

                    for &(label, early_413, expected_body) in CASES {
                        let (done_tx, done_rx) = futures_oneshot::channel::<()>();
                        let done_slot = OnceSlot::new(done_rx);

                        let peer = ScriptedPeer::spawn(move |conn_index, mut stream, counter| {
                            let done_slot = done_slot.clone();
                            async move {
                                if conn_index == 1 {
                                    let done_rx = done_slot.take();
                                    let Some((head, _)) = read_request_head(&mut stream).await
                                    else {
                                        return;
                                    };
                                    assert!(head.starts_with("POST /stream-413 "));
                                    counter.inc_requests();
                                    let _ = stream.write_all(early_413).await;
                                    let _ = stream.flush().await;
                                    if label == "Connection: close" {
                                        let _ = stream.shutdown().await;
                                        // Drain unread upload bytes so FIN cannot turn into RST.
                                        drain_until_eof(&mut stream, IO_TIMEOUT).await;
                                    } else {
                                        // Exit promptly once the client closes Conn 1 or finishes the test.
                                        let mut buf = [0_u8; 256];
                                        let drain = async {
                                            while matches!(stream.read(&mut buf).await, Ok(n) if n > 0)
                                            {}
                                        };
                                        if let Some(done_rx) = done_rx {
                                            tokio::select! {
                                                () = drain => {}
                                                _ = done_rx => {}
                                                () = tokio::time::sleep(IO_TIMEOUT) => {}
                                            }
                                        } else {
                                            drain_until_eof(&mut stream, IO_TIMEOUT).await;
                                        }
                                    }
                                } else {
                                    serve_keepalive_loop(
                                        &mut stream,
                                        &counter,
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                                    )
                                    .await;
                                }
                            }
                        });
                        let upload_url = peer.url("/stream-413");
                        let health_url = peer.url("/health");

                        $runtime::block_on(async {
                            let client = Client::builder()
                                .pool_idle_timeout(Duration::from_secs(60))
                                .pool_max_idle_connections_per_key(1)
                                .timeout(IO_TIMEOUT)
                                .build()
                                .unwrap();

                            let resp = client
                                .post(&upload_url)
                                .unwrap()
                                .body_stream(FirstChunkThenPendingBody::into_streaming(b"chunk-1"))
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE, "{label}");
                            assert_eq!(resp.text().await.unwrap(), expected_body, "{label}");

                            let post_413_stats = client.pool_stats();
                            assert_eq!(
                                post_413_stats.checkout_hits, 0,
                                "{label}: initial streaming upload must not report checkout hits"
                            );
                            assert_eq!(
                                post_413_stats.reusable_connections, 0,
                                "{label}: aborted streaming upload connection must not be reusable"
                            );

                            let health = client.get(&health_url).unwrap().send().await.unwrap();
                            let s2 = health.status();
                            let b2 = health.text().await.unwrap();
                            assert_ok_body(s2, &b2, "ok");
                            assert_eq!(
                                client.pool_stats().checkout_hits,
                                0,
                                "{label}: follow-up health check must use a fresh connection"
                            );
                        })
                        .unwrap();

                        let _ = done_tx.send(());
                        assert!(
                            peer.connections() >= 2,
                            "{label}: unfinished streaming upload must not leave connection reusable"
                        );
                    }
                }
            }

            // ── 7. Close-delimited HTTPS with vs without TLS close_notify ────

            #[cfg(all(
                feature = "rustls",
                any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
            ))]
            mod tls {
                use aioduct::runtime::$runtime;
                use aioduct::{$client as Client, AddressFamily, AioductError};
                use http::StatusCode;

                use super::super::super::{IO_TIMEOUT, RawTlsCloseDelimitedPeer, RuntimeCompletion};

                #[test]
                fn https_close_delimited_with_tls_close_notify_succeeds() {
                    let peer = RawTlsCloseDelimitedPeer::spawn(true);
                    let url = peer.url("/close-delimited");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[peer.certificate()])
                            .address_family(AddressFamily::Ipv4Only)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.content_length(), None);
                        assert_eq!(resp.bytes().await.unwrap().as_ref(), b"hello-tls");
                    })
                    .unwrap();

                    assert!(
                        peer.finish(),
                        "TLS peer must have completed handshake and flushed the close-delimited response"
                    );
                }

                #[test]
                fn https_close_delimited_without_tls_close_notify_errors() {
                    let peer = RawTlsCloseDelimitedPeer::spawn(false);
                    let url = peer.url("/close-delimited-truncated");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .add_root_certificates(&[peer.certificate()])
                            .address_family(AddressFamily::Ipv4Only)
                            .timeout(IO_TIMEOUT)
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&url)
                            .unwrap()
                            .send()
                            .await
                            .expect("TLS handshake and response head must succeed before truncation EOF");
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.content_length(), None);

                        let err = resp.bytes().await.expect_err(
                            "close-delimited HTTPS without TLS close_notify must fail per RFC 9112 §9.8",
                        );
                        assert!(
                            !err.is_timeout() && !err.is_connect(),
                            "abrupt TLS EOF without close_notify must fail as truncation rather than timeout/connect: {err:?}"
                        );
                        assert!(
                            matches!(
                                err.inner().unwrap_or(&err),
                                AioductError::HttpProtocol(_)
                                    | AioductError::Io(_)
                                    | AioductError::Tls(_)
                            ),
                            "expected HttpProtocol/Io/Tls truncation error without close_notify, got: {err:?}"
                        );
                    })
                    .unwrap();

                    assert!(
                        peer.finish(),
                        "TLS peer must have completed handshake and flushed response ciphertext before abrupt EOF"
                    );
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    http1_wire_baselines_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    http1_wire_baselines_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    http1_wire_baselines_contract!(compio, CompioRuntime, CompioClient);
}
