use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aioduct::{AioductError, ProxyConfig, RuntimeCompletion};
use aioduct_test_server::ConnectionCounter;
use futures_channel::oneshot as futures_oneshot;
use http::StatusCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct LoopbackThread {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl LoopbackThread {
    pub(super) fn spawn<T: Send + 'static>(
        server: impl Future<Output = T> + Send + 'static,
    ) -> (Self, T) {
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

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

async fn read_request_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0_u8; 512];
    loop {
        if let Some(end) = find_header_end(&buf) {
            buf.truncate(end);
            return Some(buf);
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

async fn read_request_head_and_body(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0_u8; 512];
    let header_end = loop {
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() > 16 * 1024 {
            return None;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_length = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(content_length);
    Some((head, body))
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

async fn wait_for_client_close(stream: &mut TcpStream) -> bool {
    let mut extra = [0_u8; 64];
    let mut saw_extra_bytes = false;
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
        loop {
            match stream.read(&mut extra).await {
                Ok(0) | Err(_) => break,
                Ok(_) => saw_extra_bytes = true,
            }
        }
    })
    .await;
    saw_extra_bytes
}

struct RawScriptedPeer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    reused_first_conn: Arc<AtomicBool>,
    _thread: LoopbackThread,
}

impl RawScriptedPeer {
    fn spawn<F, Fut>(handler: F) -> Self
    where
        F: Fn(usize, TcpStream, ConnectionCounter, Arc<AtomicBool>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let counter = ConnectionCounter::new();
        let server_counter = counter.clone();
        let reused_first_conn = Arc::new(AtomicBool::new(false));
        let server_reused = Arc::clone(&reused_first_conn);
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
                    let reused = Arc::clone(&server_reused);
                    let handler = Arc::clone(&handler);
                    tokio::spawn(async move {
                        handler(conn_index, stream, counter, reused).await;
                    });
                }
            });

            addr
        });

        Self {
            addr,
            counter,
            reused_first_conn,
            _thread: thread,
        }
    }

    /// Connection 1 writes `first_response` and stays open to serve `followup_response`
    /// if reused; subsequent connections serve `followup_response` over keep-alive.
    fn spawn_first_then_followup(
        first_response: &'static [u8],
        followup_response: &'static [u8],
    ) -> Self {
        Self::spawn(move |conn_index, mut stream, counter, reused| async move {
            if conn_index == 1 {
                if read_request_head(&mut stream).await.is_none() {
                    return;
                }
                counter.inc_requests();
                if stream.write_all(first_response).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;

                if read_request_head(&mut stream).await.is_some() {
                    reused.store(true, Ordering::SeqCst);
                    counter.inc_requests();
                    let _ = stream.write_all(followup_response).await;
                    let _ = stream.flush().await;
                }
            } else {
                serve_keepalive_loop(&mut stream, &counter, followup_response).await;
            }
        })
    }

    /// Connection 1 writes `first_response` and immediately shuts down the socket;
    /// subsequent connections serve `followup_response` over keep-alive.
    fn spawn_eof_then_followup(
        first_response: &'static [u8],
        followup_response: &'static [u8],
    ) -> Self {
        Self::spawn(move |conn_index, mut stream, counter, _reused| async move {
            if conn_index == 1 {
                if read_request_head(&mut stream).await.is_none() {
                    return;
                }
                counter.inc_requests();
                let _ = stream.write_all(first_response).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            } else {
                serve_keepalive_loop(&mut stream, &counter, followup_response).await;
            }
        })
    }

    /// Connection 1 writes `first_response` and waits for client close (signaling
    /// `first_closed_rx`); subsequent connections serve `followup_response`.
    fn spawn_close_then_followup(
        first_response: &'static [u8],
        followup_response: &'static [u8],
    ) -> (Self, futures_oneshot::Receiver<()>) {
        let (first_closed_tx, first_closed_rx) = futures_oneshot::channel();
        let first_closed_tx = Arc::new(Mutex::new(Some(first_closed_tx)));

        let peer = Self::spawn(move |conn_index, mut stream, counter, reused| {
            let first_closed_tx = Arc::clone(&first_closed_tx);
            async move {
                if conn_index == 1 {
                    if read_request_head(&mut stream).await.is_none() {
                        return;
                    }
                    counter.inc_requests();
                    if stream.write_all(first_response).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;

                    if wait_for_client_close(&mut stream).await {
                        reused.store(true, Ordering::SeqCst);
                    }
                    if let Some(tx) = first_closed_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                } else {
                    serve_keepalive_loop(&mut stream, &counter, followup_response).await;
                }
            }
        });

        (peer, first_closed_rx)
    }

    /// Serves `HEAD /head`, `DELETE /delete` (204), `GET /not-modified` (304),
    /// and `GET /after` (200) over persistent HTTP/1.1 keep-alive connections.
    fn spawn_bodyless_reuse_peer() -> Self {
        Self::spawn(|_conn_index, mut stream, counter, _reused| async move {
            while let Some(raw_head) = read_request_head(&mut stream).await {
                counter.inc_requests();
                let head = String::from_utf8_lossy(&raw_head);
                let request_line = head.lines().next().unwrap_or("");
                let response: &[u8] = if request_line.starts_with("HEAD /head ") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1073741824\r\nConnection: keep-alive\r\n\r\n"
                } else if request_line.starts_with("DELETE /delete ") {
                    b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"
                } else if request_line.starts_with("GET /not-modified ") {
                    b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5242880\r\nETag: \"v1\"\r\nConnection: keep-alive\r\n\r\n"
                } else if request_line.starts_with("GET /after ") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                if stream.write_all(response).await.is_err() || stream.flush().await.is_err() {
                    break;
                }
            }
        })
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

    fn first_conn_reused(&self) -> bool {
        self.reused_first_conn.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Debug)]
struct RecordedWireRequest {
    head: String,
    body: Vec<u8>,
}

impl RecordedWireRequest {
    fn header_values(&self, target_name: &str) -> Vec<String> {
        self.head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case(target_name))
            .map(|(_, value)| value.trim().to_owned())
            .collect()
    }
}

struct WireInspectorPeer {
    peer: RawScriptedPeer,
    recorded: Arc<Mutex<Vec<RecordedWireRequest>>>,
}

impl WireInspectorPeer {
    fn spawn() -> Self {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let server_recorded = Arc::clone(&recorded);

        let peer = RawScriptedPeer::spawn(move |_conn_index, mut stream, counter, _reused| {
            let recorded = Arc::clone(&server_recorded);
            async move {
                while let Some((head, body)) = read_request_head_and_body(&mut stream).await {
                    counter.inc_requests();
                    recorded
                        .lock()
                        .unwrap()
                        .push(RecordedWireRequest { head, body });
                    let response =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if stream.write_all(response).await.is_err() || stream.flush().await.is_err() {
                        break;
                    }
                }
            }
        });

        Self { peer, recorded }
    }

    fn url(&self, path: &str) -> String {
        self.peer.url(path)
    }

    fn connections(&self) -> usize {
        self.peer.connections()
    }

    fn take_requests(&self) -> Vec<RecordedWireRequest> {
        self.recorded.lock().unwrap().clone()
    }
}

fn assert_invalid_header(err: &AioductError, expected_substring: &str, context: &str) {
    match err.inner().unwrap_or(err) {
        AioductError::InvalidHeader(message) => {
            assert!(
                message.contains(expected_substring),
                "expected InvalidHeader mentioning `{expected_substring}` for {context}, got: {message}"
            );
        }
        other => panic!("expected InvalidHeader for {context}, got: {other:?}"),
    }
}

fn assert_clean_response(status: StatusCode, body: &str, expected_body: &str) {
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, expected_body);
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! http1_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::time::Duration;

                use aioduct::$client as Client;
                use aioduct::runtime::$runtime;
                use bytes::Bytes;
                use http::header::{
                    CONTENT_LENGTH, HOST, HeaderMap, HeaderValue, IF_NONE_MATCH, TRANSFER_ENCODING,
                };
                use http::{Method, Request, StatusCode, Version};
                use http_body_util::Empty;

                use super::super::super::{
                    AioductError, ProxyConfig, RawScriptedPeer, RuntimeCompletion,
                    WireInspectorPeer, assert_clean_response, assert_invalid_header,
                };

                //= references/rfc/rfc9112.txt#section-6.3
                //# 3.  If a message is received with both a Transfer-Encoding and a
                //#     Content-Length header field, the Transfer-Encoding overrides the
                //#     Content-Length.  Such a message might indicate an attempt to
                //#     perform request smuggling (Section 11.2) or response splitting
                //#     (Section 11.1) and ought to be handled as an error.
                #[test]
                fn te_and_content_length_prefers_chunked_without_pool_contamination() {
                    // Exercise both a smaller (2 < 5) and a larger (100 > 5) conflicting
                    // Content-Length alongside a 5-byte chunked body ("hello") so neither
                    // value accidentally matches the decoded length or wire framing.
                    const CASES: &[(&str, &[u8])] = &[
                        (
                            "shorter conflicting Content-Length",
                            b"HTTP/1.1 200 OK\r\n\
                              Transfer-Encoding: chunked\r\n\
                              Content-Length: 2\r\n\
                              Connection: keep-alive\r\n\
                              \r\n\
                              5\r\nhello\r\n0\r\n\r\n",
                        ),
                        (
                            "longer conflicting Content-Length",
                            b"HTTP/1.1 200 OK\r\n\
                              Transfer-Encoding: chunked\r\n\
                              Content-Length: 100\r\n\
                              Connection: keep-alive\r\n\
                              \r\n\
                              5\r\nhello\r\n0\r\n\r\n",
                        ),
                    ];

                    for &(label, first_response) in CASES {
                        let peer = RawScriptedPeer::spawn_first_then_followup(
                            first_response,
                            b"HTTP/1.1 200 OK\r\n\
                              Content-Length: 5\r\n\
                              Connection: keep-alive\r\n\
                              \r\n\
                              clean",
                        );
                        let url = peer.url("/te-cl");

                        $runtime::block_on(async {
                            let client = Client::builder()
                                .pool_idle_timeout(Duration::from_secs(60))
                                .pool_max_idle_connections_per_key(1)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();

                            let first = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(first.status(), StatusCode::OK, "{label}");
                            assert!(
                                !first.headers().contains_key(CONTENT_LENGTH),
                                "{label}: conflicting Content-Length must be stripped when Transfer-Encoding is present"
                            );
                            assert_eq!(first.content_length(), None, "{label}");
                            assert!(first.headers().contains_key(TRANSFER_ENCODING), "{label}");
                            let first_body = first.text().await.unwrap();
                            assert_eq!(
                                first_body, "hello",
                                "{label}: Transfer-Encoding: chunked must override Content-Length per RFC 9112 §6.3"
                            );

                            // A follow-up request on the same client must see clean framing
                            // with no leftover chunked bytes contaminating the stream or pool.
                            let second = client.get(&url).unwrap().send().await.unwrap();
                            let status = second.status();
                            let body = second.text().await.unwrap();
                            assert_clean_response(status, &body, "clean");
                        })
                        .unwrap();

                        assert_eq!(peer.requests(), 2, "{label}");
                    }
                }

                #[test]
                fn truncated_content_length_early_eof_errors_without_poisoning_pool() {
                    let peer = RawScriptedPeer::spawn_eof_then_followup(
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Length: 100\r\n\
                          Connection: keep-alive\r\n\
                          \r\n\
                          short",
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Length: 7\r\n\
                          Connection: keep-alive\r\n\
                          \r\n\
                          healthy",
                    );
                    let url = peer.url("/truncated");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let first_outcome = match client.get(&url).unwrap().send().await {
                            Ok(resp) => resp.text().await,
                            Err(err) => Err(err),
                        };
                        let err = first_outcome.expect_err(
                            "truncated Content-Length with early EOF must error rather than return partial body",
                        );
                        assert!(
                            !err.is_timeout(),
                            "early EOF must fail immediately rather than hang until timeout: {err:?}"
                        );

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        let status = second.status();
                        let body = second.text().await.unwrap();
                        assert_clean_response(status, &body, "healthy");
                        assert_eq!(client.pool_stats().checkout_hits, 0);
                    })
                    .unwrap();

                    assert_eq!(peer.connections(), 2);
                    assert_eq!(peer.requests(), 2);
                }

                #[test]
                fn conflicting_duplicate_content_length_rejected_without_poisoning_pool() {
                    let peer = RawScriptedPeer::spawn_eof_then_followup(
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Length: 5\r\n\
                          Content-Length: 10\r\n\
                          Connection: keep-alive\r\n\
                          \r\n\
                          hello",
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Length: 7\r\n\
                          Connection: keep-alive\r\n\
                          \r\n\
                          healthy",
                    );
                    let url = peer.url("/dup-cl");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let first = client.get(&url).unwrap().send().await;
                        let err = match first {
                            Ok(resp) => panic!(
                                "conflicting duplicate Content-Length response must be rejected, got status {}",
                                resp.status()
                            ),
                            Err(err) => err,
                        };
                        assert!(
                            !err.is_timeout(),
                            "conflicting duplicate Content-Length must fail immediately rather than hang: {err:?}"
                        );

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        let status = second.status();
                        let body = second.text().await.unwrap();
                        assert_clean_response(status, &body, "healthy");
                        assert_eq!(client.pool_stats().checkout_hits, 0);
                    })
                    .unwrap();

                    assert_eq!(peer.connections(), 2);
                    assert_eq!(peer.requests(), 2);
                }

                #[test]
                fn trailing_pipelined_bytes_do_not_contaminate_pooled_request() {
                    let peer = RawScriptedPeer::spawn_first_then_followup(
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Length: 5\r\n\
                          Connection: keep-alive\r\n\
                          \r\n\
                          helloHTTP/1.1 200 OK\r\n\
                          X-Injected: true\r\n\
                          Content-Length: 4\r\n\
                          Connection: keep-alive\r\n\
                          \r\n\
                          EVIL",
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Length: 4\r\n\
                          Connection: keep-alive\r\n\
                          \r\n\
                          safe",
                    );
                    let url = peer.url("/smuggle");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(first.status(), StatusCode::OK);
                        assert_eq!(first.text().await.unwrap(), "hello");

                        match client.get(&url).unwrap().send().await {
                            Ok(second) => {
                                assert_eq!(second.status(), StatusCode::OK);
                                assert!(
                                    !second.headers().contains_key("x-injected"),
                                    "second response must not carry smuggled X-Injected header"
                                );
                                assert_eq!(
                                    second.text().await.unwrap(),
                                    "safe",
                                    "second response must not read smuggled trailing bytes"
                                );
                            }
                            Err(_) => {
                                // Evicting the contaminated socket during checkout is valid;
                                // the next request on a fresh socket must succeed cleanly.
                                let recovery = client.get(&url).unwrap().send().await.unwrap();
                                assert_eq!(recovery.status(), StatusCode::OK);
                                assert!(!recovery.headers().contains_key("x-injected"));
                                assert_eq!(recovery.text().await.unwrap(), "safe");
                            }
                        }
                    })
                    .unwrap();

                    assert!(
                        peer.connections() >= 2,
                        "contaminated socket must be evicted rather than reused, got {} connections",
                        peer.connections()
                    );
                }

                #[test]
                fn outbound_user_framing_headers_sanitized_before_wire() {
                    let peer = WireInspectorPeer::spawn();
                    let url = peer.url("/upload");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let mut extra = HeaderMap::new();
                        extra.insert(CONTENT_LENGTH, HeaderValue::from_static("123"));

                        let resp = client
                            .post(&url)
                            .unwrap()
                            .header_str("transfer-encoding", "chunked")
                            .unwrap()
                            .header(CONTENT_LENGTH, HeaderValue::from_static("999"))
                            .headers(extra)
                            .body("hello")
                            .send()
                            .await
                            .unwrap();
                        let status = resp.status();
                        let body = resp.text().await.unwrap();
                        assert_clean_response(status, &body, "ok");
                    })
                    .unwrap();

                    let recorded = peer.take_requests();
                    assert_eq!(recorded.len(), 1);
                    assert!(
                        recorded[0].header_values("transfer-encoding").is_empty(),
                        "user-supplied Transfer-Encoding must not be emitted on the wire: {}",
                        recorded[0].head
                    );
                    assert_eq!(
                        recorded[0].header_values("content-length"),
                        vec!["5".to_owned()],
                        "wire Content-Length must reflect the exact body length, not user headers: {}",
                        recorded[0].head
                    );
                    assert_eq!(recorded[0].body, b"hello");
                }

                #[test]
                fn outbound_conflicting_or_malformed_framing_rejected_before_wire() {
                    let peer = WireInspectorPeer::spawn();
                    let upstream = peer.url("");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        // CRLF injection in Transfer-Encoding fails at request-builder time.
                        let crlf_err = client
                            .post(&peer.url("/crlf"))
                            .unwrap()
                            .header_str("transfer-encoding", "chunked\r\nX-Smuggled: 1")
                            .unwrap_err();
                        assert_invalid_header(
                            &crlf_err,
                            "failed to parse header value",
                            "CRLF header injection",
                        );

                        // Forwarded HTTP/1.1 request with non-chunked Transfer-Encoding.
                        let bad_te_req = Request::builder()
                            .method(Method::POST)
                            .uri("/bad-te")
                            .header(HOST, "downstream.test")
                            .header(TRANSFER_ENCODING, "gzip")
                            .body(Empty::<Bytes>::new())
                            .unwrap();
                        let bad_te_err = client
                            .forward(bad_te_req)
                            .upstream(&upstream)
                            .send()
                            .await
                            .unwrap_err();
                        assert_invalid_header(
                            &bad_te_err,
                            "Transfer-Encoding",
                            "forwarded non-chunked Transfer-Encoding",
                        );

                        // Forwarded HTTP/1.0 request with Transfer-Encoding: chunked.
                        let http10_te_req = Request::builder()
                            .method(Method::POST)
                            .version(Version::HTTP_10)
                            .uri("/http10-te")
                            .header(HOST, "downstream.test")
                            .header(TRANSFER_ENCODING, "chunked")
                            .body(Empty::<Bytes>::new())
                            .unwrap();
                        let http10_te_err = client
                            .forward(http10_te_req)
                            .upstream(&upstream)
                            .send()
                            .await
                            .unwrap_err();
                        assert_invalid_header(
                            &http10_te_err,
                            "Transfer-Encoding",
                            "forwarded HTTP/1.0 Transfer-Encoding",
                        );

                        // Forwarded HTTP/1.1 request with malformed Content-Length.
                        let bad_cl_req = Request::builder()
                            .method(Method::POST)
                            .uri("/bad-cl")
                            .header(HOST, "downstream.test")
                            .header(CONTENT_LENGTH, "not-a-number")
                            .body(Empty::<Bytes>::new())
                            .unwrap();
                        let bad_cl_err = client
                            .forward(bad_cl_req)
                            .upstream(&upstream)
                            .send()
                            .await
                            .unwrap_err();
                        assert_invalid_header(
                            &bad_cl_err,
                            "Content-Length",
                            "forwarded malformed Content-Length",
                        );

                        // Forwarded HTTP/1.1 request with conflicting duplicate Content-Length values.
                        let dup_cl_req = Request::builder()
                            .method(Method::POST)
                            .uri("/dup-cl")
                            .header(HOST, "downstream.test")
                            .header(CONTENT_LENGTH, "5")
                            .header(CONTENT_LENGTH, "10")
                            .body(Empty::<Bytes>::new())
                            .unwrap();
                        let dup_cl_err = client
                            .forward(dup_cl_req)
                            .upstream(&upstream)
                            .send()
                            .await
                            .unwrap_err();
                        assert_invalid_header(
                            &dup_cl_err,
                            "Content-Length",
                            "forwarded conflicting Content-Length",
                        );
                    })
                    .unwrap();

                    assert_eq!(
                        peer.connections(),
                        0,
                        "rejected outbound framing requests must never open a TCP connection"
                    );
                }

                #[test]
                fn url_crlf_and_control_chars_rejected_before_wire_with_and_without_base_url() {
                    let peer = WireInspectorPeer::spawn();
                    let base = peer.url("/v1/");
                    let redirect_peer = RawScriptedPeer::spawn_first_then_followup(
                        b"HTTP/1.1 302 Found\r\n\
                          Location: /a\tb\r\n\
                          Content-Length: 0\r\n\
                          \r\n",
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Length: 2\r\n\
                          \r\n\
                          ok",
                    );
                    let redirect_url = redirect_peer.url("/start");

                    $runtime::block_on(async {
                        // 1. base_url rejects raw CR/LF/HTAB/NUL/DEL before WHATWG stripping.
                        for bad_base in [
                            "http://ex\r\nample.com/v1/",
                            "http://example.com/v1\t/",
                            "http://example.com/v1\0/",
                        ] {
                            let err = Client::builder().base_url(bad_base).unwrap_err();
                            assert!(
                                matches!(err, AioductError::InvalidUrl(_)),
                                "expected InvalidUrl for base_url {bad_base:?}, got {err:?}"
                            );
                        }

                        // 2. Direct requests (without base_url) reject control chars before any TCP connect.
                        let direct = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        for bad_direct in [
                            peer.url("/a\r\nX-Injected: 1"),
                            peer.url("/a\tb"),
                            peer.url("/a\0b"),
                        ] {
                            let err = direct.get(&bad_direct).unwrap_err();
                            assert!(
                                matches!(err, AioductError::InvalidUrl(_)),
                                "expected InvalidUrl for direct URL {bad_direct:?}, got {err:?}"
                            );
                        }

                        // 3. Requests with base_url reject control chars in relative & absolute overrides.
                        let with_base = Client::builder()
                            .base_url(&base)
                            .unwrap()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        for bad_rel in [
                            "/a\r\nX-Injected: 1",
                            "items\tb",
                            "items\0b",
                            "http://ex\r\nample.com/override",
                            "http://ex\tample.com/override",
                        ] {
                            let err = with_base.get(bad_rel).unwrap_err();
                            assert!(
                                matches!(err, AioductError::InvalidUrl(_)),
                                "expected InvalidUrl for base_url request {bad_rel:?}, got {err:?}"
                            );
                        }

                        // 4. Proxied requests (HTTP forward proxy) also reject control-char URLs
                        //    before opening a TCP connection to the proxy.
                        let proxied = Client::builder()
                            .proxy(ProxyConfig::http(&peer.url("")).unwrap())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        for bad_proxied in [
                            "http://example.com/a\r\nX-Injected: 1",
                            "http://ex\r\nample.com/path",
                            "http://example.com/a\tb",
                            "https://example.com/a\0b",
                        ] {
                            let err = proxied.get(bad_proxied).unwrap_err();
                            assert!(
                                matches!(err, AioductError::InvalidUrl(_)),
                                "expected InvalidUrl for proxied URL {bad_proxied:?}, got {err:?}"
                            );
                        }

                        // 5. Redirect Location containing an embedded HTAB is rejected instead of
                        //    being silently stripped by WHATWG url::Url::join.
                        let err = direct
                            .get(&redirect_url)
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                err.inner().unwrap_or(&err),
                                AioductError::InvalidUrl(_)
                            ),
                            "expected InvalidUrl for Location with embedded HTAB, got {err:?}"
                        );
                    })
                    .unwrap();

                    assert_eq!(
                        peer.connections(),
                        0,
                        "rejected CRLF/control-char URLs must never open a TCP connection"
                    );
                    assert_eq!(
                        redirect_peer.requests(),
                        1,
                        "redirect with embedded HTAB in Location must fail before following"
                    );
                }

                #[test]
                fn http10_without_keepalive_closes_and_opens_fresh_connection() {
                    let (peer, first_closed_rx) = RawScriptedPeer::spawn_close_then_followup(
                        b"HTTP/1.0 200 OK\r\n\
                          Content-Length: 5\r\n\
                          \r\n\
                          first",
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Length: 6\r\n\
                          Connection: keep-alive\r\n\
                          \r\n\
                          second",
                    );
                    let url = peer.url("/http10");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let first = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(first.version(), Version::HTTP_10);
                        assert_eq!(first.status(), StatusCode::OK);
                        assert_eq!(first.text().await.unwrap(), "first");

                        first_closed_rx
                            .await
                            .expect("client must close HTTP/1.0 connection without keep-alive");

                        let second = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(second.version(), Version::HTTP_11);
                        assert_eq!(second.status(), StatusCode::OK);
                        assert_eq!(second.text().await.unwrap(), "second");
                        assert_eq!(client.pool_stats().checkout_hits, 0);
                    })
                    .unwrap();

                    assert!(
                        !peer.first_conn_reused(),
                        "HTTP/1.0 connection without keep-alive must not be reused"
                    );
                    assert_eq!(peer.connections(), 2);
                    assert_eq!(peer.requests(), 2);
                }

                #[test]
                fn bodyless_204_304_head_responses_reuse_http11_connection() {
                    let peer = RawScriptedPeer::spawn_bodyless_reuse_peer();
                    let head_url = peer.url("/head");
                    let delete_url = peer.url("/delete");
                    let not_modified_url = peer.url("/not-modified");
                    let after_url = peer.url("/after");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let head_resp = client.head(&head_url).unwrap().send().await.unwrap();
                        assert_eq!(head_resp.status(), StatusCode::OK);
                        assert!(head_resp.bytes().await.unwrap().is_empty());

                        let delete_resp = client
                            .request(Method::DELETE, &delete_url)
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(delete_resp.status(), StatusCode::NO_CONTENT);
                        assert!(delete_resp.bytes().await.unwrap().is_empty());

                        let not_modified_resp = client
                            .get(&not_modified_url)
                            .unwrap()
                            .header(IF_NONE_MATCH, HeaderValue::from_static("\"v1\""))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(not_modified_resp.status(), StatusCode::NOT_MODIFIED);
                        assert!(not_modified_resp.bytes().await.unwrap().is_empty());

                        let after_resp = client.get(&after_url).unwrap().send().await.unwrap();
                        let status = after_resp.status();
                        let body = after_resp.text().await.unwrap();
                        assert_clean_response(status, &body, "ok");

                        assert_eq!(client.pool_stats().checkout_hits, 3);
                    })
                    .unwrap();

                    assert_eq!(
                        peer.connections(),
                        1,
                        "HEAD, 204, 304, and subsequent 200 must reuse 1 HTTP/1.1 connection"
                    );
                    assert_eq!(peer.requests(), 4);
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    http1_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    http1_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    http1_contract!(compio, CompioRuntime, CompioClient);
}
