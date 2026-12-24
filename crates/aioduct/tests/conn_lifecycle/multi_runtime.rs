use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::mpsc;
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant};

use aioduct::RuntimeCompletion;
use aioduct_test_server::ConnectionCounter;
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use futures_channel::oneshot as futures_oneshot;
use http::header::CONNECTION;
use http::{HeaderValue, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::Full;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

fn spawn_keepalive_server(body: &'static str) -> H1Server {
    H1Server::spawn(move |_req| async move {
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(body.as_bytes())))
            .unwrap())
    })
}

fn spawn_connection_close_server() -> H1Server {
    H1Server::spawn(|_req| async {
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONNECTION, "close")
            .body(Full::new(Bytes::from_static(b"close-me")))
            .unwrap())
    })
}

/// Loopback prior-knowledge HTTP/2 server isolated on a dedicated Tokio thread.
struct H2Server {
    addr: SocketAddr,
    counter: ConnectionCounter,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl H2Server {
    fn spawn() -> Self {
        Self::spawn_future(aioduct_test_server::h2::h2_server())
    }

    fn spawn_stream_rejection() -> Self {
        Self::spawn_future(aioduct_test_server::h2::h2_server_with(|req| async move {
            if req.uri().path() == "/huge-headers" {
                let mut resp = Response::new(Full::new(Bytes::from_static(b"big")));
                resp.headers_mut()
                    .insert("x-huge", HeaderValue::from_str(&"a".repeat(512)).unwrap());
                Ok::<_, Infallible>(resp)
            } else {
                Ok(Response::new(Full::new(Bytes::from_static(b"ok"))))
            }
        }))
    }

    fn spawn_future<F>(server: F) -> Self
    where
        F: std::future::Future<Output = (SocketAddr, ConnectionCounter)> + Send + 'static,
    {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let (addr, counter) = server.await;
                    ready.send((addr, counter)).unwrap();
                    let _ = stopped.await;
                });
        });
        let (addr, counter) = started.recv().unwrap();
        Self {
            addr,
            counter,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    fn url_path(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for H2Server {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct FailingUploadBody {
    failed: bool,
}

impl Body for FailingUploadBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.failed {
            self.failed = true;
            Poll::Ready(Some(Err(io::Error::other("local upload boom"))))
        } else {
            Poll::Ready(None)
        }
    }
}

/// Raw HTTP/1.1 peer isolated on a dedicated Tokio thread:
/// - Connection 1 sends headers + a partial body and waits for client close/EOF,
///   notifying `first_closed` once the dropped response closes the socket.
/// - Subsequent connections serve normal keep-alive responses.
struct StreamingDropPeer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl StreamingDropPeer {
    fn spawn() -> (Self, futures_oneshot::Receiver<()>) {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let (first_closed_tx, first_closed_rx) = futures_oneshot::channel();
        let counter = ConnectionCounter::new();
        let server_counter = counter.clone();

        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();

                    let mut first_closed_tx = Some(first_closed_tx);
                    tokio::spawn(async move {
                        let mut conn_index = 0usize;
                        loop {
                            let Ok((mut stream, _)) = listener.accept().await else {
                                break;
                            };
                            stream.set_nodelay(true).unwrap();
                            server_counter.inc_connections();
                            conn_index += 1;
                            let counter = server_counter.clone();

                            if conn_index == 1 {
                                let closed_tx = first_closed_tx.take();
                                tokio::spawn(async move {
                                    if !read_request_headers(&mut stream).await {
                                        return;
                                    }
                                    counter.inc_requests();
                                    let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: keep-alive\r\n\r\npartial";
                                    if stream.write_all(partial).await.is_err() {
                                        return;
                                    }
                                    let _ = stream.flush().await;

                                    // Wait until the client closes this socket after dropping the unread body.
                                    let mut drain = [0u8; 256];
                                    let _ = tokio::time::timeout(Duration::from_secs(5), async {
                                        loop {
                                            match stream.read(&mut drain).await {
                                                Ok(0) | Err(_) => break,
                                                Ok(_) => {}
                                            }
                                        }
                                    })
                                    .await;
                                    if let Some(tx) = closed_tx {
                                        let _ = tx.send(());
                                    }
                                });
                            } else {
                                tokio::spawn(async move {
                                    while read_request_headers(&mut stream).await {
                                        counter.inc_requests();
                                        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\nhealthy";
                                        if stream.write_all(response).await.is_err() {
                                            break;
                                        }
                                        if stream.flush().await.is_err() {
                                            break;
                                        }
                                    }
                                });
                            }
                        }
                    });

                    let _ = stopped.await;
                });
        });

        let addr = started.recv().unwrap();
        (
            Self {
                addr,
                counter,
                stop: Some(stop),
                thread: Some(thread),
            },
            first_closed_rx,
        )
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for StreamingDropPeer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Loopback prior-knowledge HTTP/2 peer that resets the first request stream
/// with `CANCEL` before sending any response headers.
struct H2FirstResetPeer {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl H2FirstResetPeer {
    fn spawn() -> Self {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    stream.set_nodelay(true).unwrap();
                    let mut connection = h2::server::handshake(stream).await.unwrap();
                    let (_request, mut response) = connection
                        .accept()
                        .await
                        .expect("H2 connection ended before the first request")
                        .expect("first H2 request was invalid");
                    response.send_reset(h2::Reason::CANCEL);
                    tokio::pin!(stopped);
                    tokio::select! {
                        _ = &mut stopped => {}
                        _ = connection.accept() => {}
                    }
                });
        });
        let addr = started.recv().unwrap();
        Self {
            addr,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for H2FirstResetPeer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Raw HTTP/1.1 peer where connection 1 stalls without sending response headers
/// (triggering client timeout), and subsequent connections reply with 200 OK.
struct StalledFirstResponsePeer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl StalledFirstResponsePeer {
    fn spawn() -> Self {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let counter = ConnectionCounter::new();
        let server_counter = counter.clone();

        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();

                    tokio::spawn(async move {
                        let mut conn_index = 0usize;
                        loop {
                            let Ok((mut stream, _)) = listener.accept().await else {
                                break;
                            };
                            stream.set_nodelay(true).unwrap();
                            server_counter.inc_connections();
                            conn_index += 1;
                            let counter = server_counter.clone();

                            if conn_index == 1 {
                                tokio::spawn(async move {
                                    if !read_request_headers(&mut stream).await {
                                        return;
                                    }
                                    counter.inc_requests();
                                    let mut sink = [0u8; 64];
                                    let _ = stream.read(&mut sink).await;
                                });
                            } else {
                                tokio::spawn(async move {
                                    while read_request_headers(&mut stream).await {
                                        counter.inc_requests();
                                        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                                        if stream.write_all(response).await.is_err()
                                            || stream.flush().await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                });
                            }
                        }
                    });

                    let _ = stopped.await;
                });
        });

        let addr = started.recv().unwrap();
        Self {
            addr,
            counter,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for StalledFirstResponsePeer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn read_request_headers(stream: &mut TcpStream) -> bool {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while !buf.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    true
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! conn_lifecycle_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::time::Duration;

                use aioduct::$client as Client;
                use aioduct::body::StreamingBody;
                use aioduct::runtime::$runtime;
                use http::{StatusCode, Version};

                use super::super::super::{
                    FailingUploadBody, H2FirstResetPeer, H2Server, Instant, RuntimeCompletion,
                    StalledFirstResponsePeer, StreamingDropPeer, spawn_connection_close_server,
                    spawn_keepalive_server,
                };

                #[test]
                fn h1_keepalive_reuses_single_connection() {
                    let server = spawn_keepalive_server("keepalive-ok");
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        for _ in 0..3 {
                            let response = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::OK);
                            assert_eq!(response.text().await.unwrap(), "keepalive-ok");
                        }

                        assert_eq!(
                            server.counter.connections(),
                            1,
                            "sequential HTTP/1.1 keep-alive requests should reuse 1 connection"
                        );
                        assert_eq!(server.counter.requests(), 3);
                        assert_eq!(client.pool_stats().checkout_hits, 2);
                    })
                    .unwrap();
                }

                #[test]
                fn h1_connection_close_forces_new_connection() {
                    let server = spawn_connection_close_server();
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        for _ in 0..2 {
                            let response = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::OK);
                            assert_eq!(response.text().await.unwrap(), "close-me");
                        }

                        assert_eq!(
                            server.counter.connections(),
                            2,
                            "server Connection: close must prevent reuse and open a fresh TCP connection"
                        );
                        assert_eq!(server.counter.requests(), 2);
                        assert_eq!(client.pool_stats().checkout_hits, 0);
                    })
                    .unwrap();
                }

                #[test]
                fn pool_max_idle_zero_disables_idle_reuse() {
                    let server = spawn_keepalive_server("no-idle");
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_max_idle_connections_per_key(0)
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        for _ in 0..3 {
                            let response = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::OK);
                            assert_eq!(response.text().await.unwrap(), "no-idle");
                        }

                        assert_eq!(
                            server.counter.connections(),
                            3,
                            "pool_max_idle_connections_per_key(0) must disable idle pooling"
                        );
                        assert_eq!(server.counter.requests(), 3);
                        assert_eq!(client.pool_stats().checkout_hits, 0);
                    })
                    .unwrap();
                }

                #[test]
                fn no_connection_reuse_opens_fresh_connection_per_request() {
                    let server = spawn_keepalive_server("no-reuse");
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .no_connection_reuse()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        for _ in 0..3 {
                            let response = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::OK);
                            assert_eq!(response.text().await.unwrap(), "no-reuse");
                        }

                        assert_eq!(
                            server.counter.connections(),
                            3,
                            "no_connection_reuse() must open a new TCP connection for every request"
                        );
                        assert_eq!(server.counter.requests(), 3);
                        assert_eq!(client.pool_stats().checkout_hits, 0);
                    })
                    .unwrap();
                }

                #[test]
                fn pool_key_isolates_distinct_origins() {
                    let origin_a = spawn_keepalive_server("origin-a");
                    let origin_b = spawn_keepalive_server("origin-b");
                    let url_a = format!("http://{}/a", origin_a.addr);
                    let url_b = format!("http://{}/b", origin_b.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        for _ in 0..2 {
                            let resp_a = client.get(&url_a).unwrap().send().await.unwrap();
                            assert_eq!(resp_a.status(), StatusCode::OK);
                            assert_eq!(resp_a.text().await.unwrap(), "origin-a");

                            let resp_b = client.get(&url_b).unwrap().send().await.unwrap();
                            assert_eq!(resp_b.status(), StatusCode::OK);
                            assert_eq!(resp_b.text().await.unwrap(), "origin-b");
                        }

                        assert_eq!(origin_a.counter.connections(), 1);
                        assert_eq!(origin_a.counter.requests(), 2);
                        assert_eq!(origin_b.counter.connections(), 1);
                        assert_eq!(origin_b.counter.requests(), 2);
                        assert_eq!(client.pool_stats().checkout_hits, 2);
                    })
                    .unwrap();
                }

                #[test]
                fn dropped_unread_streaming_body_evicts_connection_cleanly() {
                    let (server, first_closed_rx) = StreamingDropPeer::spawn();
                    let stream_url = server.url("/stream");
                    let after_url = server.url("/after-drop");
                    let reuse_url = server.url("/reused-after-drop");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let unread = client.get(&stream_url).unwrap().send().await.unwrap();
                        assert_eq!(unread.status(), StatusCode::OK);
                        drop(unread);

                        first_closed_rx
                            .await
                            .expect("dropping an unread streaming response must close its connection");

                        let next = client.get(&after_url).unwrap().send().await.unwrap();
                        assert_eq!(next.status(), StatusCode::OK);
                        assert_eq!(next.text().await.unwrap(), "healthy");

                        let reused = client.get(&reuse_url).unwrap().send().await.unwrap();
                        assert_eq!(reused.status(), StatusCode::OK);
                        assert_eq!(reused.text().await.unwrap(), "healthy");

                        assert_eq!(
                            server.counter.connections(),
                            2,
                            "dropped unread response must evict connection 1 and reuse healthy connection 2"
                        );
                        assert_eq!(server.counter.requests(), 3);
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();
                }

                #[test]
                fn h2_prior_knowledge_reuses_single_connection() {
                    let server = H2Server::spawn();
                    let url = server.url();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        for _ in 0..3 {
                            let response = client
                                .get(&url)
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.status(), StatusCode::OK);
                            assert_eq!(response.version(), Version::HTTP_2);
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        }

                        assert_eq!(
                            server.counter.connections(),
                            1,
                            "sequential prior-knowledge HTTP/2 requests must reuse 1 TCP connection"
                        );
                        assert_eq!(server.counter.requests(), 3);
                        assert_eq!(client.pool_stats().checkout_hits, 2);
                    })
                    .unwrap();
                }

                #[test]
                fn h2_pooled_stream_rejected_keeps_connection_reusable() {
                    let server = H2Server::spawn_stream_rejection();
                    let ok_url = server.url_path("/ok");
                    let huge_url = server.url_path("/huge-headers");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_max_in_flight_requests_per_connection(1)
                            .pool_idle_timeout(Duration::from_secs(60))
                            .http2_max_header_list_size(256)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        // 1. Warmup opens connection #1.
                        let resp1 = client
                            .get(&ok_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp1.text().await.unwrap(), "ok");
                        assert_eq!(server.counter.connections(), 1);

                        // 2. Oversized response headers fail single stream cleanly without
                        //    retiring connection #1.
                        let err_hdr = client
                            .get(&huge_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                err_hdr.http_protocol(),
                                Some(aioduct::HttpProtocolError::HeaderTooLarge { .. })
                            ),
                            "expected HeaderTooLarge, got {err_hdr:?}"
                        );
                        assert_eq!(client.pool_stats().reusable_connections, 1);

                        // 3. Isolated local upload body error resets only that stream and
                        //    returns its slot.
                        let err_upload = client
                            .post(&ok_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .body_stream(StreamingBody::new(FailingUploadBody { failed: false }))
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err_upload.to_string().contains("local upload boom"),
                            "expected local upload error, got {err_upload:?}"
                        );
                        assert_eq!(client.pool_stats().reusable_connections, 1);

                        // 4. Subsequent request still reuses connection #1.
                        let resp4 = client
                            .get(&ok_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp4.text().await.unwrap(), "ok");
                        assert_eq!(
                            server.counter.connections(),
                            1,
                            "clean single-stream rejections must keep the healthy pooled H2 connection reusable"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn h2_reset_before_first_response_removes_published_sender() {
                    let peer = H2FirstResetPeer::spawn();
                    let url = peer.url("/reset");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        let error = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                error.http_protocol(),
                                Some(aioduct::HttpProtocolError::Http2Reset {
                                    origin: aioduct::PeerOrigin::Remote,
                                    reason_code: aioduct::HttpProtocolError::H2_CANCEL,
                                    ..
                                })
                            ),
                            "{error}"
                        );
                        assert_eq!(client.pool_stats().reusable_connections, 0);

                        let deadline = Instant::now() + Duration::from_secs(2);
                        while !client.pool_stats().hosts.is_empty() {
                            assert!(
                                Instant::now() < deadline,
                                "closed H2 sender stayed indexed without a subsequent checkout"
                            );
                            $runtime::sleep(Duration::from_millis(1)).await;
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn timed_out_request_evicts_connection_cleanly() {
                    let peer = StalledFirstResponsePeer::spawn();
                    let url = peer.url("/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_millis(150))
                            .build()
                            .unwrap();

                        let err = client.get(&url).unwrap().send().await.unwrap_err();
                        assert!(err.is_timeout(), "expected timeout error, got: {err:?}");

                        $runtime::sleep(Duration::from_millis(50)).await;

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "ok");
                    })
                    .unwrap();

                    assert!(
                        peer.counter.connections() >= 2,
                        "expected >= 2 accepted connections after timeout eviction, got {}",
                        peer.counter.connections()
                    );
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    conn_lifecycle_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    conn_lifecycle_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    conn_lifecycle_contract!(compio, CompioRuntime, CompioClient);
}
