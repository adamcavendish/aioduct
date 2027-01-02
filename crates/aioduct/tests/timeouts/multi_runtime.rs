use std::convert::Infallible;
use std::future::{Future, pending};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use aioduct::{
    AioductError, HttpClient, RequestBuilderExt, Resolve, ResolvePlan, ResolveRequest, ResponseExt,
    RuntimeCompletion,
};
use aioduct_test_server::h1::H1Server;
use aioduct_test_support::LoopbackThread;
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

fn spawn_delayed_server(delay: Duration, body: &'static str) -> H1Server {
    H1Server::spawn(move |_req| async move {
        tokio::time::sleep(delay).await;
        Ok(Response::new(Full::new(Bytes::from_static(
            body.as_bytes(),
        ))))
    })
}

fn spawn_hello_server() -> H1Server {
    H1Server::spawn(|_req| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
            b"hello aioduct",
        ))))
    })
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

/// A raw loopback HTTP/1.1 peer whose Tokio context stays on a dedicated thread.
/// Dropping the handle cancels active tasks and joins the thread immediately.
struct RawH1Server {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl RawH1Server {
    fn spawn<F, Fut>(handler: F) -> Self
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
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
                    tokio::spawn(async move {
                        if let Ok((stream, _)) = listener.accept().await {
                            stream.set_nodelay(true).unwrap();
                            handler(stream).await;
                        }
                    });
                    let _ = stopped.await;
                });
        });
        let addr = started.recv().unwrap();
        Self {
            addr,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn spawn_stalled_body() -> Self {
        Self::spawn(|mut stream| async move {
            read_request_headers(&mut stream).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
                .await;
            let _ = stream.flush().await;
            pending::<()>().await;
        })
    }

    fn spawn_stalled_upload_reader() -> Self {
        Self::spawn(|mut stream| async move {
            read_request_headers(&mut stream).await;
            // Server has read headers but intentionally does not read the body
            // or send a response while the client uploads.
            pending::<()>().await;
        })
    }

    fn spawn_steady_chunked(count: u8, chunk_gap: Duration) -> Self {
        Self::spawn(move |mut stream| async move {
            read_request_headers(&mut stream).await;
            if stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            let _ = stream.flush().await;
            for digit in 0..count {
                tokio::time::sleep(chunk_gap).await;
                let chunk = format!("1\r\n{digit}\r\n");
                if stream.write_all(chunk.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            let _ = stream.flush().await;
        })
    }

    fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }
}

impl Drop for RawH1Server {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn spawn_keepalive_then_stall_server() -> (LoopbackThread, SocketAddr) {
    LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let req_count = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                let rc = Arc::clone(&req_count);
                tokio::spawn(async move {
                    loop {
                        let mut buf = vec![0u8; 4096];
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let n = rc.fetch_add(1, Ordering::SeqCst);
                        match n {
                            0 => {
                                if stream
                                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                let _ = stream.flush().await;
                            }
                            1 => {
                                if stream
                                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhel")
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                let _ = stream.flush().await;
                                pending::<()>().await;
                            }
                            _ => {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld")
                                    .await;
                                let _ = stream.flush().await;
                                break;
                            }
                        }
                    }
                });
            }
        });
        addr
    })
}

async fn read_request_headers(stream: &mut TcpStream) {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while !buf.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn assert_request_timeout(error: &AioductError) {
    assert!(error.is_timeout(), "expected timeout error, got: {error:?}");
    assert!(
        matches!(error.inner().unwrap_or(error), AioductError::Timeout),
        "expected inner AioductError::Timeout, got: {error:?}"
    );
}

fn assert_read_timeout(error: &AioductError) {
    assert!(
        error.is_timeout(),
        "expected read timeout error, got: {error:?}"
    );
    assert!(
        matches!(error.inner().unwrap_or(error), AioductError::ReadTimeout),
        "expected inner AioductError::ReadTimeout, got: {error:?}"
    );
}

async fn per_request_timeout_fires_on_slow_server(client: impl HttpClient) {
    let server = spawn_delayed_server(Duration::from_millis(500), "slow");
    let Err(error) = client
        .get(&format!("http://{}/", server.addr))
        .unwrap()
        .timeout(Duration::from_millis(50))
        .send()
        .await
    else {
        panic!("expected timeout error");
    };
    assert_request_timeout(&error);
}

async fn assert_stalled_body_read_timeout(response: impl ResponseExt) {
    assert_eq!(response.status(), StatusCode::OK);
    let error = response.text().await.unwrap_err();
    assert_read_timeout(&error);
}

#[derive(Clone, Copy)]
struct PendingResolver;

impl Resolve for PendingResolver {
    fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
        ResolvePlan::from_future(pending())
    }
}

fn assert_connect_timeout(error: &AioductError) {
    assert!(
        error.is_timeout(),
        "expected connect timeout error, got: {error:?}"
    );
    assert!(
        matches!(error.inner().unwrap_or(error), AioductError::ConnectTimeout),
        "expected inner AioductError::ConnectTimeout, got: {error:?}"
    );
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! timeout_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::convert::Infallible;
                use std::sync::Arc;
                use std::sync::atomic::{AtomicUsize, Ordering};
                use std::time::{Duration, Instant};

                use aioduct::$client as Client;
                use aioduct::runtime::$runtime;
                use aioduct_test_server::h1::H1Server;
                use aioduct_test_support::observation::TestObserver as RecordingObserver;
                use bytes::Bytes;
                use http::{Response, StatusCode};
                use http_body_util::Full;

                use super::super::super::{
                    PendingResolver,
                    RawH1Server,
                    RuntimeCompletion,
                    assert_connect_timeout,
                    assert_read_timeout,
                    assert_request_timeout,
                    assert_stalled_body_read_timeout,
                    spawn_delayed_server,
                    spawn_hello_server,
                    spawn_keepalive_then_stall_server,
                    wait_until,
                };

                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    per_request_timeout_fires_on_slow_server,
                );

                #[test]
                fn client_default_timeout_fires_on_slow_server() {
                    let server = spawn_delayed_server(Duration::from_millis(500), "slow");
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_millis(50))
                            .build()
                            .unwrap();
                        let error = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert_request_timeout(&error);
                    })
                    .unwrap();
                }

                #[test]
                fn per_request_timeout_overrides_client_default() {
                    let server = spawn_delayed_server(Duration::from_millis(70), "delayed");
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_millis(20))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .timeout(Duration::from_secs(2))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "delayed");
                    })
                    .unwrap();
                }

                #[test]
                fn no_timeout_bypasses_client_default() {
                    let server = spawn_delayed_server(Duration::from_millis(70), "unbounded");
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_millis(20))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .no_timeout()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "unbounded");
                    })
                    .unwrap();
                }

                #[test]
                fn read_timeout_fires_on_stalled_body() {
                    let server = RawH1Server::spawn_stalled_body();
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .read_timeout(Duration::from_millis(50))
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        let response = client.get(&server.url()).unwrap().send().await.unwrap();
                        assert_stalled_body_read_timeout(response).await;
                    })
                    .unwrap();
                }

                #[test]
                fn read_timeout_does_not_apply_to_headers() {
                    let server =
                        spawn_delayed_server(Duration::from_millis(70), "slow headers");
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .read_timeout(Duration::from_millis(25))
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "slow headers");
                    })
                    .unwrap();
                }

                #[test]
                fn per_request_read_timeout_overrides_client_default() {
                    let server = RawH1Server::spawn_steady_chunked(2, Duration::from_millis(45));
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .read_timeout(Duration::from_millis(20))
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&server.url())
                            .unwrap()
                            .read_timeout(Duration::from_millis(500))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "01");
                    })
                    .unwrap();
                }

                #[test]
                fn per_request_read_timeout_tightens_client_default() {
                    let server = RawH1Server::spawn_stalled_body();
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .read_timeout(Duration::from_secs(5))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let start = Instant::now();
                        let response = client
                            .get(&server.url())
                            .unwrap()
                            .read_timeout(Duration::from_millis(50))
                            .send()
                            .await
                            .unwrap();
                        assert_stalled_body_read_timeout(response).await;
                        assert!(
                            start.elapsed() < Duration::from_secs(2),
                            "per-request read_timeout should fire well before 5s default, elapsed {:?}",
                            start.elapsed()
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn connect_timeout_fires_on_stalled_resolve() {
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .resolver(PendingResolver)
                            .connect_timeout(Duration::from_millis(50))
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();
                        let error = client
                            .get("http://stalled.invalid/")
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert_connect_timeout(&error);
                    })
                    .unwrap();
                }

                #[test]
                fn timeout_fast_response_succeeds() {
                    let server = spawn_hello_server();
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.content_length(), Some(13));
                        let text = resp.text().await.unwrap();
                        assert_eq!(text, "hello aioduct");
                    })
                    .unwrap();
                }

                #[test]
                fn connect_timeout_does_not_affect_fast_connects() {
                    let server = spawn_hello_server();
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .connect_timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), StatusCode::OK);
                    })
                    .unwrap();
                }

                #[test]
                fn connect_timeout_per_request() {
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .resolver(PendingResolver)
                            .build()
                            .unwrap();

                        let error = client
                            .get("http://stalled.invalid/unreachable")
                            .unwrap()
                            .connect_timeout(Duration::from_millis(60))
                            .send()
                            .await
                            .unwrap_err();

                        assert_connect_timeout(&error);
                    })
                    .unwrap();
                }

                #[test]
                fn timeout_during_body_upload() {
                    let server = RawH1Server::spawn_stalled_upload_reader();
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_millis(150))
                            .build()
                            .unwrap();

                        let chunk = Bytes::from(vec![b'X'; 1024]);
                        let chunks: Vec<_> = (0..500)
                            .map(|_| {
                                Ok::<_, Infallible>(hyper::body::Frame::data(chunk.clone()))
                            })
                            .collect();
                        let stream = futures_util::stream::iter(chunks);
                        let stream_body =
                            aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(
                                stream,
                            ));

                        let error = client
                            .post(&format!("http://{}/upload", server.addr))
                            .unwrap()
                            .body_stream(stream_body)
                            .send()
                            .await
                            .unwrap_err();

                        assert!(
                            error.is_timeout(),
                            "expected timeout during upload, got: {error:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn timeout_cancellation_does_not_pool_broken_connection() {
                    let slow_req_count = Arc::new(AtomicUsize::new(0));
                    let rc = Arc::clone(&slow_req_count);
                    let server = H1Server::spawn(move |_req| {
                        let n = rc.fetch_add(1, Ordering::SeqCst);
                        async move {
                            if n == 1 {
                                tokio::time::sleep(Duration::from_secs(10)).await;
                            }
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("ok"))))
                        }
                    });
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(5)
                            .timeout(Duration::from_millis(80))
                            .build()
                            .unwrap();

                        // Prime the pool with one connection.
                        let resp = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        let _body = resp.text().await.unwrap();
                        assert!(
                            wait_until::<$runtime>(
                                Duration::from_secs(2),
                                Duration::from_millis(1),
                                || client.pool_stats().reusable_connections > 0
                                    && client.pool_stats().in_flight_requests == 0,
                            )
                            .await,
                            "connection did not return to pool"
                        );

                        // Second request uses the pooled connection but times out mid-response.
                        let err = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(err.is_timeout(), "second request should time out: {err:?}");
                        assert!(
                            wait_until::<$runtime>(
                                Duration::from_secs(2),
                                Duration::from_millis(1),
                                || client.pool_stats().connections == 0,
                            )
                            .await,
                            "timed-out connection was not evicted from pool"
                        );

                        // After timeout, a new request should still succeed (fresh connection).
                        let resp = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .timeout(Duration::from_secs(5))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        let _body = resp.text().await.unwrap();
                    })
                    .unwrap();
                }

                #[test]
                fn timeout_during_redirect_chain() {
                    let slow_server =
                        spawn_delayed_server(Duration::from_millis(220), "slow response");
                    let slow_addr = slow_server.addr;
                    let redirect_server = H1Server::spawn(move |_req| {
                        let target = format!("http://{slow_addr}/slow");
                        async move {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(302)
                                    .header("location", target)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        }
                    });
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_millis(80))
                            .build()
                            .unwrap();

                        let err = client
                            .get(&format!("http://{}/start", redirect_server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            err.is_timeout(),
                            "expected timeout bounding entire redirect chain, got: {err:?}"
                        );

                        // With a generous per-request timeout the same redirect chain succeeds.
                        let resp = client
                            .get(&format!("http://{}/start", redirect_server.addr))
                            .unwrap()
                            .timeout(Duration::from_secs(5))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "slow response");
                    })
                    .unwrap();
                }

                #[test]
                fn read_timeout_resets_between_chunks_not_total_transfer() {
                    // 6 chunks, 40ms apart = ~240ms total, well over the 120ms read_timeout
                    // while each gap (40ms) stays under it.
                    let server = RawH1Server::spawn_steady_chunked(6, Duration::from_millis(40));
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .read_timeout(Duration::from_millis(120))
                            .timeout(Duration::from_secs(30))
                            .build()
                            .unwrap();

                        let resp = client.get(&server.url()).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(
                            resp.text().await.unwrap(),
                            "012345",
                            "steady sub-interval chunks should complete; read_timeout must reset per chunk"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn per_request_timeout_vs_read_timeout_distinguished_by_elapsed() {
                    let server = spawn_delayed_server(Duration::from_millis(500), "delayed");
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .read_timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let start = Instant::now();
                        let error = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .timeout(Duration::from_millis(80))
                            .send()
                            .await
                            .unwrap_err();

                        assert_request_timeout(&error);
                        assert!(
                            start.elapsed() < Duration::from_secs(1),
                            "elapsed {:?} — per-request timeout should fire, not read_timeout (5s)",
                            start.elapsed()
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn read_timeout_evicts_pooled_connection() {
                    let (_server, addr) = spawn_keepalive_then_stall_server();
                    $runtime::block_on(async {
                        let obs = RecordingObserver::default();
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(5)
                            .read_timeout(Duration::from_millis(60))
                            .timeout(Duration::from_secs(10))
                            .observer(obs.clone())
                            .build()
                            .unwrap();

                        // Prime the pool.
                        let resp = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        let _body = resp.bytes().await.unwrap();
                        assert!(
                            wait_until::<$runtime>(
                                Duration::from_secs(2),
                                Duration::from_millis(1),
                                || client.pool_stats().reusable_connections > 0
                                    && client.pool_stats().in_flight_requests == 0,
                            )
                            .await,
                            "connection did not return to pool"
                        );

                        obs.clear_events();

                        // Second request: should reuse pooled connection; read_timeout fires on stalled body.
                        let resp2 = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp2.status(), StatusCode::OK);

                        let phases2 = obs.phases();
                        assert!(
                            !phases2.contains(&"Established".to_string()),
                            "request 2 should reuse pooled connection, got phases: {phases2:?}"
                        );
                        assert!(
                            phases2.contains(&"PoolLookup(Hit)".to_string()),
                            "request 2 should hit the pool, got phases: {phases2:?}"
                        );

                        let err = resp2.text().await.unwrap_err();
                        assert_read_timeout(&err);
                        assert!(
                            wait_until::<$runtime>(
                                Duration::from_secs(2),
                                Duration::from_millis(1),
                                || client.pool_stats().connections == 0,
                            )
                            .await,
                            "stalled pooled connection was not evicted"
                        );

                        obs.clear_events();

                        // Third request must open a fresh TCP connection.
                        let resp3 = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp3.status(), StatusCode::OK);
                        let _body = resp3.bytes().await.unwrap();

                        let phases = obs.phases();
                        assert!(
                            phases.contains(&"Established".to_string()),
                            "third request should use a fresh TCP connection, got phases: {phases:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn timeout_between_retry_attempts_is_per_attempt() {
                    let attempt = Arc::new(AtomicUsize::new(0));
                    let attempt_clone = Arc::clone(&attempt);
                    let server = H1Server::spawn(move |_req| {
                        let a = Arc::clone(&attempt_clone);
                        async move {
                            a.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(90)).await;
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(500)
                                    .body(Full::new(Bytes::from("server error")))
                                    .unwrap(),
                            )
                        }
                    });
                    $runtime::block_on(async {
                        let client = Client::new();
                        let start = Instant::now();
                        let resp = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .timeout(Duration::from_millis(220))
                            .retry(
                                aioduct::RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::from_millis(5)),
                            )
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
                        let elapsed = start.elapsed();
                        assert!(
                            elapsed < Duration::from_secs(2),
                            "total elapsed {:?} should be under 2s — proving each attempt gets its own timeout window",
                            elapsed
                        );
                        let total_requests = attempt.load(Ordering::SeqCst);
                        assert!(
                            total_requests >= 2,
                            "expected at least one retry, got {total_requests} requests"
                        );
                        let _body = resp.text().await;
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    timeout_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    timeout_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    timeout_contract!(compio, CompioRuntime, CompioClient);
}
