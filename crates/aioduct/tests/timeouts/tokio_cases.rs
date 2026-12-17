use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct_test_support::observation::TestObserver as RecordingObserver;

use aioduct_test_server::h1::{h1_server, h1_server_with};

#[tokio::test]
async fn test_connect_timeout() {
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .connect_timeout(Duration::from_millis(60))
        .build()
        .unwrap();

    let start = tokio::time::Instant::now();
    let result = client
        .get("http://192.0.2.1:81/slow")
        .unwrap()
        .timeout(Duration::from_secs(5))
        .send()
        .await;

    assert!(result.is_err(), "connect_timeout should fire");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "should timeout quickly, not wait for request timeout"
    );
}

#[tokio::test]
async fn timeout_fast_response_succeeds() {
    let (addr, _counter) = h1_server().await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.content_length(), Some(13));
    let text = resp.text().await.unwrap();
    assert_eq!(text, "hello aioduct");
}

#[tokio::test]
async fn connect_timeout_does_not_affect_fast_connects() {
    let (addr, _counter) = h1_server().await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .connect_timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
}

// ── Edge-Case Timeout Tests ─────────────────────────────────────────────

// 1. Per-request connect_timeout without client-level connect_timeout.
#[tokio::test]
async fn connect_timeout_per_request() {
    // Use TEST-NET-1 (RFC 5737) — guaranteed unroutable, TCP connect will time out.
    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();

    let result = client
        .get("http://192.0.2.1:81/unreachable")
        .unwrap()
        .connect_timeout(Duration::from_millis(60))
        .send()
        .await;

    assert!(
        result.is_err(),
        "per-request connect_timeout should produce an error for unroutable IP"
    );
    let err = result.unwrap_err();
    // Platform-dependent error classification:
    // - Linux: TCP SYN times out → is_timeout()
    // - macOS / some platforms: ICMP host unreachable arrives quickly → is_connect()
    assert!(
        err.is_timeout() || err.is_connect(),
        "expected timeout or connect error, got: {err:?}"
    );
}

// 2. Timeout fires during body upload when server reads slowly.
#[tokio::test]
async fn timeout_during_body_upload() {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Server: accept connection, read only headers, then delay reading body.
    // This causes TCP send buffer backpressure on the client side.
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 8192];
        let mut total = 0;
        loop {
            let n = stream.read(&mut buf[total..]).await.unwrap();
            if n == 0 {
                return;
            }
            total += n;
            if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        // Server has read headers but intentionally does not read the body.
        // Sleep to keep the connection open while client uploads.
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_millis(150))
        .build()
        .unwrap();

    // Large streaming body: many small chunks to prolong streaming time
    // and reliably trigger TCP send buffer backpressure within the 500ms timeout.
    // CI note: 500×1KB reduces total data vs 200×64KB while extending wall time.
    let chunk = Bytes::from(vec![b'X'; 1024]);
    let num_chunks = 500;
    let chunks: Vec<_> = (0..num_chunks)
        .map(|_| Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(chunk.clone())))
        .collect();
    let stream = futures_util::stream::iter(chunks);
    let stream_body = aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(stream));

    let result = client
        .post(&format!("http://{addr}/upload"))
        .unwrap()
        .body_stream(stream_body)
        .send()
        .await;

    assert!(result.is_err(), "timeout should fire during body upload");
    let err = result.unwrap_err();
    assert!(
        err.is_timeout(),
        "expected timeout during upload, got: {err:?}"
    );
}

// 3. After a request times out, the timed-out connection is not returned to the pool.
#[tokio::test]
async fn timeout_cancellation_does_not_pool_broken_connection() {
    let slow_req_count = Arc::new(AtomicUsize::new(0));
    let rc = Arc::clone(&slow_req_count);

    let (addr, _counter) = h1_server_with(move |_req| {
        let n = rc.fetch_add(1, Ordering::SeqCst);
        async move {
            if n == 1 {
                // Second request (n=1): sleep past the client timeout.
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("ok"))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_connections_per_key(5)
        .timeout(Duration::from_millis(80))
        .build()
        .unwrap();

    // Prime the pool with one connection.
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    let _body = resp.text().await.unwrap();
    // Wait for the connection to be returned to the pool.
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.pool_stats().reusable_connections == 0
            || client.pool_stats().in_flight_requests != 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Second request uses the pooled connection but times out mid-response.
    let result = client.get(&format!("http://{addr}/")).unwrap().send().await;
    assert!(result.is_err(), "second request should time out");
    assert!(result.unwrap_err().is_timeout());
    // Wait for pool eviction.
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.pool_stats().connections != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // After timeout, a new request should still succeed (fresh connection).
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    let _body = resp.text().await.unwrap();
}

// 4. Timeout covers the entire redirect chain, not reset per hop.
#[tokio::test]
async fn timeout_during_redirect_chain() {
    // Server B: slow — sleeps 220 ms before responding.
    let (slow_addr, _slow_counter) = h1_server_with(|_req| async {
        tokio::time::sleep(Duration::from_millis(220)).await;
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("slow response"))))
    })
    .await;

    // Server A: redirects to the slow Server B immediately.
    let (redirect_addr, _redirect_counter) = h1_server_with(move |_req| {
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
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_millis(80))
        .build()
        .unwrap();

    // The timeout covers the redirect hop + slow response — 200 ms < 500 ms.
    let result = client
        .get(&format!("http://{redirect_addr}/start"))
        .unwrap()
        .send()
        .await;

    assert!(
        result.is_err(),
        "200ms timeout should fire before 500ms redirect chain completes"
    );
    let err = result.unwrap_err();
    assert!(
        err.is_timeout(),
        "expected timeout bounding entire redirect chain, got: {err:?}"
    );

    // With a generous per-request timeout the same redirect chain succeeds.
    let resp = client
        .get(&format!("http://{redirect_addr}/start"))
        .unwrap()
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    let body = resp.text().await.unwrap();
    assert_eq!(body, "slow response");
}

// ── Elapsed-timing discrimination and pool-eviction tests ─────────────────

/// A raw H1 server that sends headers + a partial body and then stalls forever.
/// Used to exercise response read-timeout behavior deterministically.
async fn stalling_body_server() -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(c) => c,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
                    .await;
                let _ = stream.flush().await;
                // Never send the remaining 5 bytes.
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });

    addr
}

/// Per-request `read_timeout()` overrides the client default. The client default
/// is generous (5 s) but the per-request override (100 ms) fires on the stalled
/// body.
#[tokio::test]
async fn per_request_read_timeout_overrides_client_default() {
    let addr = stalling_body_server().await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .read_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();

    let start = tokio::time::Instant::now();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .read_timeout(Duration::from_millis(60))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);

    let err = resp.bytes().await.unwrap_err();
    assert!(
        matches!(err, aioduct::AioductError::ReadTimeout),
        "per-request read_timeout should fire, got: {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "per-request 100ms read_timeout should fire well before the 5s client default, elapsed {:?}",
        start.elapsed()
    );
}

/// read_timeout is a per-chunk gap, not a one-shot first-read deadline. A body
/// that keeps trickling chunks just under the read_timeout interval must NOT
/// time out, even when the total transfer far exceeds a single interval.
#[tokio::test]
async fn read_timeout_resets_between_chunks_not_total_transfer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // 6 chunks, 40ms apart = ~240ms total, well over the 120ms read_timeout
    // but each gap (40ms) is under it.
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        for i in 0..6u8 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let chunk = format!("1\r\n{}\r\n", (b'0' + i) as char);
            stream.write_all(chunk.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
        }
        stream.write_all(b"0\r\n\r\n").await.unwrap();
        stream.flush().await.unwrap();
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .read_timeout(Duration::from_millis(120))
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);

    let body = resp.text().await.unwrap();
    assert_eq!(
        body, "012345",
        "steady sub-interval chunks should complete; read_timeout must reset per chunk"
    );
}

/// A stalled `.text()` body read with a per-request read_timeout returns an
/// error promptly instead of hanging indefinitely.
#[tokio::test]
async fn read_timeout_bounds_stalled_text_read() {
    let addr = stalling_body_server().await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .read_timeout(Duration::from_millis(60))
        .send()
        .await
        .unwrap();

    let start = tokio::time::Instant::now();
    let err = resp.text().await.unwrap_err();
    assert!(
        matches!(err, aioduct::AioductError::ReadTimeout),
        "stalled text() read should be bounded by read_timeout, got: {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "text() must not hang; read_timeout should fire promptly, elapsed {:?}",
        start.elapsed()
    );
}

/// Both per-request timeout and read-timeout surface as `is_timeout()`.
/// Only elapsed timing distinguishes which one fired: the per-request
/// timeout fires at 200 ms, while read_timeout would wait 5 s.
///
/// The server delays sending *everything* (headers included) beyond 100 ms,
/// so the per-request deadline triggers during `send()`.
#[tokio::test]
async fn per_request_timeout_vs_read_timeout_distinguished_by_elapsed() {
    let (addr, _counter) = h1_server_with(|_req| async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("delayed"))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .read_timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let start = tokio::time::Instant::now();
    let result = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .timeout(Duration::from_millis(80))
        .send()
        .await;

    assert!(result.is_err(), "per-request timeout should fire");
    assert!(result.unwrap_err().is_timeout());
    assert!(
        start.elapsed() < Duration::from_millis(1000),
        "elapsed {:?} — per-request timeout (~200ms) should fire, not read_timeout (5s)",
        start.elapsed()
    );
}

/// When read_timeout fires on a pooled connection (headers received, body
/// stalls), the broken connection must be evicted from the pool.  A
/// subsequent request must open a fresh TCP connection.
#[tokio::test]
async fn read_timeout_evicts_pooled_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Raw TCP server that honours keep-alive so the pool can reuse connections.
    // Request 1 → full body (prime pool).  Request 2 → partial body + stall.
    // Request 3 → new TCP connection with full body (fresh connection).
    let conn_count = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&conn_count);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(c) => c,
                Err(_) => return,
            };
            // Handle keep-alive: read multiple HTTP requests on one TCP conn.
            loop {
                let mut buf = vec![0u8; 4096];
                let n_read = match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if n_read == 0 {
                    break;
                }

                let n = cc.fetch_add(1, Ordering::SeqCst);

                match n {
                    // Request 0 — full body (prime pool), keep-alive
                    0 => {
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                            .await
                            .unwrap();
                        stream.flush().await.unwrap();
                        // Continue inner loop — wait for next request on same conn.
                    }
                    // Request 1 — headers + partial body, then stall
                    1 => {
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhel")
                            .await
                            .unwrap();
                        stream.flush().await.unwrap();
                        // Stall: never send the remaining bytes.
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        break; // Close connection after stall.
                    }
                    // Request 2+ — full body on fresh connection
                    _ => {
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld")
                            .await
                            .unwrap();
                        stream.flush().await.unwrap();
                        break;
                    }
                }
            }
        }
    });

    let obs = RecordingObserver::default();

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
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
    assert_eq!(resp.status(), http::StatusCode::OK);
    let _body = resp.bytes().await.unwrap();
    // Wait for the connection to be returned to the pool.
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.pool_stats().reusable_connections == 0
            || client.pool_stats().in_flight_requests != 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Clear events — we only want request 2's phases.
    obs.events.lock().unwrap().clear();

    // Second request: should use pooled connection, read_timeout fires on stalled body.
    let resp2 = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), http::StatusCode::OK);

    // Verify request 2 reused the pooled connection (no new TCP connect).
    let phases2 = obs.phases();
    assert!(
        !phases2.contains(&"Established".to_string()),
        "request 2 should reuse pooled connection, got phases: {phases2:?}"
    );
    assert!(
        phases2.contains(&"PoolLookup(Hit)".to_string()),
        "request 2 should hit the pool, got phases: {phases2:?}"
    );

    let body_result = resp2.text().await;
    match &body_result {
        Ok(text) => {
            panic!(
                "body read should have timed out, but got body text: {text:?} (len={})",
                text.len()
            );
        }
        Err(e) => {
            assert!(e.is_timeout(), "expected read_timeout error, got: {e:?}");
        }
    }
    // Wait for the broken connection to be evicted from the pool.
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.pool_stats().connections != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Clear events so we only see the third request's lifecycle.
    obs.events.lock().unwrap().clear();

    // Third request must succeed on a fresh connection.
    let resp3 = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp3.status(), http::StatusCode::OK);
    let _body = resp3.bytes().await.unwrap();

    // The third request MUST have opened a new TCP connection — the stalled
    // pooled connection was evicted.
    let phases = obs.phases();
    assert!(
        phases.contains(&"Established".to_string()),
        "third request should use a fresh TCP connection (stalled connection evicted), got phases: {phases:?}"
    );
}

/// Each retry attempt gets its own timeout window; the timeout does not span
/// across retry attempts.  If the timeout spanned all attempts, a 200 ms
/// server with 3 attempts would exceed 300 ms, but with per-attempt windows
/// each attempt fits.
#[tokio::test]
async fn timeout_between_retry_attempts_is_per_attempt() {
    let attempt = Arc::new(AtomicUsize::new(0));
    let attempt_clone = Arc::clone(&attempt);

    let (addr, _counter) = h1_server_with(move |_req| {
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
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();

    let start = tokio::time::Instant::now();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .timeout(Duration::from_millis(180))
        .retry(
            aioduct::RetryConfig::default()
                .max_retries(2)
                .initial_backoff(Duration::from_millis(5)),
        )
        .send()
        .await
        .unwrap();

    // After exhausting retries (max_retries=2 → 3 total attempts), the
    // final 500 response is returned.
    assert_eq!(resp.status(), http::StatusCode::INTERNAL_SERVER_ERROR);

    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "total elapsed {:?} should be under 1s — proving each attempt gets its own timeout window",
        elapsed
    );

    // At least one retry happened (2+ total requests).
    let total_requests = attempt.load(Ordering::SeqCst);
    assert!(
        total_requests >= 2,
        "expected at least one retry, got {total_requests} requests"
    );
    let _body = resp.text().await; // consume body to satisfy the server's connection
}
