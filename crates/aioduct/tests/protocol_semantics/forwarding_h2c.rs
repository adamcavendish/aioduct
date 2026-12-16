use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

use aioduct_test_server::h1::h1_server_with;
use aioduct_test_server::h2::h2_server_with;

use crate::protocol_semantics::common::valid_forward_request;

// =============================================================================
// Per-Forward h2c and Adaptive h2c Tests
// =============================================================================

#[tokio::test]
async fn forward_adaptive_h2c_to_h2_server() {
    let (addr, _counter) = h2_server_with(|req| async move {
        let version = format!("{:?}", req.version());
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(version))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();

    // First request: probes h2c, should succeed
    let req1 = http::Request::builder()
        .method("POST")
        .uri("/test")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req1))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .adaptive_h2c()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "HTTP/2.0");

    // Second request: should hit cache (no re-probe), still succeeds
    let req2 = http::Request::builder()
        .method("POST")
        .uri("/test2")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req2))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .adaptive_h2c()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "HTTP/2.0");
}

#[tokio::test]
async fn forward_adaptive_h2c_falls_back_to_h1() {
    // Start an h1-only server
    let (addr, counter) = h1_server_with(|req| async move {
        let version = format!("{:?}", req.version());
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(version))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    // First request: probes h2c, fails, falls back to h1
    let req1 = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req1))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .adaptive_h2c()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "HTTP/1.1");

    // The H1 sender rekeyed to Auto is eligible for the next adaptive request.
    let req2 = http::Request::builder()
        .method("GET")
        .uri("/test2")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req2))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .adaptive_h2c()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "HTTP/1.1");
    assert_eq!(
        (counter.connections(), counter.requests()),
        (2, 2),
        "one rejected H2 probe and one reused H1 fallback"
    );
}

#[tokio::test]
async fn forward_h2c_rewrites_host_and_preserves_custom_headers() {
    let (addr, _counter) = h2_server_with(|req| async move {
        let host = req
            .headers()
            .get("host")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let custom = req
            .headers()
            .get("x-custom")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
            "host={host},custom={custom}"
        )))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let req = http::Request::builder()
        .method("GET")
        .uri("/test")
        .header("Host", "original.example.com")
        .header("X-Custom", "kept")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .send()
        .await
        .unwrap();

    let text = resp.text().await.unwrap();
    // Host should be rewritten to the upstream authority
    assert!(
        text.contains(&format!("host=127.0.0.1:{}", addr.port())),
        "expected rewritten host, got: {text}"
    );
    assert!(text.contains("custom=kept"), "custom header lost: {text}");
}

#[tokio::test]
async fn forward_h2c_with_strip_prefix() {
    let (addr, _counter) = h2_server_with(|req| async move {
        let path = req.uri().path().to_owned();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(path))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let req = http::Request::builder()
        .method("GET")
        .uri("/api/v1/resource")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .strip_prefix("/api")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "/v1/resource");
}

#[tokio::test]
async fn forward_h2c_with_upstream_base_path() {
    let (addr, _counter) = h2_server_with(|req| async move {
        let path = req.uri().path().to_owned();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(path))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let req = http::Request::builder()
        .method("GET")
        .uri("/items")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}/v2", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "/v2/items");
}

#[tokio::test]
async fn forward_h2c_extra_and_remove_headers() {
    let (addr, _counter) = h2_server_with(|req| async move {
        let added = req
            .headers()
            .get("x-added")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let removed = req.headers().contains_key("x-remove-me");
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
            "added={added},removed={removed}"
        )))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let req = http::Request::builder()
        .method("GET")
        .uri("/test")
        .header("X-Remove-Me", "should be gone")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .header(
            http::header::HeaderName::from_static("x-added"),
            http::header::HeaderValue::from_static("injected"),
        )
        .remove_header(http::header::HeaderName::from_static("x-remove-me"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "added=injected,removed=false");
}

#[tokio::test]
async fn forward_h2c_on_request_hook() {
    let (addr, _counter) = h2_server_with(|req| async move {
        let via = req
            .headers()
            .get("x-hook")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(via))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let req = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .on_request(|parts| {
            parts.headers.insert("x-hook", "from-hook".parse().unwrap());
        })
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "from-hook");
}

#[tokio::test]
async fn forward_h2c_on_response_hook() {
    let (addr, _counter) = h2_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("ok"))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let req = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .on_response(|resp| {
            resp.headers_mut()
                .insert("x-from-hook", "yes".parse().unwrap());
        })
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.headers().get("x-from-hook").unwrap().to_str().unwrap(),
        "yes"
    );
}

#[tokio::test]
async fn forward_h2c_timeout() {
    use tokio::sync::Notify;

    let notify = Arc::new(Notify::new());
    let notify_clone = notify.clone();

    let (addr, _counter) = h2_server_with(move |_req| {
        let n = notify_clone.clone();
        async move {
            n.notified().await;
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("too late"))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let req = http::Request::builder()
        .method("GET")
        .uri("/slow")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let result = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .timeout(Duration::from_millis(50))
        .send()
        .await;

    assert!(result.is_err(), "expected timeout error");
    notify.notify_waiters();
}

#[tokio::test]
async fn forward_h2c_preserve_host() {
    let (addr, _counter) = h2_server_with(|req| async move {
        let host = req
            .headers()
            .get("host")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(host))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let req = http::Request::builder()
        .method("GET")
        .uri("/test")
        .header("Host", "original.example.com")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .preserve_host()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "original.example.com");
}

#[tokio::test]
async fn forward_adaptive_h2c_probe_cache_isolates_authorities() {
    let (h2_addr, _counter) = h2_server_with(|req| async move {
        let version = format!("{:?}", req.version());
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(version))))
    })
    .await;

    let (h1_addr, _counter) = h1_server_with(|req| async move {
        let version = format!("{:?}", req.version());
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(version))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();

    // Probe h2 server — should cache as h2c-capable
    let req = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}", h2_addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .adaptive_h2c()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "HTTP/2.0");

    // Probe h1 server — should cache as h1-only (separate authority)
    let req = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}", h1_addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .adaptive_h2c()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "HTTP/1.1");

    // Second request to h2 server — should use cached h2c (no re-probe)
    let req = http::Request::builder()
        .method("GET")
        .uri("/test2")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req))
        .upstream(
            format!("http://127.0.0.1:{}", h2_addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .adaptive_h2c()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "HTTP/2.0");
}

#[tokio::test]
async fn forward_mixed_h1_h2c_pool_isolation() {
    // Start both an h1 server and an h2 server
    let (h1_addr, _counter) = h1_server_with(|req| async move {
        let version = format!("{:?}", req.version());
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(version))))
    })
    .await;

    let (h2_addr, _counter) = h2_server_with(|req| async move {
        let version = format!("{:?}", req.version());
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(version))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();

    // Request 1: forward to h1 upstream (no h2c)
    let req_h1 = http::Request::builder()
        .method("GET")
        .uri("/h1")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req_h1))
        .upstream(
            format!("http://127.0.0.1:{}", h1_addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "HTTP/1.1");

    // Request 2: forward to h2 upstream with .h2c()
    let req_h2 = http::Request::builder()
        .method("POST")
        .uri("/h2")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req_h2))
        .upstream(
            format!("http://127.0.0.1:{}", h2_addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .h2c()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "HTTP/2.0");

    // Request 3: forward to h1 upstream again — pool must NOT return an h2 connection
    let req_h1_again = http::Request::builder()
        .method("GET")
        .uri("/h1-again")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = client
        .forward(valid_forward_request(req_h1_again))
        .upstream(
            format!("http://127.0.0.1:{}", h1_addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "HTTP/1.1");
}

#[tokio::test]
async fn adaptive_h2c_probe_error_connects_h1_fallback() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let connection_count = Arc::new(AtomicU32::new(0));
    let connection_count_clone = connection_count.clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(s) => s,
                Err(_) => break,
            };
            let n = connection_count_clone.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                drop(stream);
            } else {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let response = "HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\nh1 fallback";
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        }
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let incoming = http::Request::builder()
        .method(http::Method::GET)
        .uri("/probe-err-test")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();

    let resp = client
        .forward(valid_forward_request(incoming))
        .upstream(format!("http://{addr}"))
        .adaptive_h2c()
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "h1 fallback");
    assert!(
        connection_count.load(Ordering::SeqCst) >= 2,
        "should open at least 2 connections (probe + fallback)"
    );
}
