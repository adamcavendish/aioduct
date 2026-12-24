use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{StatusCode, Version};
use http_body_util::Full;
use hyper::Response;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

use aioduct_test_server::h1::{h1_server, h1_server_with, hello};
use aioduct_test_server::h2::h2_server_with;

#[tokio::test]
async fn test_local_address_binding() {
    let (addr, _counter) = h1_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
}
#[tokio::test]
async fn test_http2_config_accepted() {
    let (h1_addr, _h1_counter) = h1_server().await;
    let (h2_addr, _h2_counter) = h2_server_with(hello).await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .http2(
            aioduct::Http2Config::new()
                .initial_stream_window_size(1024 * 1024)
                .initial_connection_window_size(2 * 1024 * 1024)
                .max_frame_size(32_768)
                .adaptive_window(true)
                .keep_alive_interval(Some(Duration::from_secs(30)))
                .keep_alive_timeout(Duration::from_secs(10))
                .keep_alive_while_idle(true)
                .max_header_list_size(8192)
                .max_send_buf_size(1024 * 1024)
                .max_concurrent_reset_streams(100),
        )
        .build()
        .unwrap();

    // HTTP/1 request still works with HTTP/2 config set.
    let h1_resp = client
        .get(&format!("http://{h1_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(h1_resp.version(), Version::HTTP_11);
    assert_eq!(h1_resp.status(), StatusCode::OK);
    assert_eq!(h1_resp.text().await.unwrap(), "hello aioduct");

    // Prior-knowledge HTTP/2 request exercises the configured HTTP/2 parameters.
    let h2_resp = client
        .get(&format!("http://{h2_addr}/"))
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    assert_eq!(h2_resp.version(), Version::HTTP_2);
    assert_eq!(h2_resp.status(), StatusCode::OK);
    assert_eq!(h2_resp.text().await.unwrap(), "hello aioduct");
}
#[tokio::test]
async fn test_tcp_keepalive_with_interval_and_retries() {
    let (addr, _counter) = h1_server().await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tcp_keepalive(Duration::from_secs(60))
        .tcp_keepalive_interval(Duration::from_secs(10))
        .tcp_keepalive_retries(3)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
}
#[cfg(unix)]
#[tokio::test]
async fn test_unix_socket_connection() {
    use tokio::net::UnixListener;

    let dir = std::env::temp_dir().join("aioduct_unix_test");
    let _ = std::fs::create_dir_all(&dir);
    let sock_path = dir.join("test.sock");
    let _ = std::fs::remove_file(&sock_path);

    let listener = UnixListener::bind(&sock_path).unwrap();

    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let io = aioduct::runtime::tokio_rt::TokioIo::new(stream);
            tokio::spawn(async move {
                let _ = server_http1::Builder::new()
                    .serve_connection(io, service_fn(hello))
                    .await;
            });
        }
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .unix_socket(&sock_path)
        .build()
        .unwrap();

    let resp = client
        .get("http://localhost/")
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir(&dir);
}
#[tokio::test]
async fn test_happy_eyeballs_multi_addrs_integration() {
    let (addr, _counter) = h1_server_with(move |_req| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("he-ok"))))
    })
    .await;

    let good_addr = addr;
    let bad_addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();

    struct MultiResolver {
        addrs: Vec<std::net::SocketAddr>,
    }

    impl aioduct::Resolve for MultiResolver {
        fn resolve(&self, _request: aioduct::ResolveRequest) -> aioduct::ResolvePlan {
            aioduct::ResolvePlan::ready(Ok(self.addrs.clone()))
        }
    }

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .resolver(MultiResolver {
            addrs: vec![bad_addr, good_addr],
        })
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://multi.example.com:{}/", good_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    let body = resp.text().await.unwrap();
    assert_eq!(body, "he-ok");
}
#[tokio::test]
async fn h2_concurrent_requests() {
    let request_count = Arc::new(AtomicU32::new(0));
    let count_clone = request_count.clone();

    let (addr, _counter) = h2_server_with(move |_req| {
        let count = count_clone.clone();
        async move {
            count.fetch_add(1, Ordering::SeqCst);
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("h2 ok"))))
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .build()
        .unwrap();

    let mut handles = Vec::new();
    for _ in 0..20 {
        let client = client.clone();
        let url = format!("http://{addr}/");
        handles.push(tokio::spawn(async move {
            let resp = client
                .get(&url)
                .unwrap()
                .h2c_prior_knowledge()
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            resp.text().await.unwrap()
        }));
    }

    for handle in handles {
        let body = handle.await.unwrap();
        assert_eq!(body, "h2 ok");
    }

    assert_eq!(request_count.load(Ordering::SeqCst), 20);
}

#[tokio::test]
async fn h2_post_with_body() {
    use http_body_util::BodyExt;

    let (addr, _counter) = h2_server_with(|req| async move {
        assert_eq!(req.method(), "POST");
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body.to_vec()))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .build()
        .unwrap();

    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .h2c_prior_knowledge()
        .body("h2 body data")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "h2 body data");
}

// #108: H2ConnectGuard should clean up connecting_h2 state when connection fails,
// allowing subsequent requests to succeed instead of deadlocking
#[tokio::test]
async fn h2_connect_guard_cleans_up_on_failure() {
    let (addr, _counter) = h2_server_with(|_req| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("ok"))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    // First: try connecting to a port that refuses connections.
    // This should fail but the H2ConnectGuard must clean up the pool's connecting_h2 state.
    let bad_result = client.get("http://127.0.0.1:1/").unwrap().send().await;
    assert!(bad_result.is_err(), "connection to port 1 should fail");

    // Second: connect to the real server — should NOT be blocked by stale connecting_h2 state
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "ok");
}

// #122: Happy Eyeballs should work even when local_address is set
#[tokio::test]
async fn happy_eyeballs_works_with_local_address() {
    let (addr, _counter) = h1_server_with(move |_req| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("he-local-ok"))))
    })
    .await;

    let good_addr = addr;
    let bad_addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();

    struct MultiResolver {
        addrs: Vec<std::net::SocketAddr>,
    }

    impl aioduct::Resolve for MultiResolver {
        fn resolve(&self, _request: aioduct::ResolveRequest) -> aioduct::ResolvePlan {
            aioduct::ResolvePlan::ready(Ok(self.addrs.clone()))
        }
    }

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        .resolver(MultiResolver {
            addrs: vec![bad_addr, good_addr],
        })
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://multi.example.com:{}/", good_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(
        resp.text().await.unwrap(),
        "he-local-ok",
        "Happy Eyeballs should try bad_addr then succeed on good_addr even with local_address set"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_with_connect_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("unix_timeout.sock");

    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let response = b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nunix w/timeout";
                let _ = stream.write_all(response).await;
                let _ = stream.flush().await;
            });
        }
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .unix_socket(&sock_path)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get("http://localhost/timeout-test")
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "unix w/timeout");
}
