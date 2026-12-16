use super::common::{
    Duration, HttpEngine, TcpConnector, TokioRuntime, client, client_with_timeout,
};
// ── Pool Reuse ─────────────────────────────────────────────────────────

#[tokio::test]
async fn h1_large_body_then_reuse() {
    let body_size = 1024 * 1024;
    let (addr, counter) = aioduct_test_server::h1::h1_large_body_server(body_size).await;
    let client = client_with_timeout(Duration::from_secs(10));
    let url = format!("http://{addr}/");

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.bytes().await.unwrap();
    assert_eq!(body.len(), body_size);

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await.unwrap();

    assert_eq!(
        counter.connections(),
        1,
        "should reuse after large body fully consumed"
    );
}

#[tokio::test]
async fn h2_large_body_then_reuse() {
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::Response;
    use std::convert::Infallible;

    let body_size = 1024 * 1024;
    let (addr, counter) = aioduct_test_server::h2::h2_server_with(move |_req| {
        let body = vec![b'x'; body_size];
        async move { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body)))) }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let url = format!("http://{addr}/");

    let resp = client
        .get(&url)
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.bytes().await.unwrap();
    assert_eq!(body.len(), body_size);

    let resp = client
        .get(&url)
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await.unwrap();

    assert_eq!(
        counter.connections(),
        1,
        "H2 should reuse after large body consumed"
    );
}

// ── Pool Bypass ────────────────────────────────────────────────────────

// ── Pool Eviction / Idle ───────────────────────────────────────────────

#[tokio::test]
async fn idle_timeout_evicts_connection() {
    let (addr, counter) = aioduct_test_server::h1::h1_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_millis(100))
        .build()
        .unwrap();
    let url = format!("http://{addr}/");

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.text().await.unwrap();

    tokio::time::sleep(Duration::from_millis(200)).await;

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.text().await.unwrap();

    assert_eq!(
        counter.connections(),
        2,
        "idle timeout should evict connection, requiring new one"
    );
}

// ── Slow / Partial Body Timing ─────────────────────────────────────────

#[tokio::test]
async fn h1_slow_chunked_body_no_pool_corruption() {
    let (addr, _counter) =
        aioduct_test_server::h1::h1_slow_body_server(100, Duration::from_millis(20)).await;
    let client = client_with_timeout(Duration::from_secs(10));
    let url = format!("http://{addr}/");

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.bytes().await.unwrap();
    assert_eq!(body.len(), 1000);

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let body2 = resp.bytes().await.unwrap();
    assert_eq!(body2.len(), 1000);
}

// ── Connection Not Pooled After Upgrade ────────────────────────────────

#[tokio::test]
async fn h1_upgrade_101_not_pooled() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();

    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).await;
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let _ = done_rx.await;
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/ws"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);
    drop(resp);
    assert_eq!(
        client.pool_stats().reusable_connections,
        0,
        "101 Switching Protocols connection must not be returned to the idle pool"
    );
    let _ = done_tx.send(());
}

// ── H1 Connection: close header ────────────────────────────────────────

// ── H1 Keep-Alive Reuse Across Multiple Requests ──────────────────────

// ── H2 Connection Reuse Verified ──────────────────────────────────────

// ── POST Body Reuse ───────────────────────────────────────────────────

#[tokio::test]
async fn h1_post_body_consumed_then_reuse() {
    let (addr, counter) = aioduct_test_server::h1::h1_echo_server().await;
    let client = client();
    let url = format!("http://{addr}/");

    let resp = client
        .post(&url)
        .unwrap()
        .body("hello")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("hello"));

    let resp = client
        .post(&url)
        .unwrap()
        .body("world")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("world"));

    assert_eq!(
        counter.connections(),
        1,
        "POST with body should still reuse connection"
    );
}

// ── Mixed Methods Reuse ───────────────────────────────────────────────

#[tokio::test]
async fn h1_mixed_methods_reuse_connection() {
    let (addr, counter) = aioduct_test_server::h1::h1_echo_server().await;
    let client = client();
    let url = format!("http://{addr}/");

    let resp = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.text().await.unwrap();

    let resp = client
        .post(&url)
        .unwrap()
        .body("data")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.text().await.unwrap();

    let resp = client.put(&url).unwrap().body("data").send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.text().await.unwrap();

    let resp = client.delete(&url).unwrap().send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.text().await.unwrap();

    assert_eq!(
        counter.connections(),
        1,
        "mixed methods should reuse same connection"
    );
}
