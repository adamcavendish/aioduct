use super::common::{
    Bytes, Duration, Full, HttpEngine, Infallible, Response, TcpConnector, TokioRuntime,
};

#[tokio::test]
async fn h2_lifetime_at_publication_with_zero_idle_retention() {
    let (addr, peer) = aioduct_test_server::h2::h2_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_max_idle_connections_per_key(0)
        .pool_max_lifetime(Duration::ZERO)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let url = format!("http://{addr}/");
    for count in 1..=2 {
        let response = client
            .get(&url)
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "hello aioduct");
        assert_eq!((peer.connections(), peer.requests()), (count, count));
        assert_eq!(client.pool_stats().max_lifetime_evictions, count as u64);
    }
}

// Concurrent H2 requests must multiplex over a single TCP connection
// rather than opening a new connection for each concurrent request.
#[tokio::test]
async fn h2_concurrent_should_multiplex_single_connection() {
    let (addr, counter) = aioduct_test_server::h2::h2_server().await;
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
    let _ = resp.text().await.unwrap();
    assert_eq!(counter.connections(), 1, "warmup should use 1 connection");

    let mut handles = Vec::new();
    for _ in 0..10 {
        let client = client.clone();
        let url = url.clone();
        handles.push(tokio::spawn(async move {
            let resp = client
                .get(&url)
                .unwrap()
                .h2c_prior_knowledge()
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let _ = resp.text().await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(counter.requests(), 11);
    assert_eq!(
        counter.connections(),
        1,
        "H2 concurrent requests must multiplex over 1 connection, \
         got {} connections",
        counter.connections()
    );
}
// H2 parallel downloads should use single connection (curl test_02_04).
#[tokio::test]
async fn h2_parallel_downloads_single_connection() {
    let (addr, counter) = aioduct_test_server::h2::h2_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let url = format!("http://{addr}/");

    let mut handles = Vec::new();
    for _ in 0..10 {
        let client = client.clone();
        let url = url.clone();
        handles.push(tokio::spawn(async move {
            let resp = client
                .get(&url)
                .unwrap()
                .h2c_prior_knowledge()
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let _ = resp.text().await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(counter.requests(), 10);
    assert_eq!(
        counter.connections(),
        1,
        "BUG: H2 parallel downloads should use 1 connection (multiplexing), \
         but opened {}",
        counter.connections()
    );
}
// H2 GOAWAY after N requests should force a new connection.
#[tokio::test]
async fn h2_goaway_after_n_forces_new_connection() {
    let (addr, counter) = aioduct_test_server::h2::h2_goaway_after(1).await;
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
    let _ = resp.text().await.unwrap();

    tokio::time::sleep(Duration::from_millis(100)).await;

    let resp = client
        .get(&url)
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.text().await.unwrap();

    assert_eq!(counter.requests(), 2);
    assert!(
        counter.connections() >= 2,
        "After GOAWAY + 100ms sleep, second request should use a new connection, \
         got only {} connection(s)",
        counter.connections()
    );
}
// 200 sequential H2 requests should reuse a single connection.
#[tokio::test]
async fn h2_sequential_200_requests_reuse_one_connection() {
    let (addr, counter) = aioduct_test_server::h2::h2_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let url = format!("http://{addr}/");

    for i in 0..200 {
        let resp = client
            .get(&url)
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "request {i} failed");
        let _ = resp.text().await.unwrap();
    }

    assert_eq!(counter.requests(), 200);
    assert_eq!(
        counter.connections(),
        1,
        "200 sequential H2 requests should reuse 1 connection, got {}",
        counter.connections()
    );
}

#[tokio::test]
async fn reset_before_first_h2_response_removes_the_published_sender() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let (_request, mut response) = connection
            .accept()
            .await
            .expect("H2 connection ended before the first request")
            .expect("first H2 request was invalid");
        response.send_reset(h2::Reason::CANCEL);
        tokio::pin!(shutdown_rx);
        tokio::select! {
            _ = &mut shutdown_rx => {}
            _ = connection.accept() => {}
        }
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let error = client
        .get(&format!("http://{addr}/reset"))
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
    tokio::time::timeout(Duration::from_secs(2), async {
        while !client.pool_stats().hosts.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the closed H2 sender stayed indexed without a subsequent checkout");
    let _ = shutdown_tx.send(());
    server.await.unwrap();
}

#[tokio::test]
async fn no_connection_reuse_prevents_pool_checkin_h2() {
    let (addr, counter) = aioduct_test_server::h2::h2_server_with(|_req| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("h2 no reuse"))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .no_connection_reuse()
        .build()
        .unwrap();

    for i in 0..3 {
        let resp = client
            .get(&format!("http://{addr}/req{i}"))
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        let _ = resp.text().await.unwrap();
    }

    assert_eq!(
        counter.connections(),
        3,
        "no_connection_reuse should open new connection each time, got {}",
        counter.connections()
    );
}
