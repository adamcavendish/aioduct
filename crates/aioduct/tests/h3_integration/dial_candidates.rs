use super::{Bytes, Duration, HttpEngine, TcpConnector, TokioRuntime};
use std::net::SocketAddr;
use tokio::net::UdpSocket;

fn client(addrs: &[SocketAddr], limit: usize) -> HttpEngine<TokioRuntime, TcpConnector> {
    HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .local_address("127.0.0.1".parse().unwrap())
        .http3_config(super::loopback_quic_config())
        .resolve_to_addrs("candidates.test", addrs)
        .pool_max_connections_per_key(limit)
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .build()
        .unwrap()
}

async fn slow_first_candidate(limit: usize) {
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let gate = release.clone();
    let (server, _, counter) =
        aioduct_test_server::h3::h3_server_streaming(move |_, mut stream| {
            let gate = gate.clone();
            async move {
                stream.send_response(http::Response::new(())).await.unwrap();
                gate.notified().await;
                stream
                    .send_data(Bytes::from_static(b"winner"))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
            }
        })
        .await;
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = client(
        &[first.local_addr().unwrap(), second.local_addr().unwrap()],
        limit,
    );
    let request = client.get("https://candidates.test/").unwrap();
    let forward = async {
        let mut packet = vec![0; 65536];
        let (len, client_addr) = first.recv_from(&mut packet).await.unwrap();
        let mut sink = [0; 2048];
        if limit == 1 {
            tokio::time::pause();
            let result =
                tokio::time::timeout(Duration::from_millis(500), second.recv(&mut sink)).await;
            tokio::time::resume();
            assert!(
                result.is_err(),
                "a second QUIC candidate started while the only slot was occupied"
            );
        } else {
            // Keep A's handshake pending until B actually starts.
            tokio::time::pause();
            tokio::time::advance(Duration::from_millis(260)).await;
            tokio::time::resume();
            let (_, second_client) = second.recv_from(&mut sink).await.unwrap();
            let stats = client.pool_stats();
            assert_eq!((stats.connections, stats.in_flight_requests), (2, 0));
            assert_eq!(stats.hosts.len(), 1);
            assert_eq!(stats.hosts[0].connections, 2);
            if limit == 0 {
                assert_eq!(client_addr, second_client);
            } else {
                assert_ne!(client_addr.port(), second_client.port());
            }
        }
        first.send_to(&packet[..len], server).await.unwrap();
        loop {
            let (len, from) = first.recv_from(&mut packet).await.unwrap();
            let to = if from == server { client_addr } else { server };
            first.send_to(&packet[..len], to).await.unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            () = forward => unreachable!(),
            () = async {
                let response = request.send().await.unwrap();
                assert_eq!(response.status(), http::StatusCode::OK);
                assert_eq!(response.version(), http::Version::HTTP_3);
                while client.pool_stats().connections > 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let stats = client.pool_stats();
                assert_eq!((stats.connections, stats.in_flight_requests), (1, 1));
                assert_eq!(stats.hosts[0].authority, "candidates.test:443");
                release.notify_one();
                assert_eq!(response.bytes().await.unwrap(), b"winner"[..]);
            } => {}
        }
    })
    .await
    .expect("the first candidate should complete its handshake");
    assert_eq!(counter.requests(), 1);
}

#[tokio::test]
async fn single_slot_keeps_slow_first_candidate() {
    slow_first_candidate(1).await;
}

#[tokio::test]
async fn two_slots_keep_both_handshakes_on_distinct_sockets() {
    slow_first_candidate(2).await;
}

#[tokio::test]
async fn single_slot_tries_next_address_after_immediate_rejection() {
    let (server, _, counter) = aioduct_test_server::h3::h3_server().await;
    // Quinn rejects a zero destination port before creating a connection.
    let client = client(&[SocketAddr::new(server.ip(), 0), server], 1);
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        client.get("https://candidates.test/").unwrap().send(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.version(), http::Version::HTTP_3);
    assert_eq!(counter.requests(), 1);
}

#[tokio::test]
async fn shared_endpoint_releases_a_synchronously_rejected_candidate() {
    let addr = "127.0.0.1:0".parse().unwrap();
    let client = client(&[addr], 0);
    let error = client
        .get("https://candidates.test/")
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.http_protocol(),
            Some(aioduct::HttpProtocolError::QuicConnect {
                kind: aioduct::QuicConnectErrorKind::InvalidRemoteAddress,
                message,
            }) if message.contains(&addr.to_string())
        ),
        "{error:?}"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.pool_stats().connections != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(client.pool_stats().hosts.is_empty());
}

#[tokio::test]
async fn uncapped_first_candidate_can_win_after_second_starts() {
    slow_first_candidate(0).await;
}

#[tokio::test]
async fn uncapped_second_candidate_can_win() {
    let (server, _, counter) = aioduct_test_server::h3::h3_server().await;
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = client(&[first.local_addr().unwrap(), server], 0);
    let mut request = Box::pin(client.get("https://candidates.test/").unwrap().send());
    // Both DNS overrides are ready. Only the first address has started.
    assert!(futures_util::poll!(&mut request).is_pending());
    let stats = client.pool_stats();
    assert_eq!((stats.connections, stats.in_flight_requests), (1, 0));
    let mut packet = [0; 2048];
    tokio::select! {
        size = first.recv(&mut packet) => assert!(size.unwrap() > 0),
        result = &mut request => panic!("expected first candidate packet before completion: {result:?}"),
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(260)).await;
    tokio::time::resume();
    let response = tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.version(), http::Version::HTTP_3);
    assert_eq!(counter.requests(), 1);
}
