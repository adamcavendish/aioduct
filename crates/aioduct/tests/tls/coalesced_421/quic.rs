use std::io;

use super::{
    A, Arc, B, Bytes, Duration, HttpEngine, HttpEngineBuilder, Peer, SendMode, StatusCode,
    TcpConnector, TokioRuntime, Trace, Version, assert_alias_occupancy, cancel_after_submission,
    get, h2_peer, one_shot, pause_b_dns_after, recovery, refund_while_signing, reply, retry, tls,
    verify_tls_policy, zero_wait_alias,
};
#[cfg(feature = "compio")]
use aioduct::RuntimeCompletion as _;
use bytes::Buf;

const MAPPED: &str = "[::ffff:127.0.0.1]";
const EXPANDED: &str = "[0:0:0:0:0:FFFF:7f00:0001]";

async fn peer(nonempty: bool) -> Peer {
    peer_with_bidi_credit(nonempty, None).await
}

async fn peer_with_bidi_credit(nonempty: bool, bidi: Option<u32>) -> Peer {
    peer_with_flow_control(nonempty, bidi, None).await
}

async fn peer_with_flow_control(
    nonempty: bool,
    bidi: Option<u32>,
    partial: Option<Arc<tokio::sync::Notify>>,
) -> Peer {
    let (config, root) = tls(b"h3");
    let mut server = aioduct_test_server::h3::ServerConfig::with_crypto(Arc::new(
        aioduct_test_server::h3::QuicServerConfig::try_from(config).unwrap(),
    ));
    if bidi.is_some() || partial.is_some() {
        let mut transport = aioduct_test_server::h3::TransportConfig::default();
        if let Some(bidi) = bidi {
            transport.max_concurrent_bidi_streams(bidi.into());
        }
        if partial.is_some() {
            transport.stream_receive_window(4096u32.into());
        }
        server.transport_config(Arc::new(transport));
    }
    let endpoint =
        aioduct_test_server::h3::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let trace = Trace::default();
    let seen = trace.clone();
    let (release, released) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        for id in 1..=usize::MAX {
            let Some(incoming) = endpoint.accept().await else {
                break;
            };
            let seen = seen.clone();
            let released = released.clone();
            let partial = partial.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let sni = conn
                    .handshake_data()
                    .unwrap()
                    .downcast::<aioduct_test_server::h3::HandshakeData>()
                    .unwrap()
                    .server_name
                    .unwrap_or_default();
                if bidi.is_some() && sni == A {
                    conn.set_max_concurrent_bi_streams(8u32.into());
                }
                let Ok(mut h3) = aioduct_test_server::h3::ServerConnection::new(conn).await else {
                    return;
                };
                while let Ok(Some(request)) = h3.accept().await {
                    if sni == B
                        && let Some(partial) = &partial
                    {
                        // QUIC has received stream data. Keeping the resolver
                        // unread leaves the HEADERS blocked at the stream window.
                        partial.notify_one();
                        let mut released = released.clone();
                        let _ = released.wait_for(|open| *open).await;
                        return;
                    }
                    let (head, mut stream) = request.resolve_request().await.unwrap();
                    let mut body = Vec::new();
                    while let Some(mut data) = stream.recv_data().await.unwrap() {
                        body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
                    }
                    let response = reply(&seen, id, &sni, head.uri(), Bytes::from(body), nonempty);
                    if head.uri().path() == "/pending-headers"
                        && response.status() == StatusCode::OK
                    {
                        let mut released = released.clone();
                        let _ = released.wait_for(|open| *open).await;
                        return;
                    }
                    let (parts, body) = response.into_parts();
                    stream
                        .send_response(http::Response::from_parts(parts, ()))
                        .await
                        .unwrap();
                    if !body.is_empty() {
                        stream.send_data(body).await.unwrap();
                    }
                    if head.uri().path() == "/hold" {
                        let mut released = released.clone();
                        tokio::spawn(async move {
                            let _ = released.wait_for(|open| *open).await;
                            let _ = stream.finish().await;
                        });
                        continue;
                    }
                    stream.finish().await.unwrap();
                }
            });
        }
    });
    Peer {
        version: Version::HTTP_3,
        addr,
        root,
        trace,
        release,
        task,
    }
}

#[tokio::test]
async fn h3_zero_wait_alias_dns() {
    zero_wait_alias::<TokioRuntime, TcpConnector, SendMode>(&peer(false).await).await;
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_h3_zero_wait_alias_dns() {
    let peer = peer(false).await;
    super::run_compio_off_tokio(move || {
        aioduct::runtime::CompioRuntime::block_on(zero_wait_alias::<
            aioduct::runtime::CompioRuntime,
            aioduct::runtime::compio_rt::TcpConnector,
            aioduct::LocalMode,
        >(&peer))
        .unwrap();
    })
    .await;
}

#[tokio::test]
async fn new_h3_connection_hands_spare_stream_to_queued_alias() {
    let peer = peer(false).await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    get(&peer, &client, B, "/warm").await;
    let held = client
        .get(&peer.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let mut queued = Box::pin(client.get(&peer.url(B, "/queued")).unwrap().send());
    assert!(futures_util::poll!(&mut queued).is_pending());
    assert_eq!(get(&peer, &client, A, "/warm").await, StatusCode::OK);
    assert_eq!(
        queued.await.unwrap().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    let wire = peer.requests();
    assert_eq!(wire.len(), 4, "{wire:?}");
    assert_eq!(wire[0].connection, wire[1].connection);
    assert_ne!(wire[1].connection, wire[2].connection);
    assert_eq!(wire[2].connection, wire[3].connection);
    drop(held);
}

#[tokio::test]
async fn publication_wakes_dns_and_an_exact_h3_request_can_take_the_last_slot() {
    let peer = peer(false).await;
    let (resolver, mut starts, dns) = pause_b_dns_after(peer.addr, 1);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .resolver(resolver)
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_max_waiters(1)
        .pool_connection_wait_timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    get(&peer, &client, B, "/warm").await;
    let held_b = client
        .get(&peer.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let (enrolled, waiting) = tokio::sync::oneshot::channel();
    let queued = {
        let client = client.clone();
        let url = peer.url(B, "/older");
        tokio::spawn(async move {
            let mut req = Box::pin(client.get(&url).unwrap().send());
            assert!(futures_util::poll!(&mut req).is_pending());
            enrolled.send(()).unwrap();
            req.await
        })
    };
    waiting.await.unwrap();
    assert_eq!(*starts.borrow(), 1);
    let held_a = client
        .get(&peer.url(A, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    // Only publication can wake the parked task before its deadline.
    tokio::time::timeout(Duration::from_secs(2), starts.wait_for(|n| *n == 2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(get(&peer, &client, A, "/last").await, StatusCode::OK);
    dns.send(true).unwrap();
    let error = queued.await.unwrap().unwrap_err();
    assert!(matches!(
        error.inner().unwrap_or(&error),
        aioduct::AioductError::PoolWaitTimeout
    ));
    let wire = peer.requests();
    assert_eq!(
        wire.iter().map(|r| &*r.host).collect::<Vec<_>>(),
        [B, B, A, A]
    );
    assert_ne!(wire[0].connection, wire[2].connection);
    assert_eq!(wire[2].connection, wire[3].connection);
    drop((held_a, held_b));
}

#[tokio::test]
async fn cancelling_an_unopened_h3_alias_hands_its_only_credit_to_the_next_ticket() {
    let peer = peer(false).await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    get(&peer, &client, B, "/warm").await;
    let held = client
        .get(&peer.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let mut cancelled = Box::pin(client.get(&peer.url(B, "/cancelled")).unwrap().send());
    let mut next = Box::pin(client.get(&peer.url(B, "/next")).unwrap().send());
    assert!(futures_util::poll!(&mut cancelled).is_pending());
    assert!(futures_util::poll!(&mut next).is_pending());
    let owner = client
        .get(&peer.url(A, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    // Resolve and reserve for the older ticket, then poll the next one while
    // A has one live exchange and one unclaimed QUIC slot.
    assert!(futures_util::poll!(&mut cancelled).is_pending());
    assert!(futures_util::poll!(&mut next).is_pending());
    drop(cancelled);
    assert_eq!(
        next.await.unwrap().status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    let wire = peer.requests();
    assert_eq!(wire.len(), 4, "{wire:?}");
    assert_eq!(wire[2].connection, wire[3].connection);
    assert_ne!(wire[1].connection, wire[2].connection);
    drop((owner, held));
}

#[tokio::test]
async fn queued_h3_alias_requires_the_same_advertised_service() {
    let peer = peer(false).await;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let lookups = Arc::new(AtomicUsize::new(0));
    let observed = lookups.clone();
    let addr = peer.addr;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .resolver(move |request: aioduct::ResolveRequest| {
            if request.host == "edge-b.pool.test" {
                lookups.fetch_add(1, Ordering::Relaxed);
            }
            async move { Ok(vec![addr]) }
        })
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    get(&peer, &client, A, "/advertise/edge-a.pool.test").await;
    get(&peer, &client, B, "/advertise/edge-b.pool.test").await;
    peer.requests();
    get(&peer, &client, B, "/warm").await;
    let held = client
        .get(&peer.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let mut queued = Box::pin(client.get(&peer.url(B, "/next")).unwrap().send());
    assert!(futures_util::poll!(&mut queued).is_pending());
    assert_eq!(observed.load(Ordering::Relaxed), 1);
    get(&peer, &client, A, "/warm").await;
    assert!(futures_util::poll!(&mut queued).is_pending());
    assert_eq!(observed.load(Ordering::Relaxed), 1);
    peer.release.send(true).unwrap();
    held.bytes().await.unwrap();
    assert_eq!(queued.await.unwrap().status(), StatusCode::OK);
    let wire = peer.requests();
    assert_eq!(wire.len(), 4, "{wire:?}");
    assert_eq!(wire[0].connection, wire[1].connection);
    // B's full old connection retires. A's other service at the same UDP
    // address remains ineligible, so the waiter uses a third connection.
    assert_ne!(wire[3].connection, wire[0].connection);
    assert_ne!(wire[3].connection, wire[2].connection);
}

#[tokio::test]
async fn h3_alias_exchange_counts_on_the_physical_owner() {
    for limit in [0, 1] {
        assert_alias_occupancy(&peer(false).await, "/hold", limit).await;
    }
}

#[tokio::test]
async fn shared_and_exclusive_h3_recover_on_a_different_connection() {
    for capped in [false, true] {
        recovery::<TokioRuntime, TcpConnector, SendMode>(&peer(false).await, capped).await;
    }
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_shared_and_exclusive_h3_recover_on_a_different_connection() {
    for capped in [false, true] {
        let peer = peer(false).await;
        super::run_compio_off_tokio(move || {
            aioduct::runtime::CompioRuntime::block_on(recovery::<
                aioduct::runtime::CompioRuntime,
                aioduct::runtime::compio_rt::TcpConnector,
                aioduct::LocalMode,
            >(&peer, capped))
            .unwrap();
        })
        .await;
    }
}

#[tokio::test]
async fn cancelling_a_421_retry_before_quic_grants_stream_credit_refunds_the_token() {
    // A can accept the original alias. The replacement B handshake succeeds
    // but advertises no bidirectional streams.
    let peer = peer_with_bidi_credit(false, Some(0)).await;
    let budget = aioduct::RetryBudget::new(1, 0);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry().budget(budget.clone()))
        .build()
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    let mut request = Box::pin(client.get(&peer.url(B, "/retry")).unwrap().send());
    let replacement = format!("{B}:{}", peer.addr.port());
    tokio::select! {
        result = &mut request => panic!("replacement dispatched without stream credit: {result:?}"),
        () = async {
            while !client.pool_stats().hosts.iter().any(|h| h.authority == replacement && h.in_flight_requests == 1) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        } => {}
    }
    assert_eq!(budget.available(), 0);
    drop(request);
    assert_eq!(budget.available(), 1);
    let wire = peer.requests();
    assert_eq!(wire.len(), 2, "{wire:?}");
    assert_eq!(wire[1].status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(wire[0].connection, wire[1].connection);
}

#[tokio::test]
async fn cancelling_a_partial_h3_headers_write_spends_the_421_token() {
    let partial = Arc::new(tokio::sync::Notify::new());
    let peer = peer_with_flow_control(false, None, Some(partial.clone())).await;
    let budget = aioduct::RetryBudget::new(1, 0);
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .retry(retry().budget(budget.clone()))
        .build()
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    let mut send = Box::pin(
        client
            .get(&peer.url(B, "/retry"))
            .unwrap()
            .header_str("x-large", &"q".repeat(32768))
            .unwrap()
            .send(),
    );
    tokio::select! {
        result = &mut send => panic!("replacement completed with partial HEADERS: {result:?}"),
        () = partial.notified() => {}
    }
    drop(send);
    assert_eq!(budget.available(), 0);
    let requests = peer.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(requests[1].status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(requests[0].connection, requests[1].connection);
}

#[tokio::test]
async fn cancelling_a_submitted_h3_421_retry_spends_the_token() {
    cancel_after_submission(peer(false).await).await;
}

#[tokio::test]
async fn h3_refunds_an_unsent_421_retry_during_signing() {
    for cancel in [false, true] {
        refund_while_signing(peer(false).await, cancel).await;
    }
}

#[tokio::test]
async fn one_shot_h3_returns_421_and_excludes_the_alias() {
    one_shot(&peer(true).await).await;
}

fn alt_svc_client(tcp: &Peer, quic: &Peer) -> HttpEngineBuilder<TokioRuntime, TcpConnector> {
    let tcp_addr = tcp.addr;
    let quic_addr = quic.addr;
    HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::with_extra_roots(&[
            tcp.root.clone(),
            quic.root.clone(),
        ]))
        .resolver(move |request: aioduct::ResolveRequest| {
            let addr = match request.host.as_str() {
                "edge.pool.test" => {
                    assert!(request.port == 443 || request.port == tcp_addr.port());
                    quic_addr
                }
                A | B => tcp_addr,
                other => panic!("unexpected host {other}"),
            };
            async move { Ok(vec![addr]) }
        })
        .http3(aioduct::Http3Mode::AltSvc)
        .timeout(Duration::from_secs(5))
}

#[tokio::test]
async fn tokio_coalesced_421_advertisement_is_ignored_for_retry_and_next_get() {
    let tcp = h2_peer(false).await;
    let quic = peer(false).await;
    let client = alt_svc_client(&tcp, &quic)
        .retry(retry().max_retries(1))
        .build()
        .unwrap();

    assert_eq!(get(&tcp, &client, A, "/warm").await, StatusCode::OK);
    for path in ["/discover-on-421", "/next"] {
        let response = client.get(&tcp.url(B, path)).unwrap().send().await.unwrap();
        assert_eq!(
            (response.status(), response.version()),
            (StatusCode::OK, Version::HTTP_2),
            "{path}"
        );
        response.bytes().await.unwrap();
    }
    assert_eq!(get(&tcp, &client, A, "/again").await, StatusCode::OK);
    let wire = tcp.requests();
    assert_eq!(wire.len(), 5, "{wire:?}");
    assert_eq!(
        (wire[1].host.as_str(), wire[1].status),
        (B, StatusCode::MISDIRECTED_REQUEST)
    );
    assert_eq!(wire[0].connection, wire[1].connection);
    assert_ne!(wire[0].connection, wire[2].connection);
    assert_eq!(wire[2].connection, wire[3].connection);
    assert_eq!(wire[0].connection, wire[4].connection);
    assert!(quic.requests().is_empty());
}

#[tokio::test]
async fn tokio_coalesced_421_removes_only_the_requesting_origins_service() {
    let tcp = h2_peer(false).await;
    let quic = peer(false).await;
    let client = alt_svc_client(&tcp, &quic).build().unwrap();

    // Warm TCP for B and QUIC for A. Both origins advertise the same service.
    for host in [B, A] {
        assert_eq!(
            get(&tcp, &client, host, "/advertise/edge.pool.test").await,
            StatusCode::OK
        );
    }
    for (host, expected) in [
        (A, StatusCode::OK),
        (B, StatusCode::MISDIRECTED_REQUEST),
        (A, StatusCode::OK),
    ] {
        let response = client
            .get(&tcp.url(host, "/on-alt"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(
            (response.version(), response.status()),
            (Version::HTTP_3, expected)
        );
        response.bytes().await.unwrap();
    }
    assert_eq!(get(&tcp, &client, B, "/next").await, StatusCode::OK);
    let wire = quic.requests();
    assert_eq!(wire.len(), 3, "{wire:?}");
    assert_eq!(wire[0].connection, wire[1].connection);
    assert_eq!(wire[0].connection, wire[2].connection);
}

#[tokio::test]
async fn only_identical_alternative_services_share_an_alias() {
    let peer = peer(false).await;
    for (first, second, same) in [
        ("edge1.pool.test", "edge2.pool.test", false),
        ("edge1.pool.test", "edge1.pool.test", true),
        (MAPPED, EXPANDED, true),
        (MAPPED, "127.0.0.1", false),
    ] {
        let client = peer
            .builder::<TokioRuntime, TcpConnector>()
            .build()
            .unwrap();
        get(&peer, &client, A, &format!("/advertise/{first}")).await;
        get(&peer, &client, B, &format!("/advertise/{second}")).await;
        peer.requests();
        assert_eq!(get(&peer, &client, A, "/on-alt").await, StatusCode::OK);
        let expected = if same {
            StatusCode::MISDIRECTED_REQUEST
        } else {
            StatusCode::OK
        };
        assert_eq!(get(&peer, &client, B, "/on-alt").await, expected);
        let wire = peer.requests();
        assert_eq!(wire.len(), 2);
        assert_eq!(wire[0].connection == wire[1].connection, same, "{wire:?}");
    }
}

#[tokio::test]
async fn equivalent_ipv6_spellings_reuse_one_h3_connection() {
    let peer = peer(false).await;
    for cap in [0, 1] {
        let client = peer
            .builder::<TokioRuntime, TcpConnector>()
            .pool_max_connections_per_key(cap)
            .build()
            .unwrap();
        for host in [EXPANDED, MAPPED] {
            assert_eq!(get(&peer, &client, host, "/warm").await, StatusCode::OK);
        }
        let wire = peer.requests();
        assert_eq!(wire.len(), 2);
        assert_eq!(wire[0].connection, wire[1].connection, "{wire:?}");
        assert_eq!((&*wire[0].host, &*wire[1].host), (EXPANDED, MAPPED));
        let stats = client.pool_stats();
        assert_eq!(
            (
                stats.connections,
                stats.checkout_hits,
                stats.checkout_coalesced_hits
            ),
            (1, 1, 0)
        );
    }
}

#[tokio::test]
async fn equivalent_ipv6_spellings_share_the_h3_physical_limit() {
    for wait in [Duration::ZERO, Duration::from_secs(2)] {
        let peer = peer(false).await;
        let client = peer
            .builder::<TokioRuntime, TcpConnector>()
            .pool_max_connections_per_key(1)
            .pool_max_in_flight_requests_per_connection(1)
            .pool_connection_wait_timeout(wait)
            .build()
            .unwrap();
        let held = client
            .get(&peer.url(MAPPED, "/hold"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(held.status(), StatusCode::OK);
        let mut next = Box::pin(client.get(&peer.url(EXPANDED, "/next")).unwrap().send());
        if wait.is_zero() {
            let result = next.await;
            let wire = peer.requests();
            let stats = client.pool_stats();
            assert_eq!(
                (wire.len(), stats.connections, stats.waiters),
                (1, 1, 0),
                "{wire:?}"
            );
            let error = result.unwrap_err();
            assert_eq!(
                (error.pool_limit_kind(), error.pool_limit_value()),
                (Some(aioduct::PoolLimitKind::MaxConnectionsPerKey), Some(1))
            );
        } else {
            assert!(futures_util::poll!(&mut next).is_pending());
            let stats = client.pool_stats();
            assert_eq!((stats.connections, stats.waiters), (1, 1));
            peer.release.send(true).unwrap();
            held.bytes().await.unwrap();
            assert_eq!(next.await.unwrap().status(), StatusCode::OK);
            let wire = peer.requests();
            assert_eq!(wire.len(), 2);
            assert_ne!(wire[0].connection, wire[1].connection);
        }
    }
}

#[tokio::test]
async fn h3_checks_the_target_certificate_and_verifier() {
    verify_tls_policy(&peer(false).await).await;
}

#[tokio::test]
async fn mapped_ip_san_uses_the_connected_udp_endpoint() {
    let peer = peer(false).await;
    let client = peer
        .builder::<TokioRuntime, TcpConnector>()
        .build()
        .unwrap();
    get(&peer, &client, A, "/warm").await;
    assert_eq!(
        get(&peer, &client, "[::ffff:127.0.0.1]", "/mapped").await,
        StatusCode::MISDIRECTED_REQUEST
    );
    let wire = peer.requests();
    assert_eq!(wire.len(), 2);
    assert_eq!(wire[0].connection, wire[1].connection);
}

#[tokio::test]
async fn failed_alias_dns_falls_back_to_the_tcp_origin_with_one_service_lookup() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tcp = h2_peer(false).await;
    let quic = peer(false).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let tcp_addr = tcp.addr;
    let quic_addr = quic.addr;
    let tls =
        aioduct::tls::RustlsConnector::with_extra_roots(&[tcp.root.clone(), quic.root.clone()]);
    let client = tcp
        .builder::<TokioRuntime, TcpConnector>()
        .tls(tls)
        .http3(aioduct::Http3Mode::AltSvc)
        .resolver(move |request: aioduct::ResolveRequest| {
            let result = if request.host != "edge.pool.test" {
                Ok(vec![tcp_addr])
            } else if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(vec![quic_addr])
            } else {
                Err(io::Error::from(io::ErrorKind::NotFound).into())
            };
            async move { result }
        })
        .build()
        .unwrap();
    for origin in [A, B] {
        assert_eq!(
            get(&tcp, &client, origin, "/advertise/edge.pool.test").await,
            StatusCode::OK
        );
    }
    let response = client
        .get(&tcp.url(A, "/quic"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.version(), Version::HTTP_3);
    response.bytes().await.unwrap();
    assert_eq!(get(&tcp, &client, B, "/fallback").await, StatusCode::OK);
    assert_eq!(quic.requests().len(), 1);
    let wire = tcp.requests();
    assert_eq!(wire.len(), 3);
    assert_eq!(wire[0].connection, wire[1].connection);
    assert_ne!(wire[1].connection, wire[2].connection);
    assert_eq!(observed.load(Ordering::Relaxed), 2);
}

#[derive(Clone, Copy, PartialEq)]
enum QueuedServiceDns {
    Fails,
    ReplacedThenFails,
    ReplacedWhilePending,
}

async fn queued_service_dns(alias_published_first: bool, dns: QueuedServiceDns) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tcp = h2_peer(false).await;
    let quic = peer(false).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let (fail, gate) = tokio::sync::watch::channel(false);
    let (tcp_addr, quic_addr) = (tcp.addr, quic.addr);
    let client = tcp
        .builder::<TokioRuntime, TcpConnector>()
        .tls(aioduct::tls::RustlsConnector::with_extra_roots(&[
            tcp.root.clone(),
            quic.root.clone(),
        ]))
        .http3(aioduct::Http3Mode::AltSvc)
        .resolver(move |request: aioduct::ResolveRequest| {
            let service = request.host == "edge.pool.test";
            let alternate = service || request.host == "new.pool.test";
            let delayed_error = service && calls.fetch_add(1, Ordering::Relaxed) == 2;
            let mut gate = gate.clone();
            async move {
                if delayed_error {
                    gate.wait_for(|open| *open).await.unwrap();
                    return Err(io::Error::from(io::ErrorKind::NotFound).into());
                }
                Ok(vec![if alternate { quic_addr } else { tcp_addr }])
            }
        })
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    for host in [B, A] {
        assert_eq!(
            get(&tcp, &client, host, "/advertise/edge.pool.test").await,
            StatusCode::OK
        );
    }
    let held_b = client
        .get(&tcp.url(B, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(held_b.version(), Version::HTTP_3);
    let mut b = Box::pin(client.get(&tcp.url(B, "/fallback")).unwrap().send());
    if !alias_published_first {
        assert!(futures_util::poll!(&mut b).is_pending());
        assert_eq!(client.pool_stats().waiters, 1);
        assert_eq!(observed.load(Ordering::Relaxed), 1);
    }
    let held_a = client
        .get(&tcp.url(A, "/hold"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(held_a.version(), Version::HTTP_3);
    assert!(futures_util::poll!(&mut b).is_pending());
    assert_eq!(observed.load(Ordering::Relaxed), 3);
    if dns != QueuedServiceDns::Fails {
        // A separate QUIC connection publishes B's replacement while the
        // queued transfer is resolving a possible alias on the old service.
        let update = client
            .get(&tcp.url(B, "/advertise/new.pool.test"))
            .unwrap()
            .version(Version::HTTP_3)
            .force_addr(quic_addr)
            .send()
            .await
            .unwrap();
        assert_eq!(update.version(), Version::HTTP_3);
        update.bytes().await.unwrap();
    }
    if dns != QueuedServiceDns::ReplacedWhilePending {
        fail.send(true).unwrap();
    }
    if dns != QueuedServiceDns::Fails {
        assert!(futures_util::poll!(&mut b).is_pending());
        assert_eq!(client.pool_stats().waiters, 1);
        quic.release.send(true).unwrap();
        held_b.bytes().await.unwrap();
        let response = b.await.unwrap();
        assert_eq!(
            (response.status(), response.version()),
            (StatusCode::OK, Version::HTTP_3)
        );
        response.bytes().await.unwrap();
        assert_eq!(client.pool_stats().waiters, 0);
        assert_eq!(quic.requests().len(), 4);
        assert_eq!(tcp.requests().len(), 2);
        assert_eq!(observed.load(Ordering::Relaxed), 3);
        return;
    }
    let response = b.await.unwrap();
    assert_eq!(
        (response.status(), response.version()),
        (StatusCode::OK, Version::HTTP_2)
    );
    assert_eq!(client.pool_stats().waiters, 0);
    assert_eq!(quic.requests().len(), 2);
    assert_eq!(tcp.requests().len(), 3);
    assert_eq!(observed.load(Ordering::Relaxed), 3);
    drop((held_a, held_b));
}

#[tokio::test]
async fn slow_service_dns_failure_leaves_a_full_h3_queue_for_tcp_fallback() {
    queued_service_dns(true, QueuedServiceDns::Fails).await;
}

#[tokio::test]
async fn service_dns_failure_after_h3_alias_publication_falls_back_to_tcp() {
    queued_service_dns(false, QueuedServiceDns::Fails).await;
}

#[tokio::test]
async fn replaced_service_dns_keeps_the_fifo_until_dial_admission() {
    for dns in [
        QueuedServiceDns::ReplacedThenFails,
        QueuedServiceDns::ReplacedWhilePending,
    ] {
        queued_service_dns(true, dns).await;
    }
}

#[tokio::test]
async fn different_udp_destinations_at_the_same_ip_open_separate_connections() {
    let a = peer(false).await;
    let b = peer(false).await;
    let a_addr = a.addr;
    let b_addr = b.addr;
    let tls = aioduct::tls::RustlsConnector::with_extra_roots(&[a.root.clone(), b.root.clone()]);
    let client = a
        .builder::<TokioRuntime, TcpConnector>()
        .tls(tls)
        .resolver(move |request: aioduct::ResolveRequest| {
            let addr = if request.host == A { a_addr } else { b_addr };
            async move { Ok(vec![addr]) }
        })
        .build()
        .unwrap();
    assert_eq!(get(&a, &client, A, "/warm").await, StatusCode::OK);
    assert_eq!(get(&a, &client, B, "/other-port").await, StatusCode::OK);
    assert_eq!(a.requests().len(), 1);
    assert_eq!(b.requests().len(), 1);
}
