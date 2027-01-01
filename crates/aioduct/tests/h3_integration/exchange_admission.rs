use std::sync::Arc;
use std::time::Duration;

use aioduct::{SseEvent, TokioClient};
use aioduct_test_server::h3::h3_server_streaming;
use bytes::Bytes;
use futures_util::StreamExt as _;
use tokio::sync::Notify;

struct HeldQuicRequest {
    client: TokioClient,
    server: std::net::SocketAddr,
    count: aioduct_test_server::ConnectionCounter,
    peer: aioduct_test_server::h3::Connection,
    release: Arc<Notify>,
    held: aioduct::Response,
}

async fn hold_only_quic_stream(max_waiters: usize) -> HeldQuicRequest {
    use aioduct_test_server::h3::h3_server_streaming_with_transport;

    let finish = Arc::new(Notify::new());
    let release = finish.clone();
    let (peer_tx, mut peer_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut transport = aioduct_test_server::h3::TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    transport.max_concurrent_bidi_streams(1u32.into());
    let (server, _, count) = h3_server_streaming_with_transport(
        Arc::new(transport),
        move |request, mut stream, peer| {
            let finish = finish.clone();
            let peer_tx = peer_tx.clone();
            async move {
                let response = http::Response::builder()
                    .header("x-test-stream-id", stream.id().into_inner())
                    .body(())
                    .unwrap();
                stream.send_response(response).await.unwrap();
                if request.uri().path() == "/held" {
                    peer_tx.send(peer).unwrap();
                    finish.notified().await;
                }
                stream
                    .send_data(Bytes::copy_from_slice(request.uri().path().as_bytes()))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
            }
        },
    )
    .await;
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_max_waiters(max_waiters)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let held = client
        .get(&format!("https://{server}/held"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(held.headers()["x-test-stream-id"], "0");
    let peer = peer_rx.recv().await.unwrap();
    HeldQuicRequest {
        client,
        server,
        count,
        peer,
        release,
        held,
    }
}

#[tokio::test]
async fn cancelling_before_quic_allocates_a_stream_hands_the_slot_to_the_waiter() {
    use aioduct::PoolLimitKind;

    let HeldQuicRequest {
        client,
        server,
        count,
        peer,
        release,
        held,
    } = hold_only_quic_stream(1).await;
    let get = |path| {
        client
            .get(&format!("https://{server}/{path}"))
            .unwrap()
            .send()
    };
    let stats = client.pool_stats();
    assert_eq!(
        (
            stats.connections,
            stats.reusable_connections,
            stats.in_flight_requests
        ),
        (1, 1, 1)
    );
    let mut opening = Box::pin(get("opening"));
    assert!(futures_util::poll!(&mut opening).is_pending());
    let mut waiter = Box::pin(get("waiter"));
    assert!(futures_util::poll!(&mut waiter).is_pending());
    let full = get("overflow").await.unwrap_err();
    assert_eq!(full.pool_limit_kind().unwrap(), PoolLimitKind::MaxWaiters);
    assert_eq!(count.requests(), 1);
    let stats = client.pool_stats();
    assert_eq!(
        (
            stats.connections,
            stats.reusable_connections,
            stats.in_flight_requests,
            stats.waiters
        ),
        (1, 0, 2, 1)
    );

    // Peer credit alone cannot bypass our two local reservations.
    peer.set_max_concurrent_bi_streams(2u32.into());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut waiter)
            .await
            .is_err()
    );
    drop(opening);
    let next = waiter.await.unwrap();
    assert_eq!(next.version(), http::Version::HTTP_3);
    assert_eq!(next.status(), http::StatusCode::OK);
    assert_eq!(next.bytes().await.unwrap(), "/waiter");
    release.notify_one();
    assert_eq!(held.bytes().await.unwrap(), "/held");
    assert_eq!((count.connections(), count.requests()), (1, 2));
}

#[tokio::test]
async fn request_timeout_before_max_streams_hands_the_slot_to_the_oldest_waiter() {
    let HeldQuicRequest {
        client,
        server,
        count,
        peer,
        release,
        held,
    } = hold_only_quic_stream(2).await;
    let grant_frames = peer.stats().frame_tx.max_streams_bidi;
    let get = |path| client.get(&format!("https://{server}/{path}")).unwrap();
    let mut opening = Box::pin(get("opening").timeout(Duration::from_millis(150)).send());
    assert!(futures_util::poll!(&mut opening).is_pending());

    let wait_for_waiters = async |expected| {
        tokio::time::timeout(Duration::from_secs(2), async {
            while client.pool_stats().waiters != expected {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected {expected} waiters, got {:?}", client.pool_stats()));
    };
    // Give the oldest waiter its own waker. A missing handoff wake must stall it.
    let request_timeout = Duration::from_secs(4);
    let deadline = tokio::time::Instant::now() + request_timeout;
    let oldest = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .get(&format!("https://{server}/oldest"))
                .unwrap()
                .timeout(request_timeout)
                .send()
                .await
        }
    });
    wait_for_waiters(1).await;
    let mut younger = Box::pin(get("younger").send());
    assert!(futures_util::poll!(&mut younger).is_pending());
    let stats = client.pool_stats();
    assert_eq!(
        (stats.connections, stats.in_flight_requests, stats.waiters),
        (1, 2, 2)
    );

    tokio::time::pause();
    let error = opening.await.unwrap_err();
    tokio::time::resume();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::Timeout
        ),
        "{error:?}"
    );
    // Only the oldest waiter is being driven. It must claim the refunded
    // local slot and leave the FIFO while MAX_STREAMS still blocks its request.
    wait_for_waiters(1).await;
    assert!(futures_util::poll!(&mut younger).is_pending());
    let stats = client.pool_stats();
    assert_eq!(
        (stats.connections, stats.in_flight_requests, stats.waiters),
        (1, 2, 1)
    );
    assert!(!oldest.is_finished());
    assert_eq!((count.connections(), count.requests()), (1, 1));
    assert_eq!(peer.stats().frame_tx.max_streams_bidi, grant_frames);

    peer.set_max_concurrent_bi_streams(2u32.into());
    let response = tokio::time::timeout_at(deadline, oldest)
        .await
        .expect("the oldest waiter exceeded its original deadline")
        .unwrap()
        .unwrap();
    assert_eq!(
        (response.version(), response.status()),
        (http::Version::HTTP_3, http::StatusCode::OK)
    );
    assert_eq!(response.headers()["x-test-stream-id"], "4");
    assert_eq!(response.bytes().await.unwrap(), "/oldest");
    assert!(peer.stats().frame_tx.max_streams_bidi > grant_frames);
    assert!(futures_util::poll!(&mut younger).is_pending());
    drop(younger);
    assert_eq!(client.pool_stats().waiters, 0);
    release.notify_one();
    assert_eq!(held.bytes().await.unwrap(), "/held");
    assert_eq!((count.connections(), count.requests()), (1, 2));
}

async fn gated_sse_server() -> (
    std::net::SocketAddr,
    aioduct_test_server::ConnectionCounter,
    Arc<Notify>,
) {
    let finish = Arc::new(Notify::new());
    let release = finish.clone();
    let (server, _, count) = h3_server_streaming(move |request, mut stream| {
        let finish = finish.clone();
        async move {
            if request.uri().path() == "/events" {
                let response = http::Response::builder()
                    .header(http::header::CONTENT_TYPE, "text/event-stream")
                    .body(())
                    .unwrap();
                stream.send_response(response).await.unwrap();
                stream
                    .send_data(Bytes::from_static(b"data: first\n\n"))
                    .await
                    .unwrap();
                finish.notified().await;
                stream
                    .send_data(Bytes::from_static(b"data: last\n\n"))
                    .await
                    .unwrap();
            } else if request.method() == http::Method::POST {
                use bytes::Buf as _;
                let mut body = Vec::new();
                while let Some(mut data) = stream.recv_data().await.unwrap() {
                    body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
                }
                stream.send_response(http::Response::new(())).await.unwrap();
                stream.send_data(Bytes::from(body)).await.unwrap();
            } else {
                stream.send_response(http::Response::new(())).await.unwrap();
            }
            stream.finish().await.unwrap();
        }
    })
    .await;
    (server, count, release)
}

#[tokio::test]
async fn first_h3_request_counts_with_zero_wait_and_with_unlimited_physical_capacity() {
    for physical in [1, 0] {
        let (server, count, release) = gated_sse_server().await;
        let client = TokioClient::builder()
            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
            .http3(aioduct::Http3Mode::Strict)
            .pool_max_connections_per_key(physical)
            .pool_max_in_flight_requests_per_connection(1)
            .build()
            .unwrap();
        let events = client
            .get(&format!("https://{server}/events"))
            .unwrap()
            .send()
            .await
            .unwrap();
        let stats = client.pool_stats();
        assert_eq!((stats.connections, stats.in_flight_requests), (1, 1));
        assert_eq!(stats.hosts.len(), 1);
        let owner = &stats.hosts[0];
        assert_eq!(owner.authority, server.to_string());
        assert_eq!((owner.connections, owner.in_flight_requests), (1, 1));
        let next = client
            .get(&format!("https://{server}/next"))
            .unwrap()
            .send()
            .await;
        if physical == 1 {
            assert_eq!(
                next.unwrap_err().pool_limit_kind().unwrap(),
                aioduct::PoolLimitKind::MaxConnectionsPerKey
            );
            assert_eq!((count.connections(), count.requests()), (1, 1));
        } else {
            assert_eq!(next.unwrap().version(), http::Version::HTTP_3);
            assert_eq!((count.connections(), count.requests()), (2, 2));
        }
        release.notify_one();
        events.bytes().await.unwrap();
    }
}

#[tokio::test]
async fn abandoned_stream_stays_charged_beside_a_live_response() {
    let (done, finish) = tokio::sync::watch::channel(false);
    let (server, _, count) = h3_server_streaming(move |request, mut stream| {
        let mut finish = finish.clone();
        async move {
            stream.send_response(http::Response::new(())).await.unwrap();
            if request.uri().path() != "/next" {
                finish.wait_for(|done| *done).await.unwrap();
            }
            // The abandoned response can already be reset.
            let _ = stream.finish().await;
        }
    })
    .await;
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let get = |path| {
        client
            .get(&format!("https://{server}/{path}"))
            .unwrap()
            .send()
    };
    let live = get("live").await.unwrap();
    drop(get("abandoned").await.unwrap());
    let mut next = Box::pin(get("next"));
    assert!(
        tokio::time::timeout(Duration::from_millis(30), &mut next)
            .await
            .is_err()
    );
    assert_eq!((count.connections(), count.requests()), (1, 2));
    done.send(true).unwrap();
    live.bytes().await.unwrap();
    assert_eq!(next.await.unwrap().status(), http::StatusCode::OK);
    assert_eq!((count.connections(), count.requests()), (2, 3));
}

#[tokio::test]
async fn exhausted_h3_connection_serves_its_waiter_on_a_fresh_connection_after_sse_eof() {
    let (server, count, release) = gated_sse_server().await;
    let wait_timeout = Duration::from_secs(3);
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(wait_timeout)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let response = client
        .get(&format!("https://{server}/events"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.version(), http::Version::HTTP_3);
    let mut events = response.into_sse_stream();
    assert!(
        matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data == "first")
    );
    let mut waiting = std::pin::pin!(
        client
            .get(&format!("https://{server}/next"))
            .unwrap()
            .send()
    );
    let deadline = tokio::time::Instant::now() + wait_timeout;
    if let Ok(result) = tokio::time::timeout(Duration::from_millis(35), &mut waiting).await {
        panic!(
            "B finished while A's SSE was live: {:?}, {} connections, {} requests",
            result.map(|response| (response.version(), response.status())),
            count.connections(),
            count.requests(),
        );
    }
    assert_eq!((count.connections(), count.requests()), (1, 1));
    release.notify_one();
    assert!(
        matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data == "last")
    );
    assert!(events.next().await.is_none());
    let response = tokio::time::timeout_at(deadline, waiting)
        .await
        .expect("B missed its original deadline after A's SSE ended")
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.version(), http::Version::HTTP_3);
    assert_eq!((count.connections(), count.requests()), (2, 2));
}

#[tokio::test]
async fn queued_h3_requests_keep_their_order_across_connection_retirement() {
    let (server, count, release) = gated_sse_server().await;
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let get = |path| {
        client
            .get(&format!("https://{server}/{path}"))
            .unwrap()
            .send()
    };
    let first = get("events").await.unwrap();
    let mut second = std::pin::pin!(get("events"));
    let mut third = std::pin::pin!(get("last"));
    assert!(futures_util::poll!(&mut second).is_pending());
    assert!(futures_util::poll!(&mut third).is_pending());
    release.notify_one();
    first.bytes().await.unwrap();
    // Poll the later waiter first when the old physical slot becomes available.
    let second = tokio::select! {
        biased;
        result = &mut third => panic!("third request passed the second: {result:?}"),
        result = &mut second => result.unwrap(),
    };
    assert!(futures_util::poll!(&mut third).is_pending());
    assert_eq!((count.connections(), count.requests()), (2, 2));
    release.notify_one();
    second.bytes().await.unwrap();
    let last = third.await.unwrap();
    assert_eq!(last.version(), http::Version::HTTP_3);
    assert_eq!(last.status(), http::StatusCode::OK);
    assert_eq!((count.connections(), count.requests()), (3, 3));
}

#[tokio::test]
async fn h3_rotates_at_the_default_or_explicit_exchange_limit() {
    for (configured, limit) in [(None, 1024), (Some(4), 4)] {
        let (addr, _, counter) = aioduct_test_server::h3::h3_server().await;
        let mut builder = TokioClient::builder()
            .timeout(Duration::from_secs(5))
            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
            .http3(aioduct::Http3Mode::Strict)
            .http3_config(super::loopback_quic_config());
        if let Some(max) = configured {
            builder = builder.pool_max_in_flight_requests_per_connection(max);
        }
        let client = builder.build().unwrap();
        let url = format!("https://{addr}/");
        // Warm connection #1 sequentially so concurrent requests reuse it.
        let first = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(first.version(), http::Version::HTTP_3);
        assert_eq!(first.status(), http::StatusCode::OK);
        first.bytes().await.unwrap();
        assert_eq!(counter.connections(), 1, "request 1");
        if limit > 1 {
            let mut rest = futures_util::stream::iter(2..=limit)
                .map(|request| {
                    let client = client.clone();
                    let url = url.clone();
                    async move {
                        let response = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(response.version(), http::Version::HTTP_3);
                        assert_eq!(response.status(), http::StatusCode::OK);
                        response.bytes().await.unwrap();
                        request
                    }
                })
                .buffer_unordered(64);
            while let Some(request) = rest.next().await {
                assert_eq!(counter.connections(), 1, "request {request}");
            }
        }
        let overflow = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(overflow.version(), http::Version::HTTP_3);
        assert_eq!(overflow.status(), http::StatusCode::OK);
        overflow.bytes().await.unwrap();
        assert_eq!(counter.connections(), 2, "request {}", limit + 1);
        assert_eq!(counter.requests(), limit + 1);
    }
}

#[tokio::test]
async fn finite_h3_budget_reuses_remaining_slots_then_retires_without_a_waiter() {
    use aioduct_test_server::h3::h3_server_streaming_with_transport;

    let (send_peer, mut peers) = tokio::sync::mpsc::unbounded_channel();
    let (server, _, count) = h3_server_streaming_with_transport(
        Arc::new(aioduct_test_server::h3::TransportConfig::default()),
        move |_, mut stream, peer| {
            send_peer.send(peer).unwrap();
            async move {
                assert!(stream.recv_data().await.unwrap().is_none());
                stream.send_response(http::Response::new(())).await.unwrap();
                stream.finish().await.unwrap();
            }
        },
    )
    .await;
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let url = format!("https://{server}/");
    for request in 1..=2 {
        let response = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(response.version(), http::Version::HTTP_3);
        response.bytes().await.unwrap();
        assert_eq!(count.connections(), 1);
        if request == 1 {
            let stats = client.pool_stats();
            assert_eq!(
                (
                    stats.connections,
                    stats.reusable_connections,
                    stats.in_flight_requests
                ),
                (1, 1, 1)
            );
        }
    }
    let peer = peers.recv().await.unwrap();
    assert_eq!(peer.stable_id(), peers.recv().await.unwrap().stable_id());
    tokio::time::timeout(Duration::from_secs(3), peer.closed())
        .await
        .expect("a fully used idle connection must retire without another checkout");
    let next = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(next.status(), http::StatusCode::OK);
    next.bytes().await.unwrap();
    assert_eq!((count.connections(), count.requests()), (2, 3));
}

#[tokio::test]
async fn one_shot_post_completes_beside_live_sse_on_the_same_connection() {
    let (server, count, release) = gated_sse_server().await;
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .retry(aioduct::RetryConfig::default().max_retries(0))
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut events = client
        .get(&format!("https://{server}/events"))
        .unwrap()
        .send()
        .await
        .unwrap()
        .into_sse_stream();
    assert!(
        matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data == "first")
    );
    let body =
        aioduct::body::StreamingBody::new(http_body_util::Full::new(Bytes::from_static(b"once")));
    let upload = client
        .post(&format!("https://{server}/upload"))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .unwrap();
    assert_eq!(upload.version(), http::Version::HTTP_3);
    assert_eq!(upload.status(), http::StatusCode::OK);
    assert_eq!(&upload.bytes().await.unwrap()[..], b"once");
    release.notify_one();
    assert!(
        matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data == "last")
    );
    assert!(events.next().await.is_none());
    assert_eq!((count.connections(), count.requests()), (1, 2));
}

#[tokio::test]
async fn forwarded_streaming_post_uses_a_fresh_connection_beside_live_sse() {
    let (server, count, release) = gated_sse_server().await;
    let origin = format!("https://{server}");
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .pool_max_connections_per_key(2)
        .pool_max_in_flight_requests_per_connection(2)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut events = client
        .get(&format!("{origin}/events"))
        .unwrap()
        .send()
        .await
        .unwrap()
        .into_sse_stream();
    assert!(
        matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data == "first")
    );

    let frames = futures_util::stream::iter([b"for".as_slice(), b"ward"].map(|part| {
        Ok::<_, std::convert::Infallible>(http_body::Frame::data(Bytes::from_static(part)))
    }));
    let incoming = http::Request::post("/upload")
        .header(http::header::HOST, "downstream.example")
        .body(http_body_util::StreamBody::new(frames))
        .unwrap();
    let response = client
        .forward(incoming)
        .upstream(origin)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(&response.bytes().await.unwrap()[..], b"forward");
    // Forwarding projects response headers to the downstream version. Count
    // accepted connections at the QUIC peer to check the upstream choice.
    assert_eq!((count.connections(), count.requests()), (2, 2));

    release.notify_one();
    assert!(
        matches!(events.next().await.unwrap().unwrap(), SseEvent::Message(m) if m.data == "last")
    );
    assert!(events.next().await.is_none());
}

#[tokio::test]
async fn response_eof_keeps_a_detached_upload_live_while_a_fresh_dial_waits() {
    use bytes::Buf as _;

    let (received, mut peer_data) = tokio::sync::mpsc::unbounded_channel();
    let (server, _, count) = h3_server_streaming(move |request, mut stream| {
        let received = received.clone();
        async move {
            stream.send_response(http::Response::new(())).await.unwrap();
            stream.finish().await.unwrap();
            if request.uri().path() == "/early" {
                while let Ok(Some(mut data)) = stream.recv_data().await {
                    received.send(data.copy_to_bytes(data.remaining())).unwrap();
                }
            }
        }
    })
    .await;
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let (body, frames) = futures_channel::mpsc::unbounded::<
        Result<http_body::Frame<Bytes>, aioduct::AioductError>,
    >();
    let response = client
        .post(&format!("https://{server}/early"))
        .unwrap()
        .body_stream(aioduct::body::StreamingBody::new(
            http_body_util::StreamBody::new(frames),
        ))
        .send()
        .await
        .unwrap();
    assert!(response.bytes().await.unwrap().is_empty());

    let one_shot =
        aioduct::body::StreamingBody::new(http_body_util::Full::new(Bytes::from_static(b"once")));
    let mut fresh = Box::pin(
        client
            .post(&format!("https://{server}/next"))
            .unwrap()
            .body_stream(one_shot)
            .send(),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), &mut fresh)
            .await
            .is_err()
    );
    assert_eq!((count.connections(), count.requests()), (1, 1));
    let tail = Bytes::from_static(b"after response EOF");
    body.unbounded_send(Ok(http_body::Frame::data(tail.clone())))
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), peer_data.recv())
            .await
            .unwrap(),
        Some(tail)
    );
    drop(body);
    assert_eq!(fresh.await.unwrap().status(), http::StatusCode::OK);
    assert_eq!((count.connections(), count.requests()), (2, 2));
}
