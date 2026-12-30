use std::convert::Infallible;
use std::future::pending;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aioduct_test_server::h3::bind_tcp_and_udp;
use bytes::{Buf as _, Bytes};
use http::Version;
use http::header::ALT_SVC;
use http_body_util::{BodyExt as _, Full};
use tokio::net::{TcpListener, UdpSocket};

use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct::runtime::{ConnectorSend, RuntimePoll, TokioRuntime};
#[cfg(feature = "smol")]
use aioduct::runtime::{SmolRuntime, smol_rt};
use aioduct::tls::RustlsConnector;
use aioduct::{AioductError, HttpEngine, Resolve, ResolvePlan, ResolveRequest};

struct H3AttemptResolver {
    h3_port: u16,
    attempts: Arc<AtomicUsize>,
}

impl Resolve for H3AttemptResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        assert_eq!(request.host, "localhost");
        if request.port == self.h3_port {
            self.attempts.fetch_add(1, Ordering::SeqCst);
        }
        ResolvePlan::ready(Ok(vec![SocketAddr::from(([127, 0, 0, 1], request.port))]))
    }
}

async fn alt_svc_tcp_server(
    h3_port: u16,
    alpn: &[&[u8]],
) -> (
    SocketAddr,
    aioduct_test_server::ConnectionCounter,
    Arc<AtomicUsize>,
) {
    let uploads = Arc::new(AtomicUsize::new(0));
    let server_uploads = uploads.clone();
    let advertisement = format!("h3=\":{h3_port}\"; ma=3600");
    let (addr, _, counter) = aioduct_test_server::tls::tls_server_with(alpn, move |request| {
        let uploads = server_uploads.clone();
        let advertisement = if request.uri().path() == "/fallback-and-clear" {
            "clear".to_owned()
        } else {
            advertisement.clone()
        };
        async move {
            let body = request.into_body().collect().await.unwrap().to_bytes();
            if !body.is_empty() {
                assert_eq!(body, Bytes::from_static(b"one-shot upload"));
                uploads.fetch_add(1, Ordering::SeqCst);
            }
            Ok::<_, Infallible>(
                http::Response::builder()
                    .header(ALT_SVC, advertisement)
                    .body(Full::new(Bytes::from_static(b"tcp")))
                    .unwrap(),
            )
        }
    })
    .await;
    (addr, counter, uploads)
}

fn alt_svc_builder() -> aioduct::HttpEngineBuilder<TokioRuntime, TcpConnector> {
    HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .alt_svc_h3(true)
        .http3_config(super::loopback_quic_config())
        .connect_timeout(Duration::from_millis(150))
        .timeout(Duration::from_secs(5))
}

#[tokio::test]
async fn equivalent_default_ports_share_an_alt_svc_origin() {
    let (quic, _, h3_count) = aioduct_test_server::h3::h3_server().await;
    let (tcp, tcp_count, _) = alt_svc_tcp_server(quic.port(), &[b"http/1.1"]).await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .alt_svc_h3(true)
        .http3_config(super::loopback_quic_config())
        .resolver(move |request: ResolveRequest| async move {
            let addr = if request.port == quic.port() {
                quic
            } else {
                tcp
            };
            Ok(vec![addr])
        })
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for (url, transport) in [
        ("HTTPS://LOCALHOST/advertise", http::Version::HTTP_11),
        ("https://localhost:443/alternate", http::Version::HTTP_3),
        ("https://localhost:00443/padded", http::Version::HTTP_3),
        ("https://localhost/again", http::Version::HTTP_3),
    ] {
        let response = client.get(url).unwrap().send().await.unwrap();
        assert_eq!(
            (response.status(), response.version()),
            (http::StatusCode::OK, transport),
            "{url}"
        );
        response.bytes().await.unwrap();
    }
    assert_eq!(
        (
            tcp_count.requests(),
            h3_count.requests(),
            h3_count.connections()
        ),
        (1, 3, 1)
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FallbackScope {
    Stream,
    Connection,
}

fn loopback_transport() -> Arc<aioduct_test_server::h3::TransportConfig> {
    let mut transport = aioduct_test_server::h3::TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    Arc::new(transport)
}

async fn version_fallback_h3_server(
    scope: FallbackScope,
) -> (
    SocketAddr,
    aioduct_test_server::ConnectionCounter,
    Arc<tokio::sync::Notify>,
) {
    let release = Arc::new(tokio::sync::Notify::new());
    let finish_event = release.clone();
    let (addr, _, counter) = aioduct_test_server::h3::h3_server_streaming_with_transport(
        loopback_transport(),
        move |request, mut stream, connection| {
            let finish_event = finish_event.clone();
            async move {
                match request.uri().path() {
                    "/events" => {
                        stream
                            .send_response(
                                http::Response::builder()
                                    .header("content-type", "text/event-stream")
                                    .body(())
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        // Produce the event only after the client's next request completes.
                        finish_event.notified().await;
                        if stream
                            .send_data(Bytes::from_static(b"data: after\n\n"))
                            .await
                            .is_ok()
                        {
                            let _ = stream.finish().await;
                        }
                    }
                    "/fallback" | "/fallback-and-clear" => {
                        if request.method() != http::Method::GET {
                            let mut body = Vec::new();
                            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                                body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                            }
                            assert_eq!(body, b"one-shot upload");
                        }
                        let code = aioduct_test_server::h3::Code::H3_VERSION_FALLBACK;
                        match scope {
                            FallbackScope::Stream => stream.stop_stream(code),
                            FallbackScope::Connection => connection.close(
                                aioduct_test_server::h3::VarInt::from_u64(code.value()).unwrap(),
                                b"requires HTTP/1.1",
                            ),
                        }
                    }
                    _ => {
                        stream.send_response(http::Response::new(())).await.unwrap();
                        stream.send_data(Bytes::from_static(b"h3")).await.unwrap();
                        stream.finish().await.unwrap();
                    }
                }
            }
        },
    )
    .await;
    (addr, counter, release)
}

async fn closing_h3_server(code: u32) -> (SocketAddr, aioduct_test_server::ConnectionCounter) {
    let (addr, _, counter) = aioduct_test_server::h3::h3_server_streaming_with_transport(
        loopback_transport(),
        move |request, mut stream, connection| async move {
            if request.uri().path() == "/close" {
                if request.method() == http::Method::POST {
                    let mut body = Vec::new();
                    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                    }
                    assert_eq!(body, b"one-shot upload");
                }
                connection.close(
                    aioduct_test_server::h3::VarInt::from_u32(code),
                    b"peer close",
                );
            } else {
                stream.send_response(http::Response::new(())).await.unwrap();
                stream.send_data(Bytes::from_static(b"h3")).await.unwrap();
                stream.finish().await.unwrap();
            }
        },
    )
    .await;
    (addr, counter)
}

async fn seed_alt_svc(client: &HttpEngine<TokioRuntime, TcpConnector>, url: &str) {
    let response = client.get(url).unwrap().send().await.unwrap();
    assert_eq!(response.version(), http::Version::HTTP_11);
    assert_eq!(response.text().await.unwrap(), "tcp");
}

async fn check_late_h3_close(restore_first: bool, warm: bool, physical_limit: usize, code: u32) {
    let first_port = Arc::new(std::sync::OnceLock::<u16>::new());
    let (second_addr, _, second) = aioduct_test_server::h3::h3_server_streaming({
        let first_port = first_port.clone();
        move |request, mut stream| {
            let mut head = http::Response::builder();
            if request.uri().path() == "/restore" {
                head = head.header(ALT_SVC, format!("h3=\":{}\"", first_port.get().unwrap()));
            }
            async move {
                stream.send_response(head.body(()).unwrap()).await.unwrap();
                stream
                    .send_data(Bytes::from_static(b"second"))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
            }
        }
    })
    .await;
    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (first_addr, _, first) =
        aioduct_test_server::h3::h3_server_streaming_with_transport(loopback_transport(), {
            let arrived = arrived.clone();
            let release = release.clone();
            move |request, mut stream, connection| {
                let arrived = arrived.clone();
                let release = release.clone();
                async move {
                    let mut head = http::Response::builder();
                    match request.uri().path() {
                        "/held" => {
                            arrived.notify_one();
                            release.notified().await;
                            connection.close(
                                aioduct_test_server::h3::VarInt::from_u32(code),
                                b"old connection",
                            );
                            return;
                        }
                        "/rotate" => {
                            head = head.header(ALT_SVC, format!("h3=\":{}\"", second_addr.port()))
                        }
                        "/warm" | "/next" => {}
                        path => panic!("unexpected path on first peer: {path}"),
                    }
                    stream.send_response(head.body(()).unwrap()).await.unwrap();
                    stream
                        .send_data(Bytes::from_static(b"first"))
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                }
            }
        })
        .await;
    first_port.set(first_addr.port()).unwrap();
    let (origin, tcp, _) = alt_svc_tcp_server(first_addr.port(), &[b"http/1.1"]).await;
    let client = alt_svc_builder()
        .pool_max_connections_per_key(physical_limit)
        .pool_connection_wait_timeout(Duration::from_secs(4))
        .connect_timeout(Duration::from_secs(4))
        .retry(aioduct::RetryConfig::default().max_retries(0))
        .build()
        .unwrap();
    let url = |path: &str| format!("https://{origin}{path}");
    seed_alt_svc(&client, &url("/seed")).await;
    let _active = if warm {
        let response = client.get(&url("/warm")).unwrap().send().await.unwrap();
        assert_eq!(response.version(), Version::HTTP_3);
        Some(response)
    } else {
        None
    };
    let body = aioduct::body::StreamingBody::new(Full::new(Bytes::from_static(b"one-shot upload")));
    let mut held = Box::pin(client.post(&url("/held")).unwrap().body_stream(body).send());
    tokio::select! {
        result = &mut held => panic!("first peer closed before rotation: {result:?}"),
        _ = arrived.notified() => {}
    }
    let rotate = client.get(&url("/rotate")).unwrap().send().await.unwrap();
    assert_eq!(rotate.text().await.unwrap(), "first");
    let path = if restore_first {
        "/restore"
    } else {
        "/confirm"
    };
    let confirm = client.get(&url(path)).unwrap().send().await.unwrap();
    assert_eq!(confirm.text().await.unwrap(), "second");
    release.notify_one();
    let error = held.await.unwrap_err();
    assert!(
        matches!(
            error.http_protocol(),
            Some(aioduct::HttpProtocolError::Http3Connection {
                origin: aioduct::PeerOrigin::Remote,
                code: Some(error_code),
                ..
            }) if *error_code == u64::from(code)
        ),
        "{error:?}"
    );
    let next = client.get(&url("/next")).unwrap().send().await.unwrap();
    assert_eq!(next.version(), Version::HTTP_3);
    assert_eq!(
        next.text().await.unwrap(),
        if restore_first { "first" } else { "second" }
    );
    assert_eq!(tcp.requests(), 1);
    assert_eq!(
        (first.connections(), first.requests()),
        (
            1 + usize::from(restore_first),
            2 + usize::from(restore_first) + usize::from(warm)
        )
    );
    assert_eq!(
        (second.connections(), second.requests()),
        (1, 1 + usize::from(!restore_first))
    );
}

#[tokio::test]
async fn late_h3_close_preserves_the_current_alt_svc_advertisement() {
    for restore_first in [false, true] {
        check_late_h3_close(restore_first, false, 1, 0x102).await;
    }
}

#[tokio::test]
async fn late_close_on_a_shared_endpoint_preserves_the_replacement_service() {
    check_late_h3_close(false, false, 0, 0x102).await;
}

#[tokio::test]
async fn late_close_on_a_reused_connection_preserves_the_replacement_service() {
    for code in [0x100, 0x102] {
        check_late_h3_close(false, true, 1, code).await;
    }
}

#[tokio::test]
async fn failed_alt_svc_connect_falls_back_without_consuming_one_shot_body() {
    check_one_shot_fallback(false).await;
}

#[tokio::test]
async fn capped_alt_svc_connect_falls_back_to_the_existing_tcp_connection() {
    check_one_shot_fallback(true).await;
}

#[tokio::test]
async fn request_timeout_during_alt_svc_dns_or_handshake_preserves_the_advertisement() {
    let (quic, _, h3_count) = aioduct_test_server::h3::h3_server().await;
    let (tcp, tcp_count, _) = alt_svc_tcp_server(quic.port(), &[b"http/1.1"]).await;
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let lookups = Arc::new(AtomicUsize::new(0));
    let calls = lookups.clone();
    let client = alt_svc_builder()
        .connect_timeout(Duration::from_secs(3))
        .retry(aioduct::RetryConfig::default().max_retries(0))
        .resolver(move |request: ResolveRequest| {
            assert_eq!(request.host, "localhost");
            let attempt = (request.port != 443).then(|| {
                assert_eq!(request.port, quic.port());
                calls.fetch_add(1, Ordering::SeqCst)
            });
            async move {
                match attempt {
                    None => Ok(vec![tcp]),
                    Some(0) => pending().await,
                    Some(1) => Ok(vec![silent_addr]),
                    Some(_) => Ok(vec![quic]),
                }
            }
        })
        .build()
        .unwrap();
    let url = "https://localhost/alternate";
    seed_alt_svc(&client, url).await;

    let connect = Duration::from_millis(400);
    for lookup in 1..=2 {
        let mut get = Box::pin(
            client
                .get(url)
                .unwrap()
                .timeout(Duration::from_millis(150))
                .connect_timeout(connect)
                .send(),
        );
        assert!(futures_util::poll!(&mut get).is_pending());
        assert_eq!(lookups.load(Ordering::SeqCst), lookup);
        if lookup == 2 {
            let mut packet = [0; 1500];
            tokio::select! {
                size = silent.recv(&mut packet) => assert!(size.unwrap() > 0),
                result = &mut get => panic!("request finished before QUIC sent a packet: {result:?}"),
            }
        }
        // Resume after both clocks expire. Only the request budget expired first.
        tokio::time::pause();
        tokio::time::advance(connect).await;
        let error = get.await.unwrap_err();
        tokio::time::resume();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::Timeout
            ),
            "{error:?}"
        );
        assert_eq!(tcp_count.requests(), 1);
    }

    let response = client.get(url).unwrap().send().await.unwrap();
    assert_eq!(response.version(), Version::HTTP_3);
    response.bytes().await.unwrap();
    assert_eq!(lookups.load(Ordering::SeqCst), 3);
    assert_eq!((h3_count.requests(), tcp_count.requests()), (1, 1));
}

#[tokio::test]
async fn expired_request_after_alt_svc_connect_timeout_does_not_send_its_tcp_fallback() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (addr, tcp, uploads) =
        alt_svc_tcp_server(silent.local_addr().unwrap().port(), &[b"http/1.1"]).await;
    let client = alt_svc_builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(3))
        .retry(aioduct::RetryConfig::default().max_retries(0))
        .build()
        .unwrap();
    let url = format!("https://{addr}/fallback");
    seed_alt_svc(&client, &url).await;
    let total = Duration::from_millis(450);
    let mut post = Box::pin(
        client
            .post(&url)
            .unwrap()
            .body("one-shot upload")
            .connect_timeout(Duration::from_millis(150))
            .timeout(total)
            .send(),
    );
    let mut packet = [0; 1500];
    tokio::select! {
        size = silent.recv(&mut packet) => assert!(size.unwrap() > 0),
        result = &mut post => panic!("POST finished before QUIC sent a packet: {result:?}"),
    }
    tokio::time::pause();
    tokio::time::advance(total).await;
    let error = post.await.unwrap_err();
    tokio::time::resume();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::Timeout
        ),
        "{error:?}"
    );

    // The next request tries the still-advertised silent peer with its own budget.
    while silent.try_recv(&mut packet).is_ok() {}
    let mut next_fut = Box::pin(client.get(&url).unwrap().timeout(total).send());
    tokio::select! {
        size = silent.recv(&mut packet) => assert!(size.unwrap() > 0),
        result = &mut next_fut => panic!("GET finished before QUIC sent a packet: {result:?}"),
    }
    tokio::time::pause();
    tokio::time::advance(total).await;
    let next = next_fut.await.unwrap_err();
    tokio::time::resume();
    assert!(
        matches!(
            next.inner().unwrap_or(&next),
            aioduct::AioductError::Timeout
        ),
        "{next:?}"
    );
    assert_eq!(
        (
            tcp.connections(),
            tcp.requests(),
            uploads.load(Ordering::SeqCst)
        ),
        (1, 1, 0)
    );
}

async fn check_one_shot_fallback(capped: bool) {
    let held_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let h3_port = held_udp.local_addr().unwrap().port();
    let (tcp_addr, tcp_counter, uploads) = alt_svc_tcp_server(h3_port, &[b"http/1.1"]).await;
    let h3_attempts = Arc::new(AtomicUsize::new(0));
    let builder = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3_config(super::loopback_quic_config())
        .resolver(H3AttemptResolver {
            h3_port,
            attempts: h3_attempts.clone(),
        })
        .alt_svc_h3(true)
        .connect_timeout(Duration::from_millis(150))
        .timeout(Duration::from_secs(5));
    let builder = if capped {
        builder
            .pool_max_connections_per_key(1)
            .pool_max_in_flight_requests_per_connection(1)
            .pool_connection_wait_timeout(Duration::from_secs(2))
    } else {
        builder
    };
    let client = builder.build().unwrap();
    let url = format!("https://localhost:{}/fallback", tcp_addr.port());
    seed_alt_svc(&client, &url).await;
    let body = aioduct::body::StreamingBody::new(Full::new(Bytes::from_static(b"one-shot upload")));

    let mut post = Box::pin(client.post(&url).unwrap().body_stream(body).send());
    let mut packet = [0; 1500];
    tokio::select! {
        size = held_udp.recv(&mut packet) => assert!(size.unwrap() > 0),
        result = &mut post => panic!("POST finished before QUIC sent a packet: {result:?}"),
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(160)).await;
    tokio::time::resume();
    let response = post.await.unwrap();
    assert_eq!(response.version(), http::Version::HTTP_11);
    assert_eq!(response.text().await.unwrap(), "tcp");

    // Isolate route selection from the strict physical cap. The previous
    // failed dial can outlive this fixture's 150 ms connect timeout.
    if capped {
        tokio::time::timeout(Duration::from_secs(5), async {
            while client.pool_stats().connections > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the failed QUIC candidate did not release its slot");
    }
    let next = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(next.version(), http::Version::HTTP_11);
    next.bytes().await.unwrap();
    assert_eq!(h3_attempts.load(Ordering::SeqCst), 2);
    assert_eq!(tcp_counter.requests(), 3);
    if capped {
        assert_eq!(tcp_counter.connections(), 1);
    }
    assert_eq!(uploads.load(Ordering::SeqCst), 1);
    drop(held_udp);
}

async fn check_version_fallback(scope: FallbackScope, warm: bool, cap: usize) {
    let (quic, h3, release) = version_fallback_h3_server(scope).await;
    let (addr, tcp, uploads) = alt_svc_tcp_server(quic.port(), &[b"h2", b"http/1.1"]).await;
    let client = alt_svc_builder()
        .pool_max_connections_per_key(cap)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let get = |path: &str| client.get(&format!("https://{addr}{path}")).unwrap();

    let seed = get("/advertise").send().await.unwrap();
    assert_eq!(seed.version(), Version::HTTP_2);
    assert_eq!(seed.text().await.unwrap(), "tcp");
    let sibling = if warm {
        let response = get("/events").send().await.unwrap();
        assert_eq!(response.version(), Version::HTTP_3);
        Some(response)
    } else {
        None
    };

    let retried = if warm {
        client
            .put(&format!("https://{addr}/fallback"))
            .unwrap()
            .body("one-shot upload")
            .send()
            .await
            .unwrap()
    } else {
        get("/fallback").send().await.unwrap()
    };
    assert_eq!(retried.version(), Version::HTTP_11);
    assert_eq!(retried.text().await.unwrap(), "tcp");

    let next = get("/next").send().await.unwrap();
    let stream_reset = scope == FallbackScope::Stream;
    assert_eq!(next.version(), Version::HTTP_3);
    assert_eq!(next.text().await.unwrap(), "h3");
    if let Some(sibling) = sibling {
        release.notify_one();
        let event = tokio::time::timeout(Duration::from_secs(5), sibling.text())
            .await
            .unwrap();
        if stream_reset {
            assert_eq!(event.unwrap(), "data: after\n\n");
        } else {
            assert!(event.is_err());
        }
    }
    assert_eq!(h3.connections(), if stream_reset && warm { 1 } else { 2 });
    assert_eq!(h3.requests(), 2 + usize::from(warm));
    assert_eq!(tcp.requests(), 2);
    assert_eq!(uploads.load(Ordering::SeqCst), usize::from(warm));
}

#[tokio::test]
async fn stream_version_fallback_selects_http11_for_only_the_retried_request() {
    for (warm, cap) in [(false, 0), (true, 0), (true, 1)] {
        check_version_fallback(FallbackScope::Stream, warm, cap).await;
    }
}

#[tokio::test]
async fn connection_version_fallback_selects_http11_for_only_the_retried_request() {
    for (warm, cap) in [(false, 0), (true, 0), (true, 1)] {
        check_version_fallback(FallbackScope::Connection, warm, cap).await;
    }
}

#[tokio::test]
async fn version_fallback_requires_both_an_idempotent_method_and_a_reproducible_body() {
    for scope in [FallbackScope::Stream, FallbackScope::Connection] {
        for buffered in [true, false] {
            let (quic, h3, _) = version_fallback_h3_server(scope).await;
            let (addr, tcp, uploads) = alt_svc_tcp_server(quic.port(), &[b"http/1.1"]).await;
            let client = alt_svc_builder().build().unwrap();
            let url = format!("https://{addr}/fallback");
            seed_alt_svc(&client, &url).await;
            let request = if buffered {
                client.post(&url).unwrap().body("one-shot upload")
            } else {
                let body = aioduct::body::StreamingBody::new(Full::new(Bytes::from_static(
                    b"one-shot upload",
                )));
                client.put(&url).unwrap().body_stream(body)
            };
            let error = request.send().await.unwrap_err();
            match scope {
                FallbackScope::Stream => assert!(
                    matches!(
                        error.http_protocol(),
                        Some(aioduct::HttpProtocolError::Http3StreamReset {
                            code: aioduct::HttpProtocolError::H3_VERSION_FALLBACK,
                            ..
                        })
                    ),
                    "{error:?}"
                ),
                FallbackScope::Connection => assert!(
                    matches!(
                        error.http_protocol(),
                        Some(aioduct::HttpProtocolError::Http3Connection {
                            origin: aioduct::PeerOrigin::Remote,
                            code: Some(aioduct::HttpProtocolError::H3_VERSION_FALLBACK),
                            ..
                        })
                    ),
                    "{error:?}"
                ),
            }
            assert_eq!(
                (
                    h3.requests(),
                    tcp.requests(),
                    uploads.load(Ordering::SeqCst)
                ),
                (1, 1, 0)
            );
        }
    }
}

#[tokio::test]
async fn explicit_h3_uses_the_origin_until_an_alternative_is_advertised() {
    let (direct, _, direct_count) = aioduct_test_server::h3::h3_server_with(|_, _| {
        (http::StatusCode::OK, Bytes::from_static(b"origin h3"))
    })
    .await;
    let (alt, _, alt_count) = aioduct_test_server::h3::h3_server_with(|_, _| {
        (http::StatusCode::OK, Bytes::from_static(b"advertised h3"))
    })
    .await;
    let (tcp, tcp_count, _) = alt_svc_tcp_server(alt.port(), &[b"h2", b"http/1.1"]).await;
    let client = alt_svc_builder().build().unwrap();
    let url = format!("https://{direct}/route");
    let explicit = || client.get(&url).unwrap().version(Version::HTTP_3);
    let first = explicit().send().await.unwrap();
    assert_eq!(first.version(), Version::HTTP_3);
    assert_eq!(first.remote_addr(), Some(direct));
    assert_eq!(first.text().await.unwrap(), "origin h3");

    // The normal request for the same origin can still discover Alt-Svc over TCP.
    let seed = client
        .get(&url)
        .unwrap()
        .force_addr(tcp)
        .send()
        .await
        .unwrap();
    assert_eq!(seed.version(), Version::HTTP_2);
    assert_eq!(seed.text().await.unwrap(), "tcp");
    for _ in 0..2 {
        let next = explicit().send().await.unwrap();
        assert_eq!(next.version(), Version::HTTP_3);
        assert_eq!(next.remote_addr(), Some(alt));
        assert_eq!(next.text().await.unwrap(), "advertised h3");
    }
    assert_eq!(
        (direct_count.connections(), direct_count.requests()),
        (1, 1)
    );
    assert_eq!((alt_count.connections(), alt_count.requests()), (1, 2));
    assert_eq!(tcp_count.requests(), 1);
}

#[tokio::test]
async fn explicit_and_automatic_requests_share_the_selected_h3_connection_at_capacity() {
    for explicit in [true, false] {
        let (quic, h3, release) = version_fallback_h3_server(FallbackScope::Stream).await;
        let (origin, tcp, _) = alt_svc_tcp_server(quic.port(), &[b"http/1.1"]).await;
        let client = alt_svc_builder()
            .pool_max_connections_per_key(1)
            .build()
            .unwrap();
        let url = format!("https://{origin}");
        seed_alt_svc(&client, &url).await;
        let get = |path: &str, explicit: bool| {
            let request = client.get(&format!("{url}{path}")).unwrap();
            if explicit {
                request.version(Version::HTTP_3)
            } else {
                request
            }
        };

        let held = get("/events", !explicit).send().await.unwrap();
        assert_eq!(held.version(), Version::HTTP_3);
        let next = get("/warm", explicit).send().await.unwrap();
        assert_eq!(next.version(), Version::HTTP_3);
        assert_eq!(next.text().await.unwrap(), "h3");

        let fallback = get("/fallback", explicit).send().await;
        let tcp_requests = if explicit {
            let error = fallback.unwrap_err();
            assert!(
                matches!(
                    error.http_protocol(),
                    Some(aioduct::HttpProtocolError::Http3StreamReset {
                        code: aioduct::HttpProtocolError::H3_VERSION_FALLBACK,
                        ..
                    })
                ),
                "{error:?}"
            );
            1
        } else {
            let retried = fallback.unwrap();
            assert_eq!(retried.version(), Version::HTTP_11);
            assert_eq!(retried.text().await.unwrap(), "tcp");
            2
        };
        release.notify_one();
        assert_eq!(held.text().await.unwrap(), "data: after\n\n");
        assert_eq!(
            (h3.connections(), h3.requests(), tcp.requests()),
            (1, 3, tcp_requests)
        );
        assert_eq!(tcp.connections(), 1);
    }
}

#[tokio::test]
async fn version_fallback_reuses_idle_http11_and_preserves_its_pool_key() {
    for seed_version in [Version::HTTP_11, Version::HTTP_2] {
        for (cap, wait) in [
            (0, Duration::ZERO),
            (1, Duration::ZERO),
            (1, Duration::from_secs(2)),
            (2, Duration::ZERO),
        ] {
            let (quic, h3, _) = version_fallback_h3_server(FallbackScope::Connection).await;
            let alpn: &[&[u8]] = if seed_version == Version::HTTP_11 {
                &[b"http/1.1"]
            } else {
                &[b"h2", b"http/1.1"]
            };
            let (origin, tcp, _) = alt_svc_tcp_server(quic.port(), alpn).await;
            let client = alt_svc_builder()
                .pool_max_connections_per_key(cap)
                .pool_connection_wait_timeout(wait)
                .build()
                .unwrap();
            let get = |path: &str| client.get(&format!("https://{origin}{path}")).unwrap();
            let seed = get("/advertise").send().await.unwrap();
            assert_eq!(seed.version(), seed_version);
            seed.bytes().await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                while client.pool_stats().reusable_connections != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the automatic TCP sender did not become reusable");
            let fallback = get("/fallback-and-clear").send().await;
            assert_eq!((h3.connections(), h3.requests()), (1, 1));
            if seed_version == Version::HTTP_2 && cap == 1 && wait.is_zero() {
                let error = fallback.unwrap_err();
                assert_eq!(
                    error.pool_limit_kind().unwrap(),
                    aioduct::PoolLimitKind::MaxConnectionsPerKey
                );
                assert_eq!((tcp.connections(), tcp.requests()), (1, 1));
            } else {
                let replayed = fallback.unwrap();
                assert_eq!(replayed.version(), Version::HTTP_11);
                assert_eq!(replayed.text().await.unwrap(), "tcp");
                assert_eq!(
                    (tcp.connections(), tcp.requests()),
                    (1 + usize::from(seed_version == Version::HTTP_2), 2)
                );
            }
            if seed_version == Version::HTTP_11 {
                // The H1 retry carried Alt-Svc: clear. Automatic checkout
                // must find the borrowed H1 under its original key.
                let follow_up = get("/after").send().await.unwrap();
                assert_eq!(follow_up.version(), Version::HTTP_11);
                assert_eq!(follow_up.text().await.unwrap(), "tcp");
                assert_eq!(
                    (tcp.connections(), tcp.requests(), h3.requests()),
                    (1, 3, 1)
                );
            }
        }
    }
}

#[tokio::test]
async fn version_fallback_keeps_a_forced_discovery_address_out_of_the_origin_pool() {
    let (quic, h3, _) = version_fallback_h3_server(FallbackScope::Stream).await;
    let (override_addr, discovery, _) = alt_svc_tcp_server(quic.port(), &[b"http/1.1"]).await;
    let (origin, tcp, _) = alt_svc_tcp_server(quic.port(), &[b"h2", b"http/1.1"]).await;
    let client = alt_svc_builder()
        .pool_max_connections_per_key(1)
        .build()
        .unwrap();
    let url = format!("https://{origin}/fallback");
    let seed = client
        .get(&url)
        .unwrap()
        .force_addr(override_addr)
        .send()
        .await
        .unwrap();
    assert_eq!(
        (seed.remote_addr(), seed.version()),
        (Some(override_addr), Version::HTTP_11)
    );
    seed.bytes().await.unwrap();

    let retried = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(
        (retried.remote_addr(), retried.version()),
        (Some(origin), Version::HTTP_11)
    );
    assert_eq!(retried.text().await.unwrap(), "tcp");
    assert_eq!((discovery.connections(), discovery.requests()), (1, 1));
    assert_eq!(
        (tcp.connections(), tcp.requests(), h3.requests()),
        (1, 1, 1)
    );
}

#[tokio::test]
async fn version_fallback_respects_an_older_waiter_for_the_discovery_connection() {
    let (quic, h3, _) = version_fallback_h3_server(FallbackScope::Stream).await;
    let (origin, tcp, _) = alt_svc_tcp_server(quic.port(), &[b"http/1.1"]).await;
    let client = alt_svc_builder()
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let get = |path: &str| client.get(&format!("https://{origin}{path}")).unwrap();
    let discovery = get("/advertise").send().await.unwrap();
    assert_eq!(discovery.version(), Version::HTTP_11);

    // Explicitly forward the older request over H1 while discovery still
    // owns the automatic sender. Leave its ticket unpolled during the retry.
    let request = http::Request::get("/older")
        .version(Version::HTTP_10)
        .header("host", "downstream.example")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let origin_url = format!("https://{origin}");
    let mut older = Box::pin(
        client
            .forward(request)
            .upstream(origin_url.as_str())
            .on_request(|parts| parts.version = Version::HTTP_11)
            .send(),
    );
    assert!(futures_util::poll!(&mut older).is_pending());
    assert_eq!(client.pool_stats().waiters, 1);
    let mut fallback = Box::pin(get("/fallback").send());
    poll_until_queued(&client, fallback.as_mut(), 2).await;
    assert_eq!(
        (tcp.connections(), tcp.requests(), h3.requests()),
        (1, 1, 1)
    );
    discovery.bytes().await.unwrap();
    let first = older.await.unwrap();
    assert_eq!(tcp.requests(), 2);
    assert!(futures_util::poll!(&mut fallback).is_pending());
    assert_eq!(first.text().await.unwrap(), "tcp");
    let next = fallback.await.unwrap();
    assert_eq!(next.version(), Version::HTTP_11);
    assert_eq!(next.text().await.unwrap(), "tcp");
    assert_eq!(
        (tcp.connections(), tcp.requests(), h3.requests()),
        (2, 3, 1)
    );
}

async fn poll_until_queued<F: Future>(
    client: &aioduct::TokioClient,
    mut request: Pin<&mut F>,
    waiters: usize,
) {
    tokio::time::timeout(
        Duration::from_secs(3),
        std::future::poll_fn(|cx| {
            assert!(request.as_mut().poll(cx).is_pending());
            if client.pool_stats().waiters == waiters {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        }),
    )
    .await
    .expect("HTTP/1.1 retry did not reach its FIFO position");
}

#[derive(PartialEq)]
enum RetryPosition {
    Queued,
    Assigned,
}

#[derive(PartialEq)]
enum Abandonment {
    Cancel,
    Expire,
}

#[tokio::test]
async fn version_fallback_hands_off_when_queued_retry_is_cancelled() {
    check_fallback_handoff(RetryPosition::Queued, Abandonment::Cancel).await;
}

#[tokio::test]
async fn version_fallback_hands_off_when_queued_retry_expires() {
    check_fallback_handoff(RetryPosition::Queued, Abandonment::Expire).await;
}

#[tokio::test]
async fn version_fallback_hands_off_when_assigned_retry_is_cancelled() {
    check_fallback_handoff(RetryPosition::Assigned, Abandonment::Cancel).await;
}

#[tokio::test]
async fn version_fallback_hands_off_when_assigned_retry_expires() {
    check_fallback_handoff(RetryPosition::Assigned, Abandonment::Expire).await;
}

async fn check_fallback_handoff(position: RetryPosition, abandonment: Abandonment) {
    tokio::time::timeout(
        Duration::from_secs(8),
        check_abandoned_version_fallback(position, abandonment),
    )
    .await
    .expect("the surviving HTTP/1.1 retry did not finish");
}

async fn check_abandoned_version_fallback(position: RetryPosition, abandonment: Abandonment) {
    let (quic, h3, release) = version_fallback_h3_server(FallbackScope::Stream).await;
    let (origin, tcp, uploads) = alt_svc_tcp_server(quic.port(), &[b"http/1.1"]).await;
    let client = alt_svc_builder()
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let upstream = format!("https://{origin}");
    let get = |path| client.get(&format!("{upstream}{path}")).unwrap();
    let mut discovery = Some(get("/advertise").send().await.unwrap());
    let sse = get("/events").send().await.unwrap();
    assert_eq!(sse.version(), Version::HTTP_3);

    let incoming = http::Request::get("/fallback")
        .header(http::header::HOST, "downstream.example")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let first_byte = Duration::from_millis(200);
    let mut first = client
        .forward(incoming)
        .upstream(&upstream)
        .first_byte_timeout(first_byte);
    if abandonment == Abandonment::Expire {
        first = first.timeout(Duration::from_millis(600));
    }
    let mut first = Box::pin(first.send());
    poll_until_queued(&client, first.as_mut(), 1).await;

    // Give the successor its own waker, including across the explicit drop.
    let next_client = client.clone();
    let next_url = format!("{upstream}/fallback");
    let next = tokio::spawn(async move {
        next_client
            .put(&next_url)
            .unwrap()
            .body("one-shot upload")
            .send()
            .await
    });
    while client.pool_stats().waiters != 2 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!((tcp.requests(), h3.requests()), (1, 3));

    if position == RetryPosition::Assigned {
        discovery.take().unwrap().bytes().await.unwrap();
        // The reservation moves from Auto to Http1 only after disposal.
        // The first caller is parked, so its dial has not started.
        while !client
            .pool_stats()
            .hosts
            .iter()
            .any(|host| host.protocol_hint == "Http1" && host.connections == 1 && host.waiters == 2)
        {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(tcp.connections(), 1);
    }
    let expired = if abandonment == Abandonment::Expire {
        // The H3 send ended on 0x110. The rebuilt request starts its next
        // first-byte wait at the H1 send, so its ticket still has time left.
        tokio::time::pause();
        tokio::time::advance(first_byte).await;
        assert_eq!(client.pool_stats().waiters, 2);
        tokio::time::advance(Duration::from_millis(410)).await;
        if position == RetryPosition::Queued {
            while client.pool_stats().waiters != 1 {
                tokio::task::yield_now().await;
            }
        }
        tokio::time::resume();
        Some(first)
    } else {
        drop(first);
        None
    };
    if let Some(discovery) = discovery {
        while client.pool_stats().waiters != 1 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        discovery.bytes().await.unwrap();
    }
    let response = next.await.unwrap().unwrap();
    assert_eq!(response.version(), Version::HTTP_11);
    assert_eq!(response.text().await.unwrap(), "tcp");
    if let Some(expired) = expired {
        let error = expired.await.unwrap_err();
        assert!(matches!(error, aioduct::AioductError::Timeout), "{error:?}");
    }
    release.notify_one();
    assert_eq!(sse.text().await.unwrap(), "data: after\n\n");
    assert_eq!((h3.connections(), h3.requests()), (1, 3));
    assert_eq!(
        (
            tcp.connections(),
            tcp.requests(),
            uploads.load(Ordering::SeqCst)
        ),
        (2, 2, 1)
    );
    assert_eq!(client.pool_stats().waiters, 0);
}

#[tokio::test]
async fn explicit_h3_preserves_the_advertised_quic_error() {
    let (direct, _, direct_count) = aioduct_test_server::h3::h3_server().await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tcp, tcp_count, _) =
        alt_svc_tcp_server(udp.local_addr().unwrap().port(), &[b"http/1.1"]).await;
    let client = alt_svc_builder().build().unwrap();
    let url = format!("https://{direct}/strict");
    let seed = client
        .get(&url)
        .unwrap()
        .force_addr(tcp)
        .send()
        .await
        .unwrap();
    assert_eq!(seed.text().await.unwrap(), "tcp");

    let explicit = || client.get(&url).unwrap().version(Version::HTTP_3);
    let mut packet = [0; 1500];
    let mut first = Box::pin(explicit().send());
    tokio::select! {
        size = udp.recv(&mut packet) => assert!(size.unwrap() > 0),
        result = &mut first => panic!("explicit H3 finished before UDP send: {result:?}"),
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(160)).await;
    let error = first.await.unwrap_err();
    tokio::time::resume();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::ConnectTimeout
        ),
        "{error:?}"
    );
    assert_eq!((direct_count.connections(), tcp_count.requests()), (0, 1));

    while udp.try_recv(&mut packet).is_ok() {}
    let mut second = Box::pin(explicit().send());
    tokio::select! {
        size = udp.recv(&mut packet) => assert!(size.unwrap() > 0),
        result = &mut second => panic!("second explicit H3 finished before UDP send: {result:?}"),
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(160)).await;
    let next = second.await.unwrap_err();
    tokio::time::resume();
    assert!(
        matches!(
            next.inner().unwrap_or(&next),
            aioduct::AioductError::ConnectTimeout
        ),
        "{next:?}"
    );
    assert_eq!((direct_count.connections(), tcp_count.requests()), (0, 1));
}

#[tokio::test]
async fn explicit_h3_dns_failure_leaves_the_warm_tcp_connection_for_automatic_requests() {
    let (origin, _, tcp) =
        aioduct_test_server::tls::tls_server_with(&[b"h2", b"http/1.1"], |_| async {
            Ok::<_, Infallible>(
                http::Response::builder()
                    .header(ALT_SVC, r#"h3="alternate.test:443""#)
                    .body(Full::new(Bytes::from_static(b"origin")))
                    .unwrap(),
            )
        })
        .await;
    let lookups = Arc::new(AtomicUsize::new(0));
    let resolve_count = lookups.clone();
    let client = alt_svc_builder()
        .pool_max_connections_per_key(1)
        .resolver(move |request: ResolveRequest| {
            assert_eq!(
                (request.host.as_str(), request.port),
                ("alternate.test", 443)
            );
            resolve_count.fetch_add(1, Ordering::SeqCst);
            async { Err(std::io::Error::other("test DNS failure").into()) }
        })
        .build()
        .unwrap();
    let url = format!("https://{origin}/");
    let seed = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(seed.version(), Version::HTTP_2);
    assert_eq!(seed.text().await.unwrap(), "origin");

    let error = client
        .get(&url)
        .unwrap()
        .version(Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(error.inner().unwrap_or(&error), aioduct::AioductError::InvalidUrl(detail)
            if detail.contains("alternate.test:443") && detail.contains("test DNS failure")
        ),
        "{error:?}"
    );
    assert_eq!((tcp.connections(), tcp.requests()), (1, 1));

    let ordinary = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(ordinary.version(), Version::HTTP_2);
    assert_eq!(ordinary.text().await.unwrap(), "origin");
    assert_eq!((tcp.connections(), tcp.requests()), (1, 2));
    assert_eq!(lookups.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn explicit_h3_without_a_quic_endpoint_returns_unsupported_before_dialing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .build()
        .unwrap();
    let error = client
        .get(&format!("https://{}/", listener.local_addr().unwrap()))
        .unwrap()
        .version(Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::Unsupported(_)
        ),
        "{error:?}"
    );
    assert!(futures_util::poll!(Box::pin(listener.accept())).is_pending());
}

#[tokio::test]
async fn explicit_h3_respects_the_configured_route_before_dialing() {
    let (quic, _, h3) = aioduct_test_server::h3::h3_server().await;
    let url = format!("https://{quic}/");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy =
        aioduct::ProxyConfig::http(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let via_proxy = alt_svc_builder().proxy(proxy).build().unwrap();
    let proxy_error = via_proxy
        .get(&url)
        .unwrap()
        .version(Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(
            proxy_error.inner().unwrap_or(&proxy_error),
            aioduct::AioductError::Unsupported(_)
        ),
        "{proxy_error:?}"
    );
    assert!(futures_util::poll!(Box::pin(listener.accept())).is_pending());
    #[cfg(unix)]
    {
        let via_socket = alt_svc_builder()
            .unix_socket("unused-aioduct.sock")
            .build()
            .unwrap();
        let error = via_socket
            .get(&url)
            .unwrap()
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::Unsupported(_)
            ),
            "{error:?}"
        );
    }
    let client = alt_svc_builder().build().unwrap();
    for request in [
        client
            .get(&format!("http://{quic}/"))
            .unwrap()
            .version(Version::HTTP_3),
        client
            .get(&url)
            .unwrap()
            .h2c_prior_knowledge()
            .version(Version::HTTP_3),
    ] {
        let error = request.send().await.unwrap_err();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::Unsupported(_)
            ),
            "{error:?}"
        );
    }
    assert_eq!(h3.connections(), 0);
}

#[tokio::test]
async fn version_fallback_is_terminal_when_http3_is_required() {
    let (quic, h3, _) = version_fallback_h3_server(FallbackScope::Stream).await;
    let always = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let warm = always
        .get(&format!("https://{quic}/warm"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(warm.text().await.unwrap(), "h3");
    let strict = always
        .get(&format!("https://{quic}/fallback"))
        .unwrap()
        .send()
        .await
        .unwrap_err();

    let (addr, tcp, _) = alt_svc_tcp_server(quic.port(), &[b"http/1.1"]).await;
    let client = alt_svc_builder().build().unwrap();
    let origin = format!("https://{addr}");
    seed_alt_svc(&client, &origin).await;
    let forward = |path: &str| {
        let request = http::Request::get(path)
            .header("host", "downstream.example")
            .body(Full::new(Bytes::new()))
            .unwrap();
        client
            .forward(request)
            .upstream(origin.as_str())
            .on_request(|parts| parts.version = Version::HTTP_3)
    };
    assert_eq!(
        forward("/warm").send().await.unwrap().text().await.unwrap(),
        "h3"
    );
    let forwarded = forward("/fallback").send().await.unwrap_err();
    for path in ["/fallback", "/warm", "/fallback"] {
        let result = client
            .get(&format!("{origin}{path}"))
            .unwrap()
            .version(Version::HTTP_3)
            .send()
            .await;
        if path == "/warm" {
            assert_eq!(result.unwrap().text().await.unwrap(), "h3");
        } else {
            let error = result.unwrap_err();
            assert!(
                matches!(
                    error.http_protocol(),
                    Some(aioduct::HttpProtocolError::Http3StreamReset {
                        code: aioduct::HttpProtocolError::H3_VERSION_FALLBACK,
                        ..
                    })
                ),
                "{error:?}"
            );
        }
    }
    for error in [&strict, &forwarded] {
        assert!(
            matches!(
                error.http_protocol(),
                Some(aioduct::HttpProtocolError::Http3StreamReset {
                    code: aioduct::HttpProtocolError::H3_VERSION_FALLBACK,
                    ..
                })
            ),
            "{error:?}"
        );
    }
    assert_eq!((h3.requests(), tcp.requests()), (7, 1));
}

#[tokio::test]
async fn invalid_outgoing_h3_host_preserves_the_connection_and_alt_svc() {
    let (quic, h3, release) = version_fallback_h3_server(FallbackScope::Stream).await;
    let (addr, tcp, _) = alt_svc_tcp_server(quic.port(), &[b"http/1.1"]).await;
    let client = alt_svc_builder().build().unwrap();
    let url = format!("https://{addr}/authority");
    seed_alt_svc(&client, &url).await;
    let sibling = client
        .get(&format!("https://{addr}/events"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(sibling.version(), Version::HTTP_3);

    let authority = http::HeaderValue::from_str(&addr.to_string()).unwrap();
    for hosts in [
        vec!["other.example".parse().unwrap()],
        vec!["".parse().unwrap()],
        vec![authority.clone(), authority.clone()],
    ] {
        let mut headers = http::HeaderMap::new();
        for value in hosts {
            headers.append(http::header::HOST, value);
        }
        let error = client
            .get(&url)
            .unwrap()
            .headers(headers)
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::InvalidHeader(_)
            ),
            "{error:?}"
        );
    }
    let valid = client
        .get(&url)
        .unwrap()
        .header(http::header::HOST, authority)
        .send()
        .await
        .unwrap();
    assert_eq!(valid.version(), Version::HTTP_3);
    assert_eq!(valid.text().await.unwrap(), "h3");
    release.notify_one();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), sibling.text())
            .await
            .unwrap()
            .unwrap(),
        "data: after\n\n"
    );
    assert_eq!((h3.connections(), h3.requests(), tcp.requests()), (1, 2, 1));
}

#[tokio::test]
async fn ambiguous_h3_connection_failure_is_terminal_and_preserves_alt_svc() {
    let (h3_addr, h3_counter) = closing_h3_server(0x102).await;
    let (tcp_addr, tcp_counter, _) = alt_svc_tcp_server(h3_addr.port(), &[b"http/1.1"]).await;
    let client = alt_svc_builder().build().unwrap();
    let url = format!("https://127.0.0.1:{}/close", tcp_addr.port());
    seed_alt_svc(&client, &url).await;

    let error = client.get(&url).unwrap().send().await.unwrap_err();
    assert!(error.to_string().contains("HTTP/3"), "{error:?}");

    let next = client
        .get(&format!("https://{tcp_addr}/ok"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(next.version(), http::Version::HTTP_3);
    assert_eq!(next.text().await.unwrap(), "h3");
    assert_eq!((h3_counter.connections(), h3_counter.requests()), (2, 2));
    assert_eq!(tcp_counter.requests(), 1);
}

#[tokio::test]
async fn peer_close_codes_reach_the_caller_and_preserve_the_advertisement() {
    for warm in [false, true] {
        for code in [0x100, 0x21, 0xdead, 0x102] {
            let (h3_addr, h3) = closing_h3_server(code).await;
            let (tcp_addr, tcp, tcp_uploads) =
                alt_svc_tcp_server(h3_addr.port(), &[b"http/1.1"]).await;
            let client = alt_svc_builder().build().unwrap();
            let origin = format!("https://{tcp_addr}");
            let next = format!("{origin}/ok");
            seed_alt_svc(&client, &next).await;
            if warm {
                let response = client.get(&next).unwrap().send().await.unwrap();
                assert_eq!(response.version(), Version::HTTP_3);
                assert_eq!(response.text().await.unwrap(), "h3");
            }

            let body = aioduct::body::StreamingBody::new(Full::new(Bytes::from_static(
                b"one-shot upload",
            )));
            let error = client
                .post(&format!("{origin}/close"))
                .unwrap()
                .body_stream(body)
                .send()
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error.http_protocol(),
                    Some(aioduct::HttpProtocolError::Http3Connection {
                        origin: aioduct::PeerOrigin::Remote,
                        code: Some(error_code),
                        ..
                    }) if *error_code == u64::from(code)
                ),
                "{error:?}"
            );

            let response = client.get(&next).unwrap().send().await.unwrap();
            assert_eq!(
                response.version(),
                Version::HTTP_3,
                "code={code:#x}, warm={warm}"
            );
            assert_eq!(response.text().await.unwrap(), "h3");
            assert_eq!(h3.connections(), 2);
            assert_eq!(h3.requests(), 2 + usize::from(warm));
            assert_eq!(tcp.requests(), 1);
            assert_eq!(tcp_uploads.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn always_h3_connect_failure_does_not_fall_back_to_tcp() {
    let (tcp_listener, silent_udp) = bind_tcp_and_udp().await;
    let (tcp_addr, _, tcp_counter) = aioduct_test_server::tls::tls_server_on_listener(
        tcp_listener,
        &[b"http/1.1"],
        |_request| async {
            Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from_static(b"tcp"))))
        },
    )
    .await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .http3_config(super::loopback_quic_config())
        .connect_timeout(Duration::from_millis(100))
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    let error = client
        .get(&format!("https://127.0.0.1:{}/strict", tcp_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap_err();

    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::ConnectTimeout
        ),
        "{error:?}"
    );
    let mut packet = [0; 1500];
    assert!(
        tokio::time::timeout(Duration::from_secs(1), silent_udp.recv(&mut packet))
            .await
            .expect("QUIC did not send an initial packet to the reserved UDP port")
            .unwrap()
            > 0
    );
    assert_eq!((tcp_counter.connections(), tcp_counter.requests()), (0, 0));
    drop(silent_udp);
}

struct UntrustedAltSvcPeers {
    untrusted_h3: SocketAddr,
    h3_count: aioduct_test_server::ConnectionCounter,
    tcp_addr: SocketAddr,
    tcp_cert: rustls::pki_types::CertificateDer<'static>,
    tcp_count: aioduct_test_server::ConnectionCounter,
}

impl UntrustedAltSvcPeers {
    async fn start() -> Self {
        let (untrusted_h3, _untrusted_cert, h3_count) = aioduct_test_server::h3::h3_server().await;
        let h3_port = untrusted_h3.port();
        let (tcp_addr, tcp_cert, tcp_count) =
            aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], move |_req| async move {
                Ok::<_, Infallible>(
                    http::Response::builder()
                        .header(ALT_SVC, format!(r#"h3=":{h3_port}""#))
                        .body(Full::new(Bytes::from_static(b"tcp")))
                        .unwrap(),
                )
            })
            .await;
        Self {
            untrusted_h3,
            h3_count,
            tcp_addr,
            tcp_cert,
            tcp_count,
        }
    }
}

//= references/rfc/rfc7838.txt#section-2.1
//= type=test
//# Clients MUST have reasonable assurances that the alternative service
//# is under control of and valid for the whole origin.  This mitigates
//# the attack described in Section 9.2.
//
//= references/rfc/rfc7838.txt#section-2.4
//= type=test
//# Furthermore, if the connection to the alternative service fails or is
//# unresponsive, the client MAY fall back to using the origin or another
//# alternative service.  Note, however, that this could be the basis of
//# a downgrade attack, thus losing any enhanced security properties of
//# the alternative service.
//
//= references/rfc/rfc9114.txt#section-3.1
//= type=test
//# Upon receiving a
//# server certificate in the TLS handshake, the client MUST verify that
//# the certificate is an acceptable match for the URI's origin server
//# using the process described in Section 4.3.4 of [HTTP].  If the
//# certificate cannot be verified with respect to the URI's origin
//# server, the client MUST NOT consider the server authoritative for
//# that origin.
async fn check_unmanaged_alt_svc_does_not_downgrade_to_tcp_on_tls_certificate_error<
    R: RuntimePoll,
    C: ConnectorSend + Default,
>(
    peers: UntrustedAltSvcPeers,
) {
    let h3_port = peers.untrusted_h3.port();
    let untrusted_h3 = peers.untrusted_h3;
    let tcp_addr = peers.tcp_addr;
    let tls = RustlsConnector::new(aioduct_test_server::tls::make_client_config(
        &peers.tcp_cert,
    ));
    let client = HttpEngine::<R, C>::builder()
        .tls(tls)
        .alt_svc_h3(true)
        .http3_config(super::loopback_quic_config())
        .resolver(move |req: ResolveRequest| async move {
            let addr = if req.port == h3_port {
                untrusted_h3
            } else {
                tcp_addr
            };
            Ok(vec![addr])
        })
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let url = format!("https://localhost:{}/test", tcp_addr.port());
    let seed = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(seed.version(), Version::HTTP_11);
    seed.bytes().await.unwrap();

    // Second request uses Alt-Svc -> untrusted H3 cert must fail closed with TLS error,
    // NEVER silently downgrading to TCP.
    let err = client.get(&url).unwrap().send().await.unwrap_err();
    assert!(
        err.is_tls(),
        "untrusted Alt-Svc peer must surface TLS error without TCP downgrade, got {err:?}"
    );
    assert_eq!(
        (peers.tcp_count.requests(), peers.h3_count.requests()),
        (1, 0)
    );
}

#[tokio::test]
async fn tokio_unmanaged_alt_svc_does_not_downgrade_to_tcp_on_tls_certificate_error() {
    let peers = UntrustedAltSvcPeers::start().await;
    check_unmanaged_alt_svc_does_not_downgrade_to_tcp_on_tls_certificate_error::<
        TokioRuntime,
        TcpConnector,
    >(peers)
    .await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_unmanaged_alt_svc_does_not_downgrade_to_tcp_on_tls_certificate_error() {
    let host = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let peers = host.block_on(UntrustedAltSvcPeers::start());
    smol::block_on(
        check_unmanaged_alt_svc_does_not_downgrade_to_tcp_on_tls_certificate_error::<
            SmolRuntime,
            smol_rt::TcpConnector,
        >(peers),
    );
}

#[tokio::test]
async fn tokio_unmanaged_quic_happy_eyeballs_stops_on_fatal_tls_error_without_dialing_second_ip() {
    let (untrusted_h3, _bad_cert, _) = aioduct_test_server::h3::h3_server().await;
    let (trusted_h3, good_cert, trusted_count) = aioduct_test_server::h3::h3_server().await;
    let tls = RustlsConnector::new(aioduct_test_server::tls::make_client_config(&good_cert));
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(tls)
        .http3(true)
        .http3_config(super::loopback_quic_config())
        .resolve_to_addrs("localhost", &[untrusted_h3, trusted_h3])
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let err = client
        .get("https://localhost/check")
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(
        err.is_tls(),
        "expected fatal QUIC TLS certificate error, got {err:?}"
    );
    assert_eq!(
        trusted_count.connections(),
        0,
        "fatal TLS handshake error on first IP must not fall through to second IP"
    );
}

//= references/rfc/rfc7838.txt#section-2.3
//= type=test
//# A client MUST NOT use a TLS-based alternative service unless the
//# client supports TLS Server Name Indication (SNI).
//
//= references/rfc/rfc9114.txt#section-3.2
//= type=test
//# HTTP/3 clients MUST support a mechanism to indicate the
//# target host to the server during the TLS handshake.  If the server is
//# identified by a domain name ([DNS-TERMS]), clients MUST send the
//# Server Name Indication (SNI; [RFC6066]) TLS extension unless an
//# alternative mechanism to indicate the target host is used.
async fn check_tls_sni_false_rejects_alt_svc_at_build_and_domain_h3_before_dns_while_allowing_ip_literal<
    R: RuntimePoll,
    C: ConnectorSend + Default,
>(
    h3_addr: SocketAddr,
    h3_count: aioduct_test_server::ConnectionCounter,
) {
    for err in [
        HttpEngine::<R, C>::builder()
            .tls(RustlsConnector::danger_accept_invalid_certs())
            .alt_svc_h3(true)
            .tls_sni(false)
            .build()
            .expect_err("alt_svc_h3(true) + tls_sni(false) must fail build per RFC 7838 §2.3"),
        HttpEngine::<R, C>::builder()
            .tls(RustlsConnector::danger_accept_invalid_certs())
            .http3(true)
            .alt_svc_h3(true)
            .tls_sni(false)
            .build()
            .expect_err(
                "http3(true) + alt_svc_h3(true) + tls_sni(false) must fail build per RFC 7838 §2.3",
            ),
    ] {
        assert!(
            matches!(
                err,
                AioductError::InvalidConfig {
                    field: "tls_sni",
                    ..
                }
            ),
            "{err:?}"
        );
    }

    let dns_lookups = Arc::new(AtomicUsize::new(0));
    let dns_lookups_resolver = Arc::clone(&dns_lookups);
    let client = HttpEngine::<R, C>::builder()
        .tls(RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .tls_sni(false)
        .http3_config(super::loopback_quic_config())
        .resolver(move |_req: ResolveRequest| {
            dns_lookups_resolver.fetch_add(1, Ordering::SeqCst);
            async move { Ok(vec![h3_addr]) }
        })
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let domain_err = client
        .get(&format!("https://domain.example:{}/", h3_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(
            domain_err.inner().unwrap_or(&domain_err),
            AioductError::InvalidConfig {
                field: "tls_sni",
                ..
            }
        ),
        "domain-name H3 with tls_sni(false) must fail closed per RFC 9114 §3.2: {domain_err:?}"
    );
    assert_eq!(
        dns_lookups.load(Ordering::SeqCst),
        0,
        "domain-name H3 with tls_sni(false) must fail closed before DNS resolution"
    );
    assert_eq!(h3_count.connections(), 0);

    // IP literals do not identify the server by a domain name, so HTTP/3 still works.
    let ip_resp = client
        .get(&format!("https://{h3_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ip_resp.version(), Version::HTTP_3);
    ip_resp.bytes().await.unwrap();
    assert_eq!(h3_count.requests(), 1);
}

#[tokio::test]
async fn tokio_tls_sni_false_rejects_alt_svc_at_build_and_domain_h3_before_dns_while_allowing_ip_literal()
 {
    let (h3_addr, _, h3_count) = aioduct_test_server::h3::h3_server().await;
    check_tls_sni_false_rejects_alt_svc_at_build_and_domain_h3_before_dns_while_allowing_ip_literal::<
        TokioRuntime,
        TcpConnector,
    >(h3_addr, h3_count)
    .await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_tls_sni_false_rejects_alt_svc_at_build_and_domain_h3_before_dns_while_allowing_ip_literal()
{
    let host = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (h3_addr, _, h3_count) = host.block_on(aioduct_test_server::h3::h3_server());
    smol::block_on(
        check_tls_sni_false_rejects_alt_svc_at_build_and_domain_h3_before_dns_while_allowing_ip_literal::<
            SmolRuntime,
            smol_rt::TcpConnector,
        >(h3_addr, h3_count),
    );
}

//= references/rfc/rfc9114.txt#section-3.1
//= type=test
//# Connectivity problems (e.g., blocking UDP) can result in a failure to
//# establish a QUIC connection; clients SHOULD attempt to use TCP-based
//# versions of HTTP in this case.
#[tokio::test]
async fn tokio_finite_cap_unmanaged_alt_svc_connect_timeout_falls_back_to_tcp() {
    let silent_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent_udp.local_addr().unwrap().port();
    let (tcp_addr, tcp_count, _) = alt_svc_tcp_server(silent_port, &[b"http/1.1"]).await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(RustlsConnector::danger_accept_invalid_certs())
        .alt_svc_h3(true)
        .http3_config(super::loopback_quic_config())
        .pool_max_connections_per_key(1)
        .pool_max_waiters(4)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .connect_timeout(Duration::from_millis(200))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let url = format!("https://{tcp_addr}/test");
    let seed = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(seed.version(), Version::HTTP_11);
    seed.bytes().await.unwrap();

    // Two concurrent requests share the single finite-cap H3 slot against a
    // blackholed UDP peer: both the dialer and the queued waiter hit
    // ConnectTimeout and fall back to TCP cleanly (draining bodies inside the
    // join so the single HTTP/1.1 TCP connection is released for the waiter).
    let fetch = || async {
        let resp = client.get(&url).unwrap().send().await?;
        let version = resp.version();
        let body = resp.text().await?;
        Ok::<_, AioductError>((version, body))
    };
    let (r1, r2) = tokio::join!(fetch(), fetch());
    let (v1, b1) = r1.expect("first finite-cap Alt-Svc request must fall back to TCP");
    let (v2, b2) = r2.expect("queued finite-cap Alt-Svc waiter must fall back to TCP");
    assert_eq!((v1, b1.as_str()), (Version::HTTP_11, "tcp"));
    assert_eq!((v2, b2.as_str()), (Version::HTTP_11, "tcp"));
    assert_eq!(tcp_count.requests(), 3);
    drop(silent_udp);
}
