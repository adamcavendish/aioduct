//! Exercise the public load-balancing opt-in against real QUIC and TLS peers.

use std::convert::Infallible;
use std::io::ErrorKind;
use std::net::Ipv6Addr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use aioduct::body::StreamingBody;
use aioduct::tls::RustlsConnector;
use aioduct::{
    AddressFamily, AioductError, Certificate, NoEndpointsReason, RetryConfig, TokioClient,
};
use aioduct_test_server::ConnectionCounter;
use aioduct_test_server::h3::{
    bind_tcp_and_udp, h3_server, h3_server_on_socket, h3_server_streaming,
    h3_server_streaming_on_socket, h3_server_streaming_on_socket_with_transport, h3_server_with,
};
use aioduct_test_server::tls::tls_server_on_listener;
use bytes::Bytes;
use futures_util::future::join_all;
use futures_util::{poll, stream};
use h3::error::Code;
use http::header::{ALT_SVC, HOST, LOCATION};
use http::{Request, Response, StatusCode, Version};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use quinn::TransportConfig;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Notify;
use tokio::task::yield_now;
use tokio::time::timeout;
use tokio::{join, select, spawn};

use super::loopback_quic_config;

fn assert_isolated(error: &AioductError) {
    assert!(
        matches!(
            error.inner().unwrap_or(error),
            AioductError::NoAvailableEndpoints {
                reason: NoEndpointsReason::AllIsolated
            }
        ),
        "{error:?}"
    );
}

async fn dual_stack_sockets() -> (UdpSocket, UdpSocket) {
    let mut busy = Vec::new();
    for _ in 0..64 {
        let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        match UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).await {
            Ok(v6) => return (v4, v6),
            Err(err) if err.kind() == ErrorKind::AddrInUse => busy.push(v4),
            Err(err) => panic!("failed to bind IPv6 UDP socket on port {port}: {err}"),
        }
    }
    panic!("failed to reserve a dual-stack UDP port after 64 attempts");
}

#[tokio::test]
async fn tokio_managed_h3_rotates_and_reuses_for_explicit_and_preferred_requests() {
    let reply = |req: Request<()>, _: Bytes| {
        let authority = req.uri().authority().unwrap().to_string();
        (StatusCode::OK, Bytes::from(authority))
    };
    let (v4, v6) = dual_stack_sockets().await;
    let (a, cert_a, first) = h3_server_on_socket(v4.into_std().unwrap(), reply).await;
    let (b, cert_b, second) = h3_server_on_socket(v6.into_std().unwrap(), reply).await;
    let origin = format!("localhost:{}", a.port());
    let tls = RustlsConnector::with_extra_roots(&[
        Certificate::from_der(cert_a.to_vec()),
        Certificate::from_der(cert_b.to_vec()),
    ]);
    for cap in [0, 2] {
        first.reset();
        second.reset();
        let client = TokioClient::builder()
            .tls(tls.clone())
            .http3(true)
            .unwrap()
            .client_side_load_balancing(Default::default())
            .resolve_to_addrs("localhost", &[a, b])
            .pool_max_connections_per_key(cap)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        for index in 0..6 {
            let request = client.get(&format!("https://{origin}/")).unwrap();
            let request = if index % 3 == 0 {
                request.version(Version::HTTP_3)
            } else {
                request
            };
            let response = request.send().await.unwrap();
            assert_eq!(response.version(), Version::HTTP_3);
            assert_eq!(response.text().await.unwrap(), origin);
        }
        assert_eq!(client.pool_stats().checkout_hits, 4);
        for peer in [&first, &second] {
            assert_eq!((peer.connections(), peer.requests()), (1, 3));
        }
    }
}

#[tokio::test]
async fn tokio_managed_h3_races_a_silent_preferred_address_before_submitting_once() {
    let (v4, sink) = dual_stack_sockets().await;
    let (a, cert, peer) =
        h3_server_on_socket(v4.into_std().unwrap(), |_, body| (StatusCode::OK, body)).await;
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
            cert.to_vec(),
        )]))
        .http3(true)
        .unwrap()
        .http3_config(loopback_quic_config())
        .client_side_load_balancing(Default::default())
        .resolve_to_addrs("localhost", &[a, sink.local_addr().unwrap()])
        .address_family(AddressFamily::PreferIpv6)
        .pool_max_connections_per_key(2)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut send = pin!(
        client
            .post("https://localhost/")
            .unwrap()
            .body("once")
            .send()
    );
    let mut packet = [0; 2048];
    select! {
        result = &mut send => panic!("POST skipped silent preferred address: {result:?}"),
        size = sink.recv(&mut packet) => assert!(size.unwrap() > 0),
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(260)).await;
    tokio::time::resume();
    let response = send.await.unwrap();
    assert_eq!(response.remote_addr(), Some(a));
    assert_eq!(response.text().await.unwrap(), "once");
    assert_eq!(peer.requests(), 1);
}

#[tokio::test]
async fn tokio_managed_h3_forward_uses_upstream_tls_and_fresh_transport_for_streaming_body() {
    let (addr, cert, peer) = h3_server_with(|req, body| {
        let authority = req.uri().authority().unwrap();
        (
            StatusCode::OK,
            Bytes::from(format!("{authority}:{}", String::from_utf8_lossy(&body))),
        )
    })
    .await;
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
            cert.to_vec(),
        )]))
        .http3(true)
        .unwrap()
        .client_side_load_balancing(Default::default())
        .resolve("localhost", addr)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    client
        .get("https://localhost/warm")
        .unwrap()
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let frames = stream::iter([Ok::<_, Infallible>(Frame::data(Bytes::from_static(
        b"once",
    )))]);
    let request = Request::post("/upload")
        .header(HOST, "downstream.test")
        .body(StreamBody::new(frames))
        .unwrap();
    let response = client
        .forward(request)
        .upstream("https://localhost/")
        .preserve_host()
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "downstream.test:once");
    assert_eq!((peer.connections(), peer.requests()), (2, 2));
}

// One logical origin with TCP and QUIC on the same host and effective port.
async fn advertise(listener: TcpListener, alpn: &[&[u8]]) -> (Certificate, ConnectionCounter) {
    let port = listener.local_addr().unwrap().port();
    let (_, cert, peer) = tls_server_on_listener(listener, alpn, move |req| async move {
        let status = if req.uri().path() == "/misdirected" {
            StatusCode::MISDIRECTED_REQUEST
        } else {
            StatusCode::OK
        };
        let field = match req.uri().path() {
            "/other-host" => format!("h3=\"other.test:{port}\""),
            "/other-port" => "h3=\":1\"".to_owned(),
            "/mixed" => format!("h3=\":1\", h3=\"LOCALHOST:{port}\""),
            "/expire" => format!("h3=\":{port}\"; ma=2"),
            "/clear" => "clear".to_owned(),
            _ => format!("h3=\":{port}\""),
        };
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Ok(Response::builder()
            .status(status)
            .header(ALT_SVC, field)
            .body(Full::new(body))
            .unwrap())
    })
    .await;
    (Certificate::from_der(cert.to_vec()), peer)
}

#[tokio::test]
async fn tokio_managed_h3_ignores_foreign_advertisements_and_selects_a_later_direct_service() {
    let (listener, udp) = bind_tcp_and_udp().await;
    let (addr, cert, quic) = h3_server_on_socket(udp.into_std().unwrap(), |_, _| {
        (StatusCode::OK, Bytes::new())
    })
    .await;
    let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[
            tcp_cert,
            Certificate::from_der(cert.to_vec()),
        ]))
        .alt_svc_h3(true)
        .unwrap()
        .client_side_load_balancing(Default::default())
        .resolve("localhost", addr)
        .resolve("other.test", addr)
        .pool_max_connections_per_key(1)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let get = |path: &str| {
        client
            .get(&format!("https://localhost:{}{path}", addr.port()))
            .unwrap()
    };
    for path in ["/other-port", "/other-host", "/mixed"] {
        let response = get(path).send().await.unwrap();
        assert_eq!(response.version(), Version::HTTP_2);
        response.bytes().await.unwrap();
        if path == "/other-host" {
            // A foreign service must neither redirect required H3 nor cause a reroute loop.
            let direct = get("/required")
                .version(Version::HTTP_3)
                .send()
                .await
                .unwrap();
            assert_eq!(direct.version(), Version::HTTP_3);
            direct.bytes().await.unwrap();
        }
    }
    assert_eq!(
        get("/auto").send().await.unwrap().version(),
        Version::HTTP_3
    );
    assert_eq!((tcp.connections(), tcp.requests()), (1, 3));
    assert_eq!((quic.connections(), quic.requests()), (1, 2));
}

#[tokio::test]
async fn tokio_managed_h3_certificate_failure_does_not_retry_over_tcp() {
    let (listener, udp) = bind_tcp_and_udp().await;
    let (addr, _, quic) = h3_server_on_socket(udp.into_std().unwrap(), |_, _| {
        (StatusCode::OK, Bytes::new())
    })
    .await;
    let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[tcp_cert]))
        .client_side_load_balancing(Default::default())
        .alt_svc_h3(true)
        .unwrap()
        .resolve("localhost", addr)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/", addr.port());
    client
        .get(&url)
        .unwrap()
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let error = client.get(&url).unwrap().send().await.unwrap_err();
    assert_eq!(error.remote_addr(), Some(addr));
    assert!(
        matches!(
            error.http_protocol(),
            Some(aioduct::HttpProtocolError::QuicTransport {
                origin: aioduct::PeerOrigin::Local,
                error_code,
                ..
            }) if (0x100..0x200).contains(error_code)
        ),
        "{error:?}"
    );
    assert_eq!((tcp.requests(), quic.requests()), (1, 0));
    let error = client
        .get(&url)
        .unwrap()
        .version(Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert_isolated(&error);
    let response = client
        .get(&url)
        .unwrap()
        .version(Version::HTTP_2)
        .send()
        .await
        .unwrap();
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!((tcp.requests(), quic.requests()), (2, 0));
}

#[tokio::test]
async fn tokio_managed_h3_connect_timeout_falls_back_on_the_tcp_key_only_for_auto() {
    let connect_timeout = Duration::from_millis(400);
    let (listener, sink) = bind_tcp_and_udp().await;
    let addr = sink.local_addr().unwrap();
    let (cert, peer) = advertise(listener, &[b"h2"]).await;
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[cert]))
        .client_side_load_balancing(Default::default())
        .alt_svc_h3(true)
        .unwrap()
        .http3_config(loopback_quic_config())
        .resolve("localhost", addr)
        .pool_max_connections_per_key(1)
        .connect_timeout(connect_timeout)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/", addr.port());
    client
        .get(&url)
        .unwrap()
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mut packet = [0; 2048];
    let mut first = pin!(client.get(&url).unwrap().version(Version::HTTP_3).send());
    select! {
        result = &mut first => panic!("explicit H3 finished before sending packet: {result:?}"),
        size = sink.recv(&mut packet) => assert!(size.unwrap() > 0),
    }
    tokio::time::pause();
    tokio::time::advance(connect_timeout + Duration::from_millis(10)).await;
    let error = first.await.unwrap_err();
    tokio::time::resume();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            AioductError::ConnectTimeout
        ),
        "{error:?}"
    );
    assert_eq!(peer.requests(), 1);
    // The previous failed QUIC dial owns the only slot through disposal.
    timeout(Duration::from_secs(3), async {
        while client.pool_stats().connections != 1 {
            yield_now().await;
        }
    })
    .await
    .unwrap();
    // Discard any remaining datagrams from the completed explicit attempt.
    while sink.try_recv(&mut packet).is_ok() {}
    let started = tokio::time::Instant::now();
    let mut send = pin!(client.post(&url).unwrap().body("once").send());
    select! {
        result = &mut send => panic!("POST skipped the QUIC attempt: {result:?}"),
        packet = sink.recv(&mut packet) => assert!(packet.unwrap() > 0),
    }
    assert_eq!(peer.requests(), 1);
    tokio::time::pause();
    tokio::time::advance(connect_timeout + Duration::from_millis(10)).await;
    tokio::time::resume();
    let response = send.await.unwrap();
    assert!(started.elapsed() >= connect_timeout);
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!(response.text().await.unwrap(), "once");
    assert_eq!((peer.connections(), peer.requests()), (1, 2));
    let error = client
        .get(&url)
        .unwrap()
        .version(Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert_isolated(&error);
    let response = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!((peer.connections(), peer.requests()), (1, 3));
}

#[tokio::test]
async fn tokio_managed_h3_recovery_publishes_one_sender_before_waking_followers() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let client = TokioClient::builder()
        .tls(RustlsConnector::danger_accept_invalid_certs())
        .client_side_load_balancing(Default::default())
        .http3(true)
        .unwrap()
        .http3_config(loopback_quic_config())
        .resolve("localhost", addr)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/", addr.port());
    let mut packet = [0; 2048];
    for _ in 0..2 {
        let mut get = pin!(
            client
                .get(&url)
                .unwrap()
                .connect_timeout(Duration::from_millis(150))
                .send()
        );
        select! {
            result = &mut get => panic!("H3 attempt finished before UDP send: {result:?}"),
            size = socket.recv(&mut packet) => assert!(size.unwrap() > 0),
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(160)).await;
        let error = get.await.unwrap_err();
        tokio::time::resume();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                AioductError::ConnectTimeout
            ),
            "{error:?}"
        );
    }
    let error = client.get(&url).unwrap().send().await.unwrap_err();
    assert_isolated(&error);

    // Start the real QUIC peer only after both timed-out handshakes.
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(260)).await;
    tokio::time::resume();
    while socket.try_recv(&mut [0; 2048]).is_ok() {}
    let (_, _, peer) = h3_server_on_socket(socket.into_std().unwrap(), |_, _| {
        (StatusCode::OK, Bytes::from_static(b"recovered"))
    })
    .await;
    let requests = (0..10).map(|_| client.get(&url).unwrap().send());
    for result in join_all(requests).await {
        assert_eq!(result.unwrap().text().await.unwrap(), "recovered");
    }
    assert_eq!((peer.connections(), peer.requests()), (1, 10));
    assert_eq!(client.pool_stats().waiters, 0);
}

#[tokio::test]
async fn tokio_managed_h3_setup_timeout_before_control_stream_falls_back_once() {
    let run = async |cap: usize| {
        let (listener, udp) = bind_tcp_and_udp().await;
        let mut transport = TransportConfig::default();
        // QUIC can finish the handshake but H3 cannot open its control stream.
        transport
            .max_concurrent_uni_streams(0u32.into())
            .initial_rtt(Duration::from_millis(10));
        let (addr, cert, quic) = h3_server_streaming_on_socket_with_transport(
            udp.into_std().unwrap(),
            |_, _, _| async { panic!("submitted a request without the H3 control stream") },
            Arc::new(transport),
        )
        .await;
        let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
        let client = TokioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[
                tcp_cert,
                Certificate::from_der(cert.to_vec()),
            ]))
            .client_side_load_balancing(Default::default())
            .alt_svc_h3(true)
            .unwrap()
            .pool_connection_wait_timeout(Duration::from_secs(3))
            .pool_max_connections_per_key(cap)
            .http3_config(
                loopback_quic_config()
                    .keep_alive_interval(None)
                    .max_idle_timeout(Some(Duration::from_millis(180))),
            )
            .connect_timeout(Duration::from_secs(3))
            .resolve("localhost", addr)
            .timeout(Duration::from_secs(5))
            .retry(RetryConfig::default().max_retries(0))
            .build()
            .unwrap();
        let url = format!("https://localhost:{}/", addr.port());
        client
            .get(&url)
            .unwrap()
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let body = StreamingBody::new(Full::new(Bytes::from_static(b"once")));
        let response = client
            .post(&url)
            .unwrap()
            .body_stream(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.version(), Version::HTTP_2);
        assert_eq!(response.text().await.unwrap(), "once");
        assert_eq!((tcp.connections(), tcp.requests()), (1, 2));
        assert_eq!((quic.connections(), quic.requests()), (1, 0));
        // The same loss on a required H3 route preserves the peer and error.
        let error = client
            .get(&url)
            .unwrap()
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap_err();
        assert_eq!(error.remote_addr(), Some(addr), "{error:?}");
        assert!(error.is_timeout(), "{error:?}");
        assert!(
            matches!(
                error.http_protocol(),
                Some(aioduct::HttpProtocolError::Timeout {
                    version: Some(aioduct::HttpProtocolVersion::Http3),
                    ..
                })
            ),
            "{error:?}"
        );
        assert_eq!((tcp.requests(), quic.requests()), (2, 0));
    };
    tokio::join!(run(0), run(1));
}

#[tokio::test]
async fn tokio_managed_h3_only_auto_connect_timeout_can_leave_the_queue_for_tcp() {
    let (listener, udp) = bind_tcp_and_udp().await;
    let release = Arc::new(Notify::new());
    let gate = release.clone();
    let (addr, cert, quic) =
        h3_server_streaming_on_socket(udp.into_std().unwrap(), move |_, mut stream| {
            let gate = gate.clone();
            async move {
                stream.send_response(Response::new(())).await.unwrap();
                stream.send_data(Bytes::from_static(b"held")).await.unwrap();
                gate.notified().await;
                stream.finish().await.unwrap();
            }
        })
        .await;
    let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[
            tcp_cert,
            Certificate::from_der(cert.to_vec()),
        ]))
        .client_side_load_balancing(Default::default())
        .alt_svc_h3(true)
        .unwrap()
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_millis(800))
        .resolve("localhost", addr)
        .timeout(Duration::from_secs(5))
        .retry(RetryConfig::default().max_retries(0))
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/", addr.port());
    let get = || client.get(&url).unwrap();
    get().send().await.unwrap().bytes().await.unwrap();
    let held = get().send().await.unwrap();
    assert_eq!(held.version(), Version::HTTP_3);
    let short = Duration::from_millis(300);
    tokio::time::pause();
    let error = get()
        .version(Version::HTTP_3)
        .connect_timeout(short)
        .send()
        .await
        .unwrap_err();
    tokio::time::resume();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            AioductError::ConnectTimeout
        ),
        "{error:?}"
    );
    tokio::time::pause();
    let error = get()
        .connect_timeout(Duration::from_secs(3))
        .send()
        .await
        .unwrap_err();
    tokio::time::resume();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            AioductError::PoolWaitTimeout
        ),
        "{error:?}"
    );
    assert_eq!(tcp.requests(), 1);
    let body = StreamingBody::new(Full::new(Bytes::from_static(b"once")));
    let mut post = pin!(
        client
            .post(&url)
            .unwrap()
            .connect_timeout(short)
            .body_stream(body)
            .send()
    );
    assert!(poll!(post.as_mut()).is_pending());
    assert_eq!(client.pool_stats().waiters, 1);
    tokio::time::pause();
    tokio::time::advance(short + Duration::from_millis(5)).await;
    tokio::time::resume();
    let response = post.await.unwrap();
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!(response.text().await.unwrap(), "once");
    assert_eq!(client.pool_stats().waiters, 0);
    release.notify_one();
    assert_eq!(held.text().await.unwrap(), "held");
    assert_eq!((tcp.connections(), tcp.requests()), (1, 2));
    assert_eq!((quic.connections(), quic.requests()), (1, 1));
}

#[tokio::test]
async fn tokio_managed_h3_respects_explicit_tcp_versions_and_upgrade() {
    let (listener, udp) = bind_tcp_and_udp().await;
    let (addr, cert, quic) = h3_server_on_socket(udp.into_std().unwrap(), |_, _| {
        (StatusCode::OK, Bytes::new())
    })
    .await;
    let (tcp_cert, tcp) = advertise(listener, &[b"h2", b"http/1.1"]).await;
    let tls = RustlsConnector::with_extra_roots(&[tcp_cert, Certificate::from_der(cert.to_vec())]);
    for prefer in [false, true] {
        let client = TokioClient::builder()
            .tls(tls.clone())
            .client_side_load_balancing(Default::default())
            .http3(prefer)
            .unwrap()
            .alt_svc_h3(true)
            .unwrap()
            .resolve("localhost", addr)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("https://localhost:{}/", addr.port());
        let get = || client.get(&url).unwrap();
        if !prefer {
            get().send().await.unwrap().bytes().await.unwrap();
        }
        for (request, expected) in [
            (get().version(Version::HTTP_2), Version::HTTP_2),
            (get().version(Version::HTTP_11), Version::HTTP_11),
            (get().upgrade(), Version::HTTP_11),
            (get(), Version::HTTP_3),
        ] {
            let response = request.send().await.unwrap();
            assert_eq!(response.version(), expected);
            response.bytes().await.unwrap();
        }
    }
    assert_eq!((tcp.requests(), quic.requests()), (7, 2));
}

#[tokio::test]
async fn tokio_managed_h3_421_rejects_the_advertised_route_even_on_a_warm_direct_sender() {
    let (listener, udp) = bind_tcp_and_udp().await;
    let (addr, cert, quic) = h3_server_on_socket(udp.into_std().unwrap(), |req, _| {
        let status = if req.uri().path() == "/reject" {
            StatusCode::MISDIRECTED_REQUEST
        } else {
            StatusCode::OK
        };
        (status, Bytes::new())
    })
    .await;
    let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[
            tcp_cert,
            Certificate::from_der(cert.to_vec()),
        ]))
        .client_side_load_balancing(Default::default())
        .alt_svc_h3(true)
        .unwrap()
        .resolve("localhost", addr)
        .timeout(Duration::from_secs(5))
        .retry(RetryConfig::default().max_retries(0))
        .build()
        .unwrap();
    let get = |path: &str| {
        client
            .get(&format!("https://localhost:{}{path}", addr.port()))
            .unwrap()
    };
    for (request, version, status) in [
        (
            get("/warm").version(Version::HTTP_3),
            Version::HTTP_3,
            StatusCode::OK,
        ),
        (
            get("/misdirected"),
            Version::HTTP_2,
            StatusCode::MISDIRECTED_REQUEST,
        ),
        (get("/seed"), Version::HTTP_2, StatusCode::OK),
        (
            get("/reject"),
            Version::HTTP_3,
            StatusCode::MISDIRECTED_REQUEST,
        ),
        (get("/next"), Version::HTTP_2, StatusCode::OK),
    ] {
        let response = request.send().await.unwrap();
        assert_eq!((response.version(), response.status()), (version, status));
        response.bytes().await.unwrap();
    }
    assert_eq!(
        (tcp.requests(), quic.connections(), quic.requests()),
        (3, 1, 2)
    );
}

#[tokio::test]
async fn tokio_managed_h3_route_loss_wakes_a_silent_handshake() {
    for path in ["/clear", "/expire"] {
        let (listener, sink) = bind_tcp_and_udp().await;
        let addr = sink.local_addr().unwrap();
        let (cert, peer) = advertise(listener, &[b"h2"]).await;
        let client = TokioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[cert]))
            .http3_config(loopback_quic_config())
            .client_side_load_balancing(Default::default())
            .alt_svc_h3(true)
            .unwrap()
            .resolve("localhost", addr)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap();
        let origin = format!("https://localhost:{}", addr.port());
        // Start the clearing request on H2 before the upgrade is advertised.
        // Hold its upload so the response arrives during the QUIC handshake.
        let release = Arc::new(Notify::new());
        let clear = if path == "/clear" {
            let url = format!("{origin}/clear");
            let client = client.clone();
            let gate = release.clone();
            let task = spawn(async move {
                let body = StreamBody::new(stream::once(async move {
                    gate.notified().await;
                    Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"clear")))
                }));
                client
                    .post(&url)
                    .unwrap()
                    .body_stream(StreamingBody::new(body))
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            });
            timeout(Duration::from_secs(3), async {
                while peer.requests() == 0 {
                    yield_now().await;
                }
            })
            .await
            .unwrap();
            Some(task)
        } else {
            None
        };
        let seed = if path == "/expire" { path } else { "/seed" };
        client
            .get(&format!("{origin}{seed}"))
            .unwrap()
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        // The request must progress without the peer sending a single datagram.
        let post = spawn({
            let client = client.clone();
            let url = format!("{origin}/post");
            async move { client.post(&url).unwrap().body("once").send().await }
        });
        assert!(
            timeout(Duration::from_secs(3), sink.recv(&mut [0; 2048]))
                .await
                .unwrap()
                .unwrap()
                > 0
        );
        assert_eq!(peer.requests(), if clear.is_some() { 2 } else { 1 });
        if let Some(clear) = clear {
            release.notify_one();
            assert_eq!(clear.await.unwrap(), "clear");
        } else {
            tokio::time::pause();
            tokio::time::advance(Duration::from_millis(2050)).await;
            tokio::time::resume();
        }
        let response = post.await.unwrap().unwrap();
        assert_eq!(response.version(), Version::HTTP_2);
        assert_eq!(response.text().await.unwrap(), "once");
        assert_eq!(peer.requests(), if path == "/clear" { 3 } else { 2 });
    }
}

#[tokio::test]
async fn tokio_managed_h3_version_fallback_can_borrow_only_the_origins_idle_h1() {
    let (listener, udp) = bind_tcp_and_udp().await;
    let (addr, cert, quic) =
        h3_server_streaming_on_socket(udp.into_std().unwrap(), |_, mut stream| async move {
            stream.stop_stream(Code::H3_VERSION_FALLBACK);
        })
        .await;
    let (tcp_cert, tcp) = advertise(listener, &[b"http/1.1"]).await;
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[
            tcp_cert,
            Certificate::from_der(cert.to_vec()),
        ]))
        .client_side_load_balancing(Default::default())
        .alt_svc_h3(true)
        .unwrap()
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::ZERO)
        .resolve("localhost", addr)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let get = |path: &str| {
        client
            .get(&format!("https://localhost:{}{path}", addr.port()))
            .unwrap()
    };
    for request in [
        get("/seed"),
        get("/explicit").version(Version::HTTP_11),
        get("/upgrade").upgrade(),
        get("/clear"),
        get("/after"),
    ] {
        let response = request.send().await.unwrap();
        assert_eq!(response.version(), Version::HTTP_11);
        response.bytes().await.unwrap();
    }
    assert_eq!(
        (tcp.connections(), tcp.requests(), quic.requests()),
        (1, 5, 1)
    );
}

#[tokio::test]
async fn tokio_managed_h3_rechecks_the_advertisement_before_a_queued_dial() {
    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let signal = arrived.clone();
    let gate = release.clone();
    let (listener, udp) = bind_tcp_and_udp().await;
    let (addr, cert, quic) =
        h3_server_streaming_on_socket(udp.into_std().unwrap(), move |_, mut stream| {
            let signal = signal.clone();
            let gate = gate.clone();
            async move {
                signal.notify_one();
                gate.notified().await;
                stream
                    .send_response(
                        Response::builder()
                            .header(ALT_SVC, "clear")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
            }
        })
        .await;
    let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[
            tcp_cert,
            Certificate::from_der(cert.to_vec()),
        ]))
        .client_side_load_balancing(Default::default())
        .alt_svc_h3(true)
        .unwrap()
        .http3_config(loopback_quic_config())
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .resolve("localhost", addr)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/", addr.port());
    client
        .get(&url)
        .unwrap()
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let clear = spawn({
        let client = client.clone();
        let url = url.clone();
        async move { client.get(&url).unwrap().send().await }
    });
    timeout(Duration::from_secs(3), arrived.notified())
        .await
        .unwrap();
    let body = StreamingBody::new(Full::new(Bytes::from_static(b"once")));
    let request = client.post(&url).unwrap().body_stream(body).send();
    let unblock = async {
        while client.pool_stats().waiters != 1 {
            yield_now().await;
        }
        release.notify_one();
        clear.await.unwrap().unwrap().bytes().await.unwrap();
    };
    let (result, ()) = timeout(Duration::from_secs(5), async { join!(request, unblock) })
        .await
        .unwrap();
    let response = result.unwrap();
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!(response.text().await.unwrap(), "once");
    assert_eq!((tcp.connections(), tcp.requests()), (1, 2));
    assert_eq!((quic.connections(), quic.requests()), (1, 1));
}

#[tokio::test]
async fn tokio_managed_h3_cross_origin_redirect_drops_the_pin_and_reselects_the_target() {
    let (a, _, first) = h3_server().await;
    let (b, _, second) = h3_server().await;
    let (pinned, _, pin) = h3_server_streaming(|_, mut stream| async move {
        let redirect = Response::builder()
            .status(StatusCode::FOUND)
            .header(LOCATION, "https://target.test/next")
            .body(())
            .unwrap();
        stream.send_response(redirect).await.unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let client = TokioClient::builder()
        .danger_accept_invalid_certs()
        .http3(true)
        .unwrap()
        .client_side_load_balancing(Default::default())
        .resolve_to_addrs("target.test", &[a, b])
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for _ in 0..2 {
        let response = client
            .get("https://source.test/")
            .unwrap()
            .force_addr(pinned)
            .send()
            .await
            .unwrap();
        assert_eq!(response.version(), Version::HTTP_3);
        response.bytes().await.unwrap();
    }
    assert_eq!(
        (pin.requests(), first.requests(), second.requests()),
        (2, 1, 1)
    );
}
