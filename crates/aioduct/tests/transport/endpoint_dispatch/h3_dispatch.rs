//! Exercise the public load-balancing opt-in against real QUIC and TLS peers
//! across all three native runtimes.

use std::io::ErrorKind;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use aioduct::{AioductError, Certificate, Http3Config, NoEndpointsReason};
use aioduct_test_server::ConnectionCounter;
use aioduct_test_server::tls::tls_server_on_listener;
use http::header::ALT_SVC;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use smol::channel;
use tokio::net::{TcpListener, UdpSocket};

use super::peers;

fn loopback_quic_config() -> Http3Config {
    Http3Config::new().initial_rtt(Duration::from_millis(10))
}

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
            "/expire" => format!("h3=\":{port}\"; ma=1"),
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

async fn recv_one_udp_on_peers(socket: Arc<UdpSocket>) -> usize {
    let (tx, rx) = channel::bounded(1);
    peers().spawn(async move {
        let mut buf = [0u8; 2048];
        let res = socket.recv(&mut buf).await;
        drop(socket);
        let _ = tx.send(res).await;
    });
    rx.recv().await.unwrap().unwrap()
}

macro_rules! h3_dispatch_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod http3 {
                use std::convert::Infallible;
                use std::pin::pin;
                use std::sync::Arc;
                use std::time::{Duration, Instant};

                use aioduct::body::StreamingBody;
                use aioduct::runtime::$runtime;
                use aioduct::tls::RustlsConnector;
                use aioduct::{
                    $client as Client, AddressFamily, AioductError, Certificate, RetryConfig,
                    RuntimeCompletion,
                };
                use aioduct_test_server::h3::{
                    Code, TransportConfig, bind_tcp_and_udp, h3_server, h3_server_on_socket,
                    h3_server_streaming, h3_server_streaming_on_socket,
                    h3_server_streaming_on_socket_with_transport, h3_server_with,
                };
                use bytes::Bytes;
                use futures_util::future::{join, join_all};
                use futures_util::{FutureExt, poll, stream};
                use http::header::{ALT_SVC, HOST, LOCATION};
                use http::{Request, Response, StatusCode, Version};
                use http_body::Frame;
                use http_body_util::{Full, StreamBody};
                use smol::channel;
                use tokio::net::UdpSocket;
                use tokio::sync::Notify;

                use super::super::super::{
                    advertise, assert_isolated, dual_stack_sockets, loopback_quic_config,
                    recv_one_udp_on_peers,
                };
                use super::super::super::super::h3::{SilentUdpSink, with_timeout};
                use super::super::super::super::peers;

                #[test]
                fn managed_h3_rotates_and_reuses_for_explicit_and_preferred_requests() {
                    let reply = |req: Request<()>, _: Bytes| {
                        let authority = req.uri().authority().unwrap().to_string();
                        (StatusCode::OK, Bytes::from(authority))
                    };
                    let (a, cert_a, first, b, cert_b, second) = peers().block_on(async {
                        let (v4, v6) = dual_stack_sockets().await;
                        let (a, cert_a, first) =
                            h3_server_on_socket(v4.into_std().unwrap(), reply).await;
                        let (b, cert_b, second) =
                            h3_server_on_socket(v6.into_std().unwrap(), reply).await;
                        (a, cert_a, first, b, cert_b, second)
                    });
                    let origin = format!("localhost:{}", a.port());
                    let tls = RustlsConnector::with_extra_roots(&[
                        Certificate::from_der(cert_a.to_vec()),
                        Certificate::from_der(cert_b.to_vec()),
                    ]);

                    $runtime::block_on(async {
                        for cap in [0, 2] {
                            first.reset();
                            second.reset();
                            let client = Client::builder()
                                .tls(tls.clone())
                                .http3(aioduct::Http3Mode::Strict)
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
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_races_a_silent_preferred_address_before_submitting_once() {
                    let (a, cert, peer, sink) = peers().block_on(async {
                        let (v4, sink) = dual_stack_sockets().await;
                        let (a, cert, peer) = h3_server_on_socket(
                            v4.into_std().unwrap(),
                            |_, body| (StatusCode::OK, body),
                        )
                        .await;
                        (a, cert, peer, SilentUdpSink::from_socket(sink))
                    });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                                cert.to_vec(),
                            )]))
                            .http3(aioduct::Http3Mode::Strict)
                            .http3_config(loopback_quic_config())
                            .client_side_load_balancing(Default::default())
                            .resolve_to_addrs("localhost", &[a, sink.addr()])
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
                                .fuse()
                        );
                        let mut packet = pin!(sink.recv().fuse());
                        futures_util::select_biased! {
                            size = packet => assert!(size > 0),
                            result = send => panic!("POST skipped silent preferred address: {result:?}"),
                        }
                        let response = send.await.unwrap();
                        assert_eq!(response.remote_addr(), Some(a));
                        assert_eq!(response.text().await.unwrap(), "once");
                        assert_eq!(peer.requests(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_forward_uses_upstream_tls_and_fresh_transport_for_streaming_body() {
                    let (addr, cert, peer) = peers().block_on(async {
                        h3_server_with(|req, body| {
                            let authority = req.uri().authority().unwrap();
                            (
                                StatusCode::OK,
                                Bytes::from(format!(
                                    "{authority}:{}",
                                    String::from_utf8_lossy(&body)
                                )),
                            )
                        })
                        .await
                    });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
                                cert.to_vec(),
                            )]))
                            .http3(aioduct::Http3Mode::Strict)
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
                        let frames = stream::iter([Ok::<_, Infallible>(Frame::data(
                            Bytes::from_static(b"once"),
                        ))]);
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
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_ignores_foreign_advertisements_and_selects_a_later_direct_service() {
                    let (addr, cert, quic, tcp_cert, tcp) = peers().block_on(async {
                        let (listener, udp) = bind_tcp_and_udp().await;
                        let (addr, cert, quic) =
                            h3_server_on_socket(udp.into_std().unwrap(), |_, _| {
                                (StatusCode::OK, Bytes::new())
                            })
                            .await;
                        let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
                        (addr, cert, quic, tcp_cert, tcp)
                    });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(RustlsConnector::with_extra_roots(&[
                                tcp_cert,
                                Certificate::from_der(cert.to_vec()),
                            ]))
                            .http3(aioduct::Http3Mode::AltSvc)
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
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_certificate_failure_does_not_retry_over_tcp() {
                    let (addr, quic, tcp_cert, tcp) = peers().block_on(async {
                        let (listener, udp) = bind_tcp_and_udp().await;
                        let (addr, _, quic) =
                            h3_server_on_socket(udp.into_std().unwrap(), |_, _| {
                                (StatusCode::OK, Bytes::new())
                            })
                            .await;
                        let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
                        (addr, quic, tcp_cert, tcp)
                    });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(RustlsConnector::with_extra_roots(&[tcp_cert]))
                            .client_side_load_balancing(Default::default())
                            .http3(aioduct::Http3Mode::AltSvc)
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
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_connect_timeout_falls_back_on_the_tcp_key_only_for_auto() {
                    let connect_timeout = Duration::from_millis(200);
                    let (addr, cert, peer, sink) = peers().block_on(async {
                        let (listener, sink) = bind_tcp_and_udp().await;
                        let addr = sink.local_addr().unwrap();
                        let (cert, peer) = advertise(listener, &[b"h2"]).await;
                        (addr, cert, peer, SilentUdpSink::from_socket(sink))
                    });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(RustlsConnector::with_extra_roots(&[cert]))
                            .client_side_load_balancing(Default::default())
                            .http3(aioduct::Http3Mode::AltSvc)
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
                        let mut first = pin!(
                            client
                                .get(&url)
                                .unwrap()
                                .version(Version::HTTP_3)
                                .send()
                                .fuse()
                        );
                        let mut packet = pin!(sink.recv().fuse());
                        futures_util::select_biased! {
                            size = packet => assert!(size > 0),
                            result = first => panic!("explicit H3 finished before sending packet: {result:?}"),
                        }
                        let error = first.await.unwrap_err();
                        assert!(
                            matches!(
                                error.inner().unwrap_or(&error),
                                AioductError::ConnectTimeout
                            ),
                            "{error:?}"
                        );
                        assert_eq!(peer.requests(), 1);
                        // The previous failed QUIC dial owns the only slot through disposal.
                        with_timeout::<$runtime, _>(Duration::from_secs(3), async {
                            while client.pool_stats().connections != 1 {
                                $runtime::sleep(Duration::from_millis(1)).await;
                            }
                        })
                        .await;
                        // Discard any remaining datagrams from the completed explicit attempt.
                        sink.drain();
                        let started = Instant::now();
                        let mut send = pin!(client.post(&url).unwrap().body("once").send().fuse());
                        let mut packet = pin!(sink.recv().fuse());
                        futures_util::select_biased! {
                            size = packet => assert!(size > 0),
                            result = send => panic!("POST skipped the QUIC attempt: {result:?}"),
                        }
                        assert_eq!(peer.requests(), 1);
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
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_recovery_publishes_one_sender_before_waking_followers() {
                    let socket = Arc::new(
                        peers().block_on(async { UdpSocket::bind("127.0.0.1:0").await.unwrap() }),
                    );
                    let addr = socket.local_addr().unwrap();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(RustlsConnector::danger_accept_invalid_certs())
                            .client_side_load_balancing(Default::default())
                            .http3(aioduct::Http3Mode::Strict)
                            .http3_config(loopback_quic_config())
                            .resolve("localhost", addr)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let url = format!("https://localhost:{}/", addr.port());
                        for _ in 0..2 {
                            let mut get = pin!(
                                client
                                    .get(&url)
                                    .unwrap()
                                    .connect_timeout(Duration::from_millis(150))
                                    .send()
                                    .fuse()
                            );
                            let mut packet = pin!(recv_one_udp_on_peers(Arc::clone(&socket)).fuse());
                            futures_util::select_biased! {
                                size = packet => assert!(size > 0),
                                result = get => panic!("H3 attempt finished before UDP send: {result:?}"),
                            }
                            let error = get.await.unwrap_err();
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
                        $runtime::sleep(Duration::from_millis(270)).await;
                        let raw_socket = Arc::try_unwrap(socket).unwrap();
                        while raw_socket.try_recv(&mut [0; 2048]).is_ok() {}
                        let std_socket = raw_socket.into_std().unwrap();
                        let (tx, rx) = channel::bounded(1);
                        peers().spawn(async move {
                            let (_, _, peer) = h3_server_on_socket(std_socket, |_, _| {
                                (StatusCode::OK, Bytes::from_static(b"recovered"))
                            })
                            .await;
                            let _ = tx.send(peer).await;
                        });
                        let peer = rx.recv().await.unwrap();

                        let requests = (0..10).map(|_| client.get(&url).unwrap().send());
                        for result in join_all(requests).await {
                            assert_eq!(result.unwrap().text().await.unwrap(), "recovered");
                        }
                        assert_eq!((peer.connections(), peer.requests()), (1, 10));
                        assert_eq!(client.pool_stats().waiters, 0);
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_setup_timeout_before_control_stream_falls_back_once() {
                    for cap in [0, 1] {
                        let (addr, cert, quic, tcp_cert, tcp) = peers().block_on(async {
                            let (listener, udp) = bind_tcp_and_udp().await;
                            let mut transport = TransportConfig::default();
                            // QUIC can finish the handshake but H3 cannot open its control stream.
                            transport
                                .max_concurrent_uni_streams(0u32.into())
                                .initial_rtt(Duration::from_millis(10));
                            let (addr, cert, quic) = h3_server_streaming_on_socket_with_transport(
                                udp.into_std().unwrap(),
                                |_, _, _| async {
                                    panic!("submitted a request without the H3 control stream")
                                },
                                Arc::new(transport),
                            )
                            .await;
                            let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
                            (addr, cert, quic, tcp_cert, tcp)
                        });

                        $runtime::block_on(async {
                            let client = Client::builder()
                                .tls(RustlsConnector::with_extra_roots(&[
                                    tcp_cert,
                                    Certificate::from_der(cert.to_vec()),
                                ]))
                                .client_side_load_balancing(Default::default())
                                .http3(aioduct::Http3Mode::AltSvc)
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
                        })
                        .unwrap();
                    }
                }

                #[test]
                fn managed_h3_only_auto_connect_timeout_can_leave_the_queue_for_tcp() {
                    let release = Arc::new(Notify::new());
                    let gate = release.clone();
                    let (addr, cert, quic, tcp_cert, tcp) = peers().block_on(async {
                        let (listener, udp) = bind_tcp_and_udp().await;
                        let (addr, cert, quic) = h3_server_streaming_on_socket(
                            udp.into_std().unwrap(),
                            move |_, mut stream| {
                                let gate = gate.clone();
                                async move {
                                    stream.send_response(Response::new(())).await.unwrap();
                                    stream
                                        .send_data(Bytes::from_static(b"held"))
                                        .await
                                        .unwrap();
                                    gate.notified().await;
                                    stream.finish().await.unwrap();
                                }
                            },
                        )
                        .await;
                        let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
                        (addr, cert, quic, tcp_cert, tcp)
                    });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(RustlsConnector::with_extra_roots(&[
                                tcp_cert,
                                Certificate::from_der(cert.to_vec()),
                            ]))
                            .client_side_load_balancing(Default::default())
                            .http3(aioduct::Http3Mode::AltSvc)
                            .pool_max_connections_per_key(1)
                            .pool_max_in_flight_requests_per_connection(1)
                            .pool_connection_wait_timeout(Duration::from_millis(450))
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
                        let short = Duration::from_millis(180);
                        let error = get()
                            .version(Version::HTTP_3)
                            .connect_timeout(short)
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                error.inner().unwrap_or(&error),
                                AioductError::ConnectTimeout
                            ),
                            "{error:?}"
                        );
                        let error = get()
                            .connect_timeout(Duration::from_secs(3))
                            .send()
                            .await
                            .unwrap_err();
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
                        let response = post.await.unwrap();
                        assert_eq!(response.version(), Version::HTTP_2);
                        assert_eq!(response.text().await.unwrap(), "once");
                        assert_eq!(client.pool_stats().waiters, 0);
                        release.notify_one();
                        assert_eq!(held.text().await.unwrap(), "held");
                        assert_eq!((tcp.connections(), tcp.requests()), (1, 2));
                        assert_eq!((quic.connections(), quic.requests()), (1, 1));
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_respects_explicit_tcp_versions_and_upgrade() {
                    let (addr, cert, quic, tcp_cert, tcp) = peers().block_on(async {
                        let (listener, udp) = bind_tcp_and_udp().await;
                        let (addr, cert, quic) =
                            h3_server_on_socket(udp.into_std().unwrap(), |_, _| {
                                (StatusCode::OK, Bytes::new())
                            })
                            .await;
                        let (tcp_cert, tcp) = advertise(listener, &[b"h2", b"http/1.1"]).await;
                        (addr, cert, quic, tcp_cert, tcp)
                    });
                    let tls = RustlsConnector::with_extra_roots(&[
                        tcp_cert,
                        Certificate::from_der(cert.to_vec()),
                    ]);

                    $runtime::block_on(async {
                        for mode in [aioduct::Http3Mode::AltSvc, aioduct::Http3Mode::Strict] {
                            let client = Client::builder()
                                .tls(tls.clone())
                                .client_side_load_balancing(Default::default())
                                .http3(mode)
                                .resolve("localhost", addr)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();
                            let url = format!("https://localhost:{}/", addr.port());
                            let get = || client.get(&url).unwrap();
                            if mode == aioduct::Http3Mode::AltSvc {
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
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_421_rejects_the_advertised_route_even_on_a_warm_direct_sender() {
                    let (addr, cert, quic, tcp_cert, tcp) = peers().block_on(async {
                        let (listener, udp) = bind_tcp_and_udp().await;
                        let (addr, cert, quic) =
                            h3_server_on_socket(udp.into_std().unwrap(), |req, _| {
                                let status = if req.uri().path() == "/reject" {
                                    StatusCode::MISDIRECTED_REQUEST
                                } else {
                                    StatusCode::OK
                                };
                                (status, Bytes::new())
                            })
                            .await;
                        let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
                        (addr, cert, quic, tcp_cert, tcp)
                    });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(RustlsConnector::with_extra_roots(&[
                                tcp_cert,
                                Certificate::from_der(cert.to_vec()),
                            ]))
                            .client_side_load_balancing(Default::default())
                            .http3(aioduct::Http3Mode::AltSvc)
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
                            assert_eq!(
                                (response.version(), response.status()),
                                (version, status)
                            );
                            response.bytes().await.unwrap();
                        }
                        assert_eq!(
                            (tcp.requests(), quic.connections(), quic.requests()),
                            (3, 1, 2)
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_route_loss_wakes_a_silent_handshake() {
                    for path in ["/clear", "/expire"] {
                        let (addr, cert, peer, sink) = peers().block_on(async {
                            let (listener, sink) = bind_tcp_and_udp().await;
                            let addr = sink.local_addr().unwrap();
                            let (cert, peer) = advertise(listener, &[b"h2"]).await;
                            (addr, cert, peer, SilentUdpSink::from_socket(sink))
                        });

                        $runtime::block_on(with_timeout::<$runtime, _>(Duration::from_secs(6), async {
                            let client = Client::builder()
                                .tls(RustlsConnector::with_extra_roots(&[cert]))
                                .http3_config(loopback_quic_config())
                                .client_side_load_balancing(Default::default())
                                .http3(aioduct::Http3Mode::AltSvc)
                                .resolve("localhost", addr)
                                .connect_timeout(Duration::from_secs(10))
                                .timeout(Duration::from_secs(4))
                                .build()
                                .unwrap();
                            let origin = format!("https://localhost:{}", addr.port());

                            if path == "/clear" {
                                // Start the clearing request on H2 before the upgrade is advertised.
                                // Hold its upload so the response arrives during the QUIC handshake.
                                let release = Arc::new(Notify::new());
                                let gate = release.clone();
                                let clear_url = format!("{origin}/clear");
                                let clear_fut = async {
                                    let body = StreamBody::new(stream::once(async move {
                                        gate.notified().await;
                                        Ok::<_, Infallible>(Frame::data(Bytes::from_static(
                                            b"clear",
                                        )))
                                    }));
                                    client
                                        .post(&clear_url)
                                        .unwrap()
                                        .body_stream(StreamingBody::new(body))
                                        .send()
                                        .await
                                        .unwrap()
                                        .bytes()
                                        .await
                                        .unwrap()
                                };
                                let driver_fut = async {
                                    with_timeout::<$runtime, _>(Duration::from_secs(3), async {
                                        while peer.requests() == 0 {
                                            $runtime::sleep(Duration::from_millis(1)).await;
                                        }
                                    })
                                    .await;
                                    client
                                        .get(&format!("{origin}/seed"))
                                        .unwrap()
                                        .send()
                                        .await
                                        .unwrap()
                                        .bytes()
                                        .await
                                        .unwrap();
                                    let post_url = format!("{origin}/post");
                                    let mut post = pin!(
                                        client.post(&post_url).unwrap().body("once").send().fuse()
                                    );
                                    let mut packet = pin!(sink.recv().fuse());
                                    futures_util::select_biased! {
                                        size = packet => assert!(size > 0),
                                        result = post => panic!("POST finished before QUIC dial: {result:?}"),
                                    }
                                    assert_eq!(peer.requests(), 2);
                                    release.notify_one();
                                    let response = post.await.unwrap();
                                    assert_eq!(response.version(), Version::HTTP_2);
                                    assert_eq!(response.text().await.unwrap(), "once");
                                };
                                let (cleared, ()) = join(clear_fut, driver_fut).await;
                                assert_eq!(cleared, "clear");
                                assert_eq!(peer.requests(), 3);
                            } else {
                                client
                                    .get(&format!("{origin}/expire"))
                                    .unwrap()
                                    .send()
                                    .await
                                    .unwrap()
                                    .bytes()
                                    .await
                                    .unwrap();
                                // The request must progress without the peer sending a single datagram.
                                let post_url = format!("{origin}/post");
                                let mut post = pin!(
                                    client.post(&post_url).unwrap().body("once").send().fuse()
                                );
                                let mut packet = pin!(sink.recv().fuse());
                                futures_util::select_biased! {
                                    size = packet => assert!(size > 0),
                                    result = post => panic!("POST finished before QUIC dial: {result:?}"),
                                }
                                assert_eq!(peer.requests(), 1);
                                let response = post.await.unwrap();
                                assert_eq!(response.version(), Version::HTTP_2);
                                assert_eq!(response.text().await.unwrap(), "once");
                                assert_eq!(peer.requests(), 2);
                            }
                        }))
                        .unwrap();
                    }
                }

                #[test]
                fn managed_h3_version_fallback_can_borrow_only_the_origins_idle_h1() {
                    let (addr, cert, quic, tcp_cert, tcp) = peers().block_on(async {
                        let (listener, udp) = bind_tcp_and_udp().await;
                        let (addr, cert, quic) = h3_server_streaming_on_socket(
                            udp.into_std().unwrap(),
                            |_, mut stream| async move {
                                stream.stop_stream(Code::H3_VERSION_FALLBACK);
                            },
                        )
                        .await;
                        let (tcp_cert, tcp) = advertise(listener, &[b"http/1.1"]).await;
                        (addr, cert, quic, tcp_cert, tcp)
                    });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .tls(RustlsConnector::with_extra_roots(&[
                                tcp_cert,
                                Certificate::from_der(cert.to_vec()),
                            ]))
                            .client_side_load_balancing(Default::default())
                            .http3(aioduct::Http3Mode::AltSvc)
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
                    })
                    .unwrap();
                }

                #[test]
                fn managed_h3_rechecks_the_advertisement_before_a_queued_dial() {
                    let arrived = Arc::new(Notify::new());
                    let release = Arc::new(Notify::new());
                    let signal = arrived.clone();
                    let gate = release.clone();
                    let (addr, cert, quic, tcp_cert, tcp) = peers().block_on(async {
                        let (listener, udp) = bind_tcp_and_udp().await;
                        let (addr, cert, quic) = h3_server_streaming_on_socket(
                            udp.into_std().unwrap(),
                            move |_, mut stream| {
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
                            },
                        )
                        .await;
                        let (tcp_cert, tcp) = advertise(listener, &[b"h2"]).await;
                        (addr, cert, quic, tcp_cert, tcp)
                    });

                    $runtime::block_on(with_timeout::<$runtime, _>(Duration::from_secs(6), async {
                        let client = Client::builder()
                            .tls(RustlsConnector::with_extra_roots(&[
                                tcp_cert,
                                Certificate::from_der(cert.to_vec()),
                            ]))
                            .client_side_load_balancing(Default::default())
                            .http3(aioduct::Http3Mode::AltSvc)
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

                        let clear_fut = async {
                            client
                                .get(&url)
                                .unwrap()
                                .send()
                                .await
                                .unwrap()
                                .bytes()
                                .await
                                .unwrap();
                        };
                        let driver_fut = async {
                            with_timeout::<$runtime, _>(Duration::from_secs(3), arrived.notified())
                                .await;
                            let body = StreamingBody::new(Full::new(Bytes::from_static(b"once")));
                            let request = client
                                .post(&url)
                                .unwrap()
                                .body_stream(body)
                                .send();
                            let unblock = async {
                                while client.pool_stats().waiters != 1 {
                                    $runtime::sleep(Duration::from_millis(1)).await;
                                }
                                release.notify_one();
                            };
                            let (result, ()) = join(request, unblock).await;
                            let response = result.unwrap();
                            assert_eq!(response.version(), Version::HTTP_2);
                            assert_eq!(response.text().await.unwrap(), "once");
                        };
                        let ((), ()) = join(clear_fut, driver_fut).await;
                        assert_eq!((tcp.connections(), tcp.requests()), (1, 2));
                        assert_eq!((quic.connections(), quic.requests()), (1, 1));
                    }))
                    .unwrap();
                }

                #[test]
                fn managed_h3_cross_origin_redirect_drops_the_pin_and_reselects_the_target() {
                    let (a, first, b, second, pinned, pin) = peers().block_on(async {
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
                        (a, first, b, second, pinned, pin)
                    });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .danger_accept_invalid_certs()
                            .http3(aioduct::Http3Mode::Strict)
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
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    h3_dispatch_contract!(tokio, TokioRuntime, TokioClient);
    #[cfg(feature = "smol")]
    h3_dispatch_contract!(smol, SmolRuntime, SmolClient);
    #[cfg(feature = "compio")]
    h3_dispatch_contract!(compio, CompioRuntime, CompioClient);
}
