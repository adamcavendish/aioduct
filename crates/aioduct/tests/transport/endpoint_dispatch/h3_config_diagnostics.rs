//! Multi-runtime HTTP/3 configuration, diagnostics, local UDP port binding,
//! and `Http3Mode::Prefer` TCP fallback contract tests across `tokio`, `smol`,
//! and `compio`.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::body::StreamingBody;
use aioduct::tls::RustlsConnector;
use aioduct::{
    AioductError, BlockingRuntime, Certificate, ClientSideLoadBalancingConfig, EngineMode,
    H3UdpSocket, H3UdpSocketFactory, Http3Config, Http3CongestionControl, Http3Mode, HttpEngine,
    HttpProtocolError, NoopObserver, QuicConnectionStats, Resolve, ResolvePlan, ResolveRequest,
    RuntimeCompletion, ServiceBindingAnswer, ServiceBindingPlan, ServiceBindingQuery,
    ServiceEndpoint,
};
use aioduct_test_server::h3::{
    Code, Endpoint, EndpointConfig, HandshakeData, ServerConnection, TokioServerRuntime,
    TransportConfig, bind_tcp_and_udp, h3_server_on_socket, server_config_with_cert,
    server_endpoint,
};
use aioduct_test_server::tls::{install_crypto_provider, tls_server_on_listener};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, UPGRADE};
use http::{Method, Response, StatusCode, Version};
use http_body_util::Full;

use super::peers;

mod contract {
    macro_rules! h3_config_diagnostics {
        ($name:ident, $runtime:ident, $module:ident, $mode:ident) => {
            mod $name {
                mod http3 {
                    use aioduct::runtime::{$module, $runtime};
                    use aioduct::$mode;

                    #[test]
                    fn congestion_control_and_initial_window_round_trip() {
                        super::super::super::check_congestion_control_and_initial_window::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn http3_local_port_binds_exact_udp_port_and_detects_collision() {
                        super::super::super::check_http3_local_port::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn response_quic_stats_for_h3_normal_connect_blocking_and_tcp() {
                        super::super::super::check_response_quic_stats::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn http3_mode_prefer_direct_h3_and_tcp_fallback_semantics() {
                        super::super::super::check_http3_mode_prefer::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn https_service_binding_strict_and_prefer_invariants() {
                        super::super::super::check_https_service_binding_strict_and_prefer::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }

                    #[test]
                    fn http3_ip_literal_rejects_wrong_ip_san_and_dns_only_san() {
                        super::super::super::check_http3_ip_literal_san_verification::<
                            $runtime,
                            $module::TcpConnector,
                            $mode,
                        >();
                    }
                }
            }
        };
    }

    #[cfg(feature = "tokio")]
    h3_config_diagnostics!(tokio, TokioRuntime, tokio_rt, SendMode);
    #[cfg(feature = "smol")]
    h3_config_diagnostics!(smol, SmolRuntime, smol_rt, SendMode);
    #[cfg(feature = "compio")]
    h3_config_diagnostics!(compio, CompioRuntime, compio_rt, LocalMode);
}

fn loopback_quic_config() -> Http3Config {
    Http3Config::new().initial_rtt(Duration::from_millis(10))
}

fn loopback_server_transport() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    Arc::new(transport)
}

fn assert_valid_quic_stats(stats: &QuicConnectionStats) {
    assert!(
        stats.current_mtu() >= 1200,
        "expected QUIC MTU >= 1200, got {}",
        stats.current_mtu()
    );
    assert!(stats.cwnd() > 0, "expected positive QUIC cwnd");
    assert!(
        stats.sent_packets() > 0,
        "expected at least one QUIC packet sent"
    );
    assert!(
        stats.udp_tx().datagrams() > 0,
        "expected positive UDP TX datagrams"
    );
    assert!(stats.udp_tx().bytes() > 0, "expected positive UDP TX bytes");
    assert!(stats.udp_tx().ios() > 0, "expected positive UDP TX IOs");
    assert!(
        stats.udp_rx().datagrams() > 0,
        "expected positive UDP RX datagrams"
    );
    assert!(stats.udp_rx().bytes() > 0, "expected positive UDP RX bytes");
    assert!(stats.udp_rx().ios() > 0, "expected positive UDP RX IOs");
}

// ── 1. Congestion control & initial congestion window ────────────────────────

fn check_congestion_control_and_initial_window<R, C, M>()
where
    R: RuntimeCompletion + BlockingRuntime,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    install_crypto_provider();
    let server_rt = peers();
    let (addr, cert_der, _counter) = server_rt.block_on(async {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        h3_server_on_socket(udp, |req, _| {
            (StatusCode::OK, Bytes::from(req.uri().path().to_owned()))
        })
        .await
    });
    let tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(cert_der.to_vec())]);
    let url = format!("https://localhost:{}/cc-ok", addr.port());

    R::block_on(async {
        for algo in [
            Http3CongestionControl::Cubic,
            Http3CongestionControl::Bbr,
            Http3CongestionControl::NewReno,
        ] {
            let client = HttpEngine::<R, C, NoopObserver, M>::builder()
                .tls(tls.clone())
                .http3(Http3Mode::Strict)
                .http3_config(
                    loopback_quic_config()
                        .congestion_control(algo)
                        .initial_congestion_window(65_536),
                )
                .resolve("localhost", addr)
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();

            let resp = client.get(&url).unwrap().send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "algo={algo:?}");
            assert_eq!(resp.version(), Version::HTTP_3, "algo={algo:?}");
            let stats = *resp
                .quic_stats()
                .expect("HTTP/3 response must carry QuicConnectionStats");
            assert_valid_quic_stats(&stats);
            assert!(
                stats.cwnd() >= 65_536,
                "expected cwnd >= 65536 for {algo:?} with initial_congestion_window(65536), got {}",
                stats.cwnd()
            );
            assert_eq!(resp.text().await.unwrap(), "/cc-ok");
        }
    })
    .unwrap();
}

// ── 2. Fixed local HTTP/3 UDP port & custom factory SocketAddr ───────────────

fn check_http3_local_port<R, C, M>()
where
    R: RuntimeCompletion + BlockingRuntime,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    install_crypto_provider();
    let server_rt = peers();
    let observed_peer_addr = Arc::new(Mutex::new(None::<SocketAddr>));
    let observed_peer_addr_srv = Arc::clone(&observed_peer_addr);
    let (addr, cert_der, server_task) = server_rt.block_on(async move {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (endpoint, cert_der) = server_endpoint(udp, loopback_server_transport());
        let addr = endpoint.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let Ok(conn) = incoming.await else { continue };
                let observed = Arc::clone(&observed_peer_addr_srv);
                tokio::spawn(async move {
                    *observed.lock().unwrap() = Some(conn.remote_address());
                    let Ok(mut h3) = ServerConnection::new(conn).await else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3.accept().await {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            break;
                        };
                        tokio::spawn(async move {
                            while stream.recv_data().await.unwrap_or(None).is_some() {}
                            let _ = stream
                                .send_response(
                                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                )
                                .await;
                            let _ = stream.send_data(Bytes::from_static(b"port-ok")).await;
                            let _ = stream.finish().await;
                        });
                    }
                });
            }
        });
        (addr, cert_der, task)
    });
    let tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(cert_der.to_vec())]);
    let url = format!("https://localhost:{}/port", addr.port());

    // Pick a free loopback UDP port and bind the client to that exact port.
    let mut bound_client = None;
    let mut chosen_port = 0u16;
    for _ in 0..16 {
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        match HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls.clone())
            .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .http3_local_port(port)
            .http3(Http3Mode::Strict)
            .http3_config(loopback_quic_config())
            .resolve("localhost", addr)
            .timeout(Duration::from_secs(5))
            .build()
        {
            Ok(client) => {
                chosen_port = port;
                bound_client = Some(client);
                break;
            }
            Err(AioductError::Io(ref io_err)) if io_err.kind() == io::ErrorKind::AddrInUse => {
                continue;
            }
            Err(other) => panic!("unexpected error binding fixed http3_local_port: {other:?}"),
        }
    }
    let client = bound_client.expect("failed to acquire a free loopback UDP port after 16 tries");

    // A second client requesting the same fixed (127.0.0.1, chosen_port) must fail
    // eagerly at build() with AddrInUse while the first client holds the socket.
    let collision_err = HttpEngine::<R, C, NoopObserver, M>::builder()
        .tls(tls.clone())
        .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .http3_local_port(chosen_port)
        .http3(Http3Mode::Strict)
        .build()
        .expect_err("duplicate fixed http3_local_port must fail build()");
    assert!(
        matches!(
            collision_err,
            AioductError::Io(ref io_err) if io_err.kind() == io::ErrorKind::AddrInUse
        ),
        "expected Io(AddrInUse) on fixed port collision, got {collision_err:?}"
    );

    // Custom H3UdpSocketFactory::bind_shared receives the exact SocketAddr (IP + port).
    struct RecordingFactory {
        seen: Mutex<Vec<SocketAddr>>,
    }
    impl H3UdpSocketFactory for RecordingFactory {
        fn bind_shared(&self, local: SocketAddr) -> io::Result<Arc<dyn H3UdpSocket>> {
            self.seen.lock().unwrap().push(local);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "recorded requested SocketAddr",
            ))
        }
        fn bind_exclusive(
            &self,
            _local: IpAddr,
            _remote: SocketAddr,
        ) -> io::Result<Box<dyn H3UdpSocket>> {
            unreachable!()
        }
    }
    let factory = Arc::new(RecordingFactory {
        seen: Mutex::new(Vec::new()),
    });
    let err = HttpEngine::<R, C, NoopObserver, M>::builder()
        .tls(tls.clone())
        .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .http3_local_port(chosen_port)
        .h3_udp_socket_factory(Arc::clone(&factory))
        .http3(Http3Mode::Strict)
        .build()
        .expect_err("recording factory always returns PermissionDenied");
    assert!(
        matches!(err, AioductError::Io(ref io_err) if io_err.kind() == io::ErrorKind::PermissionDenied)
    );
    assert_eq!(
        *factory.seen.lock().unwrap(),
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            chosen_port
        )]
    );

    // Explicit IPv6 local_address forwards `[::1]:port` to bind_shared.
    let v6_factory = Arc::new(RecordingFactory {
        seen: Mutex::new(Vec::new()),
    });
    let v6_err = HttpEngine::<R, C, NoopObserver, M>::builder()
        .tls(tls.clone())
        .local_address(IpAddr::V6(Ipv6Addr::LOCALHOST))
        .http3_local_port(chosen_port)
        .h3_udp_socket_factory(Arc::clone(&v6_factory))
        .http3(Http3Mode::Strict)
        .build()
        .expect_err("recording factory always returns PermissionDenied");
    assert!(
        matches!(v6_err, AioductError::Io(ref io_err) if io_err.kind() == io::ErrorKind::PermissionDenied)
    );
    assert_eq!(
        *v6_factory.seen.lock().unwrap(),
        vec![SocketAddr::new(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            chosen_port
        )]
    );

    // Unset local_address (dual-stack) passes both `0.0.0.0:port` and `[::]:port`
    // to bind_shared when the first family fails with AddrNotAvailable.
    struct DualStackRecordingFactory {
        seen: Mutex<Vec<SocketAddr>>,
    }
    impl H3UdpSocketFactory for DualStackRecordingFactory {
        fn bind_shared(&self, local: SocketAddr) -> io::Result<Arc<dyn H3UdpSocket>> {
            self.seen.lock().unwrap().push(local);
            Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "family unavailable",
            ))
        }
        fn bind_exclusive(
            &self,
            _local: IpAddr,
            _remote: SocketAddr,
        ) -> io::Result<Box<dyn H3UdpSocket>> {
            unreachable!()
        }
    }
    let dual_factory = Arc::new(DualStackRecordingFactory {
        seen: Mutex::new(Vec::new()),
    });
    let _ = HttpEngine::<R, C, NoopObserver, M>::builder()
        .tls(tls)
        .http3_local_port(chosen_port)
        .h3_udp_socket_factory(Arc::clone(&dual_factory))
        .http3(Http3Mode::Strict)
        .build()
        .expect_err("dual-stack factory with both families unavailable must fail");
    assert_eq!(
        *dual_factory.seen.lock().unwrap(),
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), chosen_port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), chosen_port),
        ]
    );

    // Execute the real HTTP/3 request and confirm the server saw our exact client UDP port.
    R::block_on(async {
        let resp = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(resp.text().await.unwrap(), "port-ok");
    })
    .unwrap();
    assert_eq!(
        *observed_peer_addr.lock().unwrap(),
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            chosen_port
        ))
    );
    server_task.abort();
}

// ── 3. Response::quic_stats() across normal, CONNECT, blocking, and TCP ──────

fn check_response_quic_stats<R, C, M>()
where
    R: RuntimeCompletion + BlockingRuntime,
    C: Default + 'static,
    M: EngineMode<R, C, NoopObserver>,
{
    install_crypto_provider();
    let server_rt = peers();
    let (h3_addr, h3_cert, tcp_addr, tcp_cert, server_task) = server_rt.block_on(async {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (endpoint, h3_cert) = server_endpoint(udp, loopback_server_transport());
        let h3_addr = endpoint.local_addr().unwrap();

        let (tcp_listener, _unused_udp) = bind_tcp_and_udp().await;
        let (tcp_addr, tcp_cert, _) =
            tls_server_on_listener(tcp_listener, &[b"h2", b"http/1.1"], |_req| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"tcp-body"))))
            })
            .await;

        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                tokio::spawn(async move {
                    let Ok(mut h3) = ServerConnection::new(conn).await else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3.accept().await {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            break;
                        };
                        tokio::spawn(async move {
                            if *req.method() == Method::CONNECT {
                                if req.headers().contains_key("x-deny") {
                                    let _ = stream
                                        .send_response(
                                            Response::builder()
                                                .status(StatusCode::FORBIDDEN)
                                                .body(())
                                                .unwrap(),
                                        )
                                        .await;
                                    let _ = stream
                                        .send_data(Bytes::from_static(b"connect-denied"))
                                        .await;
                                    let _ = stream.finish().await;
                                } else {
                                    let _ = stream
                                        .send_response(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .body(())
                                                .unwrap(),
                                        )
                                        .await;
                                    let _ = stream.finish().await;
                                }
                                return;
                            }
                            while stream.recv_data().await.unwrap_or(None).is_some() {}
                            let _ = stream
                                .send_response(
                                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                )
                                .await;
                            let _ = stream.send_data(Bytes::from_static(b"h3-body")).await;
                            let _ = stream.finish().await;
                        });
                    }
                });
            }
        });
        (h3_addr, h3_cert, tcp_addr, tcp_cert, task)
    });

    let tls = RustlsConnector::with_extra_roots(&[
        Certificate::from_der(h3_cert.to_vec()),
        Certificate::from_der(tcp_cert.to_vec()),
    ]);
    let h3_url = format!("https://localhost:{}/stats", h3_addr.port());
    let tcp_url = format!("https://localhost:{}/tcp", tcp_addr.port());

    let client = HttpEngine::<R, C, NoopObserver, M>::builder()
        .tls(tls.clone())
        .http3(Http3Mode::Strict)
        .http3_config(loopback_quic_config())
        .resolve("localhost", h3_addr)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    R::block_on(async {
        // 1. Normal HTTP/3 GET carries populated QuicConnectionStats.
        let resp = client.get(&h3_url).unwrap().send().await.unwrap();
        assert_eq!(resp.version(), Version::HTTP_3);
        let stats = *resp
            .quic_stats()
            .expect("HTTP/3 GET response must expose QuicConnectionStats");
        assert_valid_quic_stats(&stats);
        #[cfg(feature = "json")]
        {
            let json = serde_json::to_string(&stats).unwrap();
            let roundtrip: QuicConnectionStats = serde_json::from_str(&json).unwrap();
            assert_eq!(roundtrip, stats);
        }
        assert_eq!(resp.text().await.unwrap(), "h3-body");

        // 2. HTTP/3 CONNECT 200 OK carries populated QuicConnectionStats.
        let connect_ok = client
            .request(
                Method::CONNECT,
                &format!("https://localhost:{}/", h3_addr.port()),
            )
            .unwrap()
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap();
        assert_eq!(connect_ok.status(), StatusCode::OK);
        assert_eq!(connect_ok.version(), Version::HTTP_3);
        let connect_ok_stats = *connect_ok
            .quic_stats()
            .expect("HTTP/3 CONNECT 200 response must expose QuicConnectionStats");
        assert_valid_quic_stats(&connect_ok_stats);
        drop(connect_ok.upgrade().await.unwrap());

        // 3. HTTP/3 CONNECT non-2xx (403) carries populated QuicConnectionStats.
        let connect_403 = client
            .request(
                Method::CONNECT,
                &format!("https://localhost:{}/", h3_addr.port()),
            )
            .unwrap()
            .header(
                HeaderName::from_static("x-deny"),
                HeaderValue::from_static("1"),
            )
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap();
        assert_eq!(connect_403.status(), StatusCode::FORBIDDEN);
        let connect_403_stats = *connect_403
            .quic_stats()
            .expect("HTTP/3 CONNECT non-2xx response must expose QuicConnectionStats");
        assert_valid_quic_stats(&connect_403_stats);
        assert_eq!(connect_403.text().await.unwrap(), "connect-denied");

        // 4. TCP HTTP/2 response returns None for quic_stats().
        let tcp_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls.clone())
            .resolve("localhost", tcp_addr)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let tcp_resp = tcp_client.get(&tcp_url).unwrap().send().await.unwrap();
        assert_eq!(tcp_resp.version(), Version::HTTP_2);
        assert!(tcp_resp.quic_stats().is_none());
        assert_eq!(tcp_resp.text().await.unwrap(), "tcp-body");
    })
    .unwrap();

    // 5. BlockingResponse::quic_stats() parity across Tokio, smol, and compio.
    // Build a fresh engine so the QUIC driver spawns inside BlockingClient's
    // own runtime session rather than reusing the already-shut-down R::block_on runtime.
    #[cfg(feature = "blocking")]
    {
        let blocking_h3_engine = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls.clone())
            .http3(Http3Mode::Strict)
            .http3_config(loopback_quic_config())
            .resolve("localhost", h3_addr)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let blocking_h3 =
            aioduct::blocking::BlockingClient::<_, R>::new(blocking_h3_engine).unwrap();
        let b_resp = blocking_h3.get(&h3_url).unwrap().send().unwrap();
        assert_eq!(b_resp.version(), Version::HTTP_3);
        let b_stats = *b_resp
            .quic_stats()
            .expect("BlockingResponse over HTTP/3 must expose QuicConnectionStats");
        assert_valid_quic_stats(&b_stats);
        assert_eq!(b_resp.text().unwrap(), "h3-body");

        let tcp_engine = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(tls)
            .resolve("localhost", tcp_addr)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let blocking_tcp = aioduct::blocking::BlockingClient::<_, R>::new(tcp_engine).unwrap();
        let b_tcp = blocking_tcp.get(&tcp_url).unwrap().send().unwrap();
        assert_eq!(b_tcp.version(), Version::HTTP_2);
        assert!(b_tcp.quic_stats().is_none());
        assert_eq!(b_tcp.text().unwrap(), "tcp-body");
    }

    server_task.abort();
}

// ── 4. Http3Mode::Prefer direct H3 & TCP fallback semantics ──────────────────

fn check_http3_mode_prefer<R, C, M>()
where
    R: RuntimeCompletion + BlockingRuntime,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
    StreamingBody: Into<StreamingBody<M>>,
{
    install_crypto_provider();
    let server_rt = peers();

    // Case A & H: Live dual-stack TCP + UDP server on the same port.
    let (live_addr, live_tls, live_tcp_count, live_h3_count) = server_rt.block_on(async {
        let (tcp_listener, udp) = bind_tcp_and_udp().await;
        let (h3_addr, h3_cert, h3_count) = h3_server_on_socket(udp.into_std().unwrap(), |_, _| {
            (StatusCode::OK, Bytes::from_static(b"h3-direct"))
        })
        .await;
        let (_tcp_addr, tcp_cert, tcp_count) =
            tls_server_on_listener(tcp_listener, &[b"http/1.1"], |_req| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"tcp-direct"))))
            })
            .await;
        let tls = RustlsConnector::with_extra_roots(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]);
        (h3_addr, tls, tcp_count, h3_count)
    });

    // Case B, C, D, G: Blackhole UDP socket + live TCP H2 server on the same port.
    let (bh_addr, bh_tls, bh_tcp_count, _bh_udp_guard) = server_rt.block_on(async {
        let (tcp_listener, udp_blackhole) = bind_tcp_and_udp().await;
        let (tcp_addr, tcp_cert, tcp_count) =
            tls_server_on_listener(tcp_listener, &[b"h2", b"http/1.1"], |_req| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                    b"tcp-fallback",
                ))))
            })
            .await;
        let tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(tcp_cert.to_vec())]);
        (tcp_addr, tls, tcp_count, udp_blackhole)
    });

    // Case E: Untrusted QUIC cert + trusted TCP cert on the same port.
    let (bad_tls_addr, trusted_tcp_only_tls, bad_tls_tcp_count) = server_rt.block_on(async {
        let (tcp_listener, udp) = bind_tcp_and_udp().await;
        let (h3_addr, _untrusted_h3_cert, _h3_count) =
            h3_server_on_socket(udp.into_std().unwrap(), |_, _| {
                (StatusCode::OK, Bytes::from_static(b"unreachable"))
            })
            .await;
        let (_tcp_addr, tcp_cert, tcp_count) =
            tls_server_on_listener(tcp_listener, &[b"h2", b"http/1.1"], |_req| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                    b"must-not-fallback",
                ))))
            })
            .await;
        // Trust ONLY the TCP server certificate, NOT the QUIC server certificate.
        let tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(tcp_cert.to_vec())]);
        (h3_addr, tls, tcp_count)
    });

    // Case F: H3_VERSION_FALLBACK reset on QUIC + live HTTP/1.1 TCP server on same port.
    let (vf_addr, vf_tls, vf_tcp_count, vf_task) = server_rt.block_on(async {
        let (tcp_listener, udp) = bind_tcp_and_udp().await;
        let (endpoint, h3_cert) =
            server_endpoint(udp.into_std().unwrap(), loopback_server_transport());
        let h3_addr = endpoint.local_addr().unwrap();
        let (_tcp_addr, tcp_cert, tcp_count) =
            tls_server_on_listener(tcp_listener, &[b"http/1.1"], |_req| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                    b"h1-version-fallback",
                ))))
            })
            .await;
        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let Ok(conn) = incoming.await else { continue };
                tokio::spawn(async move {
                    let Ok(mut h3) = ServerConnection::new(conn).await else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3.accept().await {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            break;
                        };
                        stream.stop_stream(Code::H3_VERSION_FALLBACK);
                    }
                });
            }
        });
        let tls = RustlsConnector::with_extra_roots(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]);
        (h3_addr, tls, tcp_count, task)
    });

    R::block_on(async {
        // Case A: Http3Mode::Prefer hits HTTP/3 on the very first request with 0 TCP traffic.
        let live_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(live_tls.clone())
            .http3(Http3Mode::Prefer)
            .http3_config(loopback_quic_config())
            .resolve("localhost", live_addr)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let live_url = format!("https://localhost:{}/first", live_addr.port());
        let resp = live_client.get(&live_url).unwrap().send().await.unwrap();
        assert_eq!(resp.version(), Version::HTTP_3);
        assert!(resp.quic_stats().is_some());
        assert_eq!(resp.text().await.unwrap(), "h3-direct");
        assert_eq!(live_tcp_count.requests(), 0);
        assert_eq!(live_h3_count.requests(), 1);

        // Case H: Upgrade header stays on TCP under Http3Mode::Prefer (0 new QUIC requests).
        let upgrade_resp = live_client
            .get(&live_url)
            .unwrap()
            .header(UPGRADE, HeaderValue::from_static("example-proto"))
            .send()
            .await
            .unwrap();
        assert_ne!(upgrade_resp.version(), Version::HTTP_3);
        assert!(upgrade_resp.quic_stats().is_none());
        assert_eq!(upgrade_resp.text().await.unwrap(), "tcp-direct");
        assert_eq!(live_tcp_count.requests(), 1);
        assert_eq!(live_h3_count.requests(), 1);

        // Case B: UDP blackhole under Http3Mode::Prefer falls back cleanly to TCP H2.
        let bh_prefer_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(bh_tls.clone())
            .http3(Http3Mode::Prefer)
            .http3_config(loopback_quic_config())
            .resolve("localhost", bh_addr)
            .connect_timeout(Duration::from_millis(150))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let bh_url = format!("https://localhost:{}/bh", bh_addr.port());
        let fb_resp = bh_prefer_client.get(&bh_url).unwrap().send().await.unwrap();
        assert_eq!(fb_resp.version(), Version::HTTP_2);
        assert!(fb_resp.quic_stats().is_none());
        assert_eq!(fb_resp.text().await.unwrap(), "tcp-fallback");
        assert_eq!(bh_tcp_count.requests(), 1);

        // Case C: Explicit .version(Version::HTTP_3) under Prefer NEVER falls back to TCP.
        let pinned_err = bh_prefer_client
            .get(&bh_url)
            .unwrap()
            .version(Version::HTTP_3)
            .send()
            .await
            .expect_err("explicit Version::HTTP_3 must never fall back to TCP");
        assert!(
            pinned_err.is_timeout() || pinned_err.is_http_protocol(),
            "{pinned_err:?}"
        );
        assert_eq!(bh_tcp_count.requests(), 1);

        // Case D: Http3Mode::Strict NEVER falls back to TCP on UDP blackhole.
        let bh_strict_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(bh_tls.clone())
            .http3(Http3Mode::Strict)
            .http3_config(loopback_quic_config())
            .resolve("localhost", bh_addr)
            .connect_timeout(Duration::from_millis(150))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let strict_err = bh_strict_client
            .get(&bh_url)
            .unwrap()
            .send()
            .await
            .expect_err("Http3Mode::Strict must never fall back to TCP");
        assert!(
            strict_err.is_timeout() || strict_err.is_http_protocol(),
            "{strict_err:?}"
        );
        assert_eq!(bh_tcp_count.requests(), 1);

        // Case E: TLS certificate failure under Prefer fails closed (ZERO TCP fallback).
        let bad_tls_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(trusted_tcp_only_tls)
            .http3(Http3Mode::Prefer)
            .http3_config(loopback_quic_config())
            .resolve("localhost", bad_tls_addr)
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let bad_tls_url = format!("https://localhost:{}/cert", bad_tls_addr.port());
        let cert_err = bad_tls_client
            .get(&bad_tls_url)
            .unwrap()
            .send()
            .await
            .expect_err("TLS certificate failure under Http3Mode::Prefer must fail closed");
        assert!(
            cert_err.is_http_protocol() || cert_err.is_tls(),
            "expected QUIC TLS failure, got {cert_err:?}"
        );
        assert_eq!(
            bad_tls_tcp_count.connections(),
            0,
            "TLS failure under Prefer must never dial TCP"
        );

        // Case F: H3_VERSION_FALLBACK under Prefer falls back to HTTP/1.1.
        let vf_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(vf_tls)
            .http3(Http3Mode::Prefer)
            .http3_config(loopback_quic_config())
            .resolve("localhost", vf_addr)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let vf_url = format!("https://localhost:{}/vf", vf_addr.port());
        let vf_resp = vf_client.get(&vf_url).unwrap().send().await.unwrap();
        assert_eq!(vf_resp.version(), Version::HTTP_11);
        assert!(vf_resp.quic_stats().is_none());
        assert_eq!(vf_resp.text().await.unwrap(), "h1-version-fallback");
        assert_eq!(vf_tcp_count.requests(), 1);

        // Case G: Client-side load balancing under Prefer falls back from UDP blackhole to TCP.
        let balanced_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(bh_tls.clone())
            .http3(Http3Mode::Prefer)
            .http3_config(loopback_quic_config())
            .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
            .resolve("localhost", bh_addr)
            .connect_timeout(Duration::from_millis(150))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let bal_resp = balanced_client.get(&bh_url).unwrap().send().await.unwrap();
        assert_eq!(bal_resp.version(), Version::HTTP_2);
        assert_eq!(bal_resp.text().await.unwrap(), "tcp-fallback");
        assert_eq!(bh_tcp_count.requests(), 2);

        // Case I: CONNECT stays on TCP under Http3Mode::Prefer (0 new QUIC requests).
        let connect_tcp = live_client
            .request(
                Method::CONNECT,
                &format!("https://localhost:{}/", live_addr.port()),
            )
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_ne!(connect_tcp.version(), Version::HTTP_3);
        assert!(connect_tcp.quic_stats().is_none());
        assert_eq!(live_h3_count.requests(), 1);
        assert_eq!(live_tcp_count.requests(), 2);

        // Case J: One-shot non-replayable streaming body survives pre-connect
        // UDP blackhole fallback to TCP under Http3Mode::Prefer.
        let stream_resp = bh_prefer_client
            .post(&bh_url)
            .unwrap()
            .body_stream(StreamingBody::new(Full::new(Bytes::from_static(
                b"streamed-once",
            ))))
            .send()
            .await
            .unwrap();
        assert_eq!(stream_resp.version(), Version::HTTP_2);
        assert_eq!(stream_resp.text().await.unwrap(), "tcp-fallback");
        assert_eq!(bh_tcp_count.requests(), 3);

        // Case K: tls_sni(false) under Http3Mode::Prefer fails closed per RFC 9114 §3.2
        // for a domain name with ZERO TCP fallback.
        let no_sni_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls_sni(false)
            .add_root_certificates(&[])
            .http3(Http3Mode::Prefer)
            .http3_config(loopback_quic_config())
            .resolve("localhost", bh_addr)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let sni_err =
            no_sni_client.get(&bh_url).unwrap().send().await.expect_err(
                "tls_sni(false) + Prefer on a domain must fail closed per RFC 9114 §3.2",
            );
        assert!(
            matches!(
                sni_err.inner().unwrap_or(&sni_err),
                AioductError::InvalidConfig {
                    field: "tls_sni",
                    ..
                }
            ),
            "expected InvalidConfig(tls_sni), got {sni_err:?}"
        );
        // Explicit Version::HTTP_2 under Strict or Prefer must stay on TCP H2
        // rather than attempting QUIC.
        let explicit_h2 = bh_strict_client
            .get(&bh_url)
            .unwrap()
            .version(Version::HTTP_2)
            .send()
            .await
            .unwrap();
        assert_eq!(explicit_h2.version(), Version::HTTP_2);
        assert_eq!(explicit_h2.text().await.unwrap(), "tcp-fallback");
        assert_eq!(bh_tcp_count.requests(), 4);
    })
    .unwrap();

    vf_task.abort();
}

// ── 5. HTTPS service binding (Strict & Prefer) + pooled Prefer recovery ──────

struct StaticSbResolver {
    addrs: Vec<(String, SocketAddr)>,
    bindings: Vec<(String, ServiceBindingAnswer)>,
}

impl Resolve for StaticSbResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let key = request.host.trim_end_matches('.').to_ascii_lowercase();
        let found: Vec<SocketAddr> = self
            .addrs
            .iter()
            .filter(|(h, _)| h == &key)
            .map(|(_, addr)| SocketAddr::new(addr.ip(), request.port))
            .collect();
        if found.is_empty() {
            ResolvePlan::ready(Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no address for {}", request.host),
            )
            .into()))
        } else {
            ResolvePlan::ready(Ok(found))
        }
    }

    fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
        let key = query.host.trim_end_matches('.').to_ascii_lowercase();
        if let Some((_, answer)) = self.bindings.iter().find(|(h, _)| h == &key) {
            ServiceBindingPlan::ready(Ok(answer.clone()))
        } else {
            ServiceBindingPlan::ready(Ok(ServiceBindingAnswer::empty()))
        }
    }
}

fn check_https_service_binding_strict_and_prefer<R, C, M>()
where
    R: RuntimeCompletion + BlockingRuntime,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    install_crypto_provider();
    let server_rt = peers();

    // 1. Blackholed UDP + live TCP H2 on same port (for Strict no-downgrade & Prefer AliasMode fallback).
    let (bh_addr, bh_tcp_cert, bh_tcp_count, _bh_udp_guard) = server_rt.block_on(async {
        let (tcp_listener, udp_blackhole) = bind_tcp_and_udp().await;
        let (tcp_addr, tcp_cert, tcp_count) =
            tls_server_on_listener(tcp_listener, &[b"h2", b"http/1.1"], |_req| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"sb-tcp-ok"))))
            })
            .await;
        (tcp_addr, tcp_cert, tcp_count, udp_blackhole)
    });

    // 2. Untrusted QUIC cert + trusted TCP cert on same port (for Prefer HTTPS RR fail-closed).
    let (bad_tls_addr, trusted_tcp_cert, bad_tls_tcp_count) = server_rt.block_on(async {
        let (tcp_listener, udp) = bind_tcp_and_udp().await;
        let (h3_addr, _untrusted_h3_cert, _h3_count) =
            h3_server_on_socket(udp.into_std().unwrap(), |_, _| {
                (StatusCode::OK, Bytes::from_static(b"unreachable"))
            })
            .await;
        let (_tcp_addr, tcp_cert, tcp_count) =
            tls_server_on_listener(tcp_listener, &[b"h2", b"http/1.1"], |_req| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                    b"must-not-downgrade",
                ))))
            })
            .await;
        (h3_addr, tcp_cert, tcp_count)
    });

    // 3. Controllable QUIC server + live TCP H2 on same port (for pooled H3 -> TCP fallback).
    let (pool_addr, pool_tls, pool_tcp_count, pool_h3_endpoint, pool_h3_task) =
        server_rt.block_on(async {
            let (tcp_listener, udp) = bind_tcp_and_udp().await;
            let (endpoint, h3_cert) =
                server_endpoint(udp.into_std().unwrap(), loopback_server_transport());
            let h3_addr = endpoint.local_addr().unwrap();
            let (_tcp_addr, tcp_cert, tcp_count) =
                tls_server_on_listener(tcp_listener, &[b"h2", b"http/1.1"], |_req| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                        b"pooled-tcp-recovery",
                    ))))
                })
                .await;
            let ep_clone = endpoint.clone();
            let task = tokio::spawn(async move {
                while let Some(incoming) = ep_clone.accept().await {
                    let Ok(conn) = incoming.await else { continue };
                    tokio::spawn(async move {
                        let Ok(mut h3) = ServerConnection::new(conn).await else {
                            return;
                        };
                        while let Ok(Some(resolver)) = h3.accept().await {
                            let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                                break;
                            };
                            tokio::spawn(async move {
                                while stream.recv_data().await.unwrap_or(None).is_some() {}
                                let _ = stream
                                    .send_response(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .body(())
                                            .unwrap(),
                                    )
                                    .await;
                                let _ = stream.send_data(Bytes::from_static(b"pooled-h3-ok")).await;
                                let _ = stream.finish().await;
                            });
                        }
                    });
                }
            });
            let tls = RustlsConnector::with_extra_roots(&[
                Certificate::from_der(h3_cert.to_vec()),
                Certificate::from_der(tcp_cert.to_vec()),
            ]);
            (h3_addr, tls, tcp_count, endpoint, task)
        });

    let bh_tls = RustlsConnector::with_extra_roots(&[Certificate::from_der(bh_tcp_cert.to_vec())]);
    let bad_tls_tcp_only =
        RustlsConnector::with_extra_roots(&[Certificate::from_der(trusted_tcp_cert.to_vec())]);

    R::block_on(async {
        // A. Http3Mode::Strict MUST NOT downgrade to TCP when an HTTPS RR non-origin
        //    H3 edge fails (unresolvable / fast failure) and falls back to the origin.
        let mut dead_edge_ep = ServiceEndpoint::new(1, "dead-edge.example.");
        dead_edge_ep.alpn = vec![b"h3".to_vec()];
        dead_edge_ep.no_default_alpn = true;
        let mut dead_edge_answer = ServiceBindingAnswer::empty();
        dead_edge_answer.endpoints.push(dead_edge_ep);

        let strict_resolver = StaticSbResolver {
            addrs: vec![("localhost".to_owned(), bh_addr)],
            bindings: vec![("localhost".to_owned(), dead_edge_answer)],
        };
        let strict_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(bh_tls.clone())
            .http3(Http3Mode::Strict)
            .http3_config(loopback_quic_config())
            .resolver(strict_resolver)
            .connect_timeout(Duration::from_millis(150))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let bh_url = format!("https://localhost:{}/strict-sb", bh_addr.port());
        let strict_err =
            strict_client.get(&bh_url).unwrap().send().await.expect_err(
                "Http3Mode::Strict must never downgrade to TCP after HTTPS RR fallback",
            );
        assert!(
            strict_err.is_timeout() || strict_err.is_http_protocol(),
            "expected QUIC timeout/protocol error, got {strict_err:?}"
        );
        assert_eq!(
            bh_tcp_count.connections(),
            0,
            "Http3Mode::Strict must never open a TCP connection"
        );

        // B. Http3Mode::Prefer with HTTPS RR ServiceMode (1 . alpn="h3,h2") MUST fail closed
        //    on QUIC TLS certificate error with ZERO TCP fallback.
        let mut svc_ep = ServiceEndpoint::new(1, "localhost.");
        svc_ep.alpn = vec![b"h3".to_vec(), b"h2".to_vec()];
        let mut svc_answer = ServiceBindingAnswer::empty();
        svc_answer.endpoints.push(svc_ep);

        let svc_resolver = StaticSbResolver {
            addrs: vec![("localhost".to_owned(), bad_tls_addr)],
            bindings: vec![("localhost".to_owned(), svc_answer)],
        };
        let prefer_svc_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(bad_tls_tcp_only.clone())
            .http3(Http3Mode::Prefer)
            .http3_config(loopback_quic_config())
            .resolver(svc_resolver)
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let bad_url = format!("https://localhost:{}/svc-cert", bad_tls_addr.port());
        let svc_err = prefer_svc_client
            .get(&bad_url)
            .unwrap()
            .send()
            .await
            .expect_err("Prefer + ServiceMode HTTPS RR must fail closed on QUIC cert error");
        assert!(
            svc_err.is_http_protocol() || svc_err.is_tls(),
            "expected QUIC TLS error, got {svc_err:?}"
        );
        assert_eq!(
            bad_tls_tcp_count.connections(),
            0,
            "ServiceMode QUIC cert failure must never dial TCP"
        );

        // C. Http3Mode::Prefer with HTTPS RR AliasMode (0 alias.example.) MUST fail closed
        //    on QUIC TLS certificate error with ZERO TCP fallback.
        let mut alias_bad_answer = ServiceBindingAnswer::empty();
        alias_bad_answer.alias_target = Some("alias.example.".to_owned());
        let alias_bad_resolver = StaticSbResolver {
            addrs: vec![("alias.example".to_owned(), bad_tls_addr)],
            bindings: vec![("localhost".to_owned(), alias_bad_answer)],
        };
        let prefer_alias_bad = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(bad_tls_tcp_only)
            .http3(Http3Mode::Prefer)
            .http3_config(loopback_quic_config())
            .resolver(alias_bad_resolver)
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let alias_cert_err = prefer_alias_bad
            .get(&bad_url)
            .unwrap()
            .send()
            .await
            .expect_err("Prefer + AliasMode HTTPS RR must fail closed on QUIC cert error");
        assert!(
            alias_cert_err.is_http_protocol() || alias_cert_err.is_tls(),
            "expected QUIC TLS error, got {alias_cert_err:?}"
        );
        assert_eq!(
            bad_tls_tcp_count.connections(),
            0,
            "AliasMode QUIC cert failure must never dial TCP"
        );

        // D. Http3Mode::Prefer with HTTPS RR AliasMode (0 alias.example.) falls back
        //    cleanly to TCP H2 when alias.example UDP is blackholed.
        let mut alias_bh_answer = ServiceBindingAnswer::empty();
        alias_bh_answer.alias_target = Some("alias.example.".to_owned());
        let alias_bh_resolver = StaticSbResolver {
            addrs: vec![("alias.example".to_owned(), bh_addr)],
            bindings: vec![("localhost".to_owned(), alias_bh_answer)],
        };
        let prefer_alias_bh = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(bh_tls)
            .http3(Http3Mode::Prefer)
            .http3_config(loopback_quic_config())
            .resolver(alias_bh_resolver)
            .connect_timeout(Duration::from_millis(150))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let alias_resp = prefer_alias_bh.get(&bh_url).unwrap().send().await.unwrap();
        assert_eq!(alias_resp.version(), Version::HTTP_2);
        assert!(alias_resp.quic_stats().is_none());
        assert_eq!(alias_resp.text().await.unwrap(), "sb-tcp-ok");
        assert_eq!(bh_tcp_count.requests(), 1);

        // E. Unmanaged Http3Mode::Prefer with a warm pooled H3 connection recovers on
        //    TCP H2 when the pooled H3 endpoint dies cleanly between requests.
        let pool_client = HttpEngine::<R, C, NoopObserver, M>::builder()
            .tls(pool_tls)
            .http3(Http3Mode::Prefer)
            .http3_config(loopback_quic_config())
            .resolve("localhost", pool_addr)
            .connect_timeout(Duration::from_millis(150))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let pool_url = format!("https://localhost:{}/pool-fb", pool_addr.port());
        let first = pool_client.get(&pool_url).unwrap().send().await.unwrap();
        assert_eq!(first.version(), Version::HTTP_3);
        assert_eq!(first.text().await.unwrap(), "pooled-h3-ok");
        assert_eq!(pool_tcp_count.requests(), 0);

        // Shut down the QUIC server endpoint so the pooled H3 connection fails on
        // the next request while the TCP H2 listener on the same port stays alive.
        pool_h3_endpoint.close(Code::H3_NO_ERROR.into(), b"shutdown");
        pool_h3_task.abort();
        // Yield on the client's own runtime `R` so single-threaded local
        // executors (`compio`) poll their QUIC driver and observe the peer close.
        R::sleep(Duration::from_millis(60)).await;

        let second = pool_client.get(&pool_url).unwrap().send().await.unwrap();
        assert_eq!(second.version(), Version::HTTP_2);
        assert!(second.quic_stats().is_none());
        assert_eq!(second.text().await.unwrap(), "pooled-tcp-recovery");
        assert_eq!(pool_tcp_count.requests(), 1);
    })
    .unwrap();
}

// ── 6. Strict IPv4/IPv6 IP-literal certificate verification over HTTP/3 ──────

struct CustomSanH3Server {
    addr: SocketAddr,
    ca: Certificate,
    observed_sni: Arc<Mutex<Vec<Option<String>>>>,
    endpoint: Endpoint,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CustomSanH3Server {
    fn drop(&mut self) {
        self.endpoint.close(Code::H3_NO_ERROR.into(), b"done");
        self.task.abort();
    }
}

impl CustomSanH3Server {
    fn spawn(
        server_rt: &tokio::runtime::Runtime,
        bind_addr: &str,
        sans: Vec<rcgen::SanType>,
    ) -> Option<Self> {
        let udp = UdpSocket::bind(bind_addr).ok()?;
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .key_usages
            .push(rcgen::KeyUsagePurpose::KeyCertSign);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca = Certificate::from_der(ca_cert.der().to_vec());
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

        let mut leaf_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        leaf_params.subject_alt_names = sans;
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_der = rustls::pki_types::CertificateDer::from(leaf_cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());

        let observed_sni = Arc::new(Mutex::new(Vec::new()));
        let server_sni = Arc::clone(&observed_sni);

        let (addr, endpoint, task) = server_rt.block_on(async move {
            let server_cfg =
                server_config_with_cert(leaf_der, key_der, loopback_server_transport(), 0);
            let endpoint = Endpoint::new(
                EndpointConfig::default(),
                Some(server_cfg),
                udp,
                Arc::new(TokioServerRuntime),
            )
            .unwrap();
            let addr = endpoint.local_addr().unwrap();
            let accept_ep = endpoint.clone();
            let task = tokio::spawn(async move {
                while let Some(incoming) = accept_ep.accept().await {
                    let sni_log = Arc::clone(&server_sni);
                    tokio::spawn(async move {
                        let Ok(mut connecting) = incoming.accept() else {
                            return;
                        };
                        if let Ok(hs_any) = connecting.handshake_data().await
                            && let Ok(hs) = hs_any.downcast::<HandshakeData>()
                        {
                            sni_log.lock().unwrap().push(hs.server_name);
                        }
                        let Ok(conn) = connecting.await else {
                            return;
                        };
                        let Ok(mut h3) = ServerConnection::new(conn).await else {
                            return;
                        };
                        while let Ok(Some(resolver)) = h3.accept().await {
                            tokio::spawn(async move {
                                let Ok((_req, mut stream)) = resolver.resolve_request().await
                                else {
                                    return;
                                };
                                let response =
                                    Response::builder().status(StatusCode::OK).body(()).unwrap();
                                let _ = stream.send_response(response).await;
                                let _ = stream.send_data(Bytes::from_static(b"h3-ip-ok")).await;
                                let _ = stream.finish().await;
                            });
                        }
                    });
                }
            });
            (addr, endpoint, task)
        });
        Some(Self {
            addr,
            ca,
            observed_sni,
            endpoint,
            task,
        })
    }

    fn url(&self, host: &str, path: &str) -> String {
        format!("https://{host}:{}{path}", self.addr.port())
    }
}

fn assert_h3_tls_cert_rejection(err: &AioductError, label: &str) {
    assert!(
        err.is_tls(),
        "{label}: expected is_tls() error, got {err:?}"
    );
    let is_cert_alert = matches!(
        err.http_protocol(),
        Some(HttpProtocolError::QuicTransport { error_code, .. })
            if (0x012a..=0x0133).contains(error_code)
    );
    assert!(
        is_cert_alert,
        "{label}: expected QUIC TLS certificate alert (0x012a..=0x0133), got {err:?}"
    );
}

fn check_http3_ip_literal_san_verification<R, C, M>()
where
    R: RuntimeCompletion + BlockingRuntime,
    C: Default,
    M: EngineMode<R, C, NoopObserver>,
{
    install_crypto_provider();
    let server_rt = peers();

    let ok_v4 = CustomSanH3Server::spawn(
        server_rt,
        "127.0.0.1:0",
        vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())],
    )
    .expect("127.0.0.1 UDP bind must succeed");
    let wrong_v4 = CustomSanH3Server::spawn(
        server_rt,
        "127.0.0.1:0",
        vec![rcgen::SanType::IpAddress("127.0.0.2".parse().unwrap())],
    )
    .expect("127.0.0.1 UDP bind must succeed");
    let dns_v4 = CustomSanH3Server::spawn(
        server_rt,
        "127.0.0.1:0",
        vec![
            rcgen::SanType::DnsName("localhost".try_into().unwrap()),
            rcgen::SanType::DnsName("127.0.0.1".try_into().unwrap()),
        ],
    )
    .expect("127.0.0.1 UDP bind must succeed");

    let v6_ok = CustomSanH3Server::spawn(
        server_rt,
        "[::1]:0",
        vec![rcgen::SanType::IpAddress("::1".parse().unwrap())],
    );
    let v6_wrong = v6_ok.as_ref().and_then(|_| {
        CustomSanH3Server::spawn(
            server_rt,
            "[::1]:0",
            vec![rcgen::SanType::IpAddress("::2".parse().unwrap())],
        )
    });
    let v6_dns = v6_ok.as_ref().and_then(|_| {
        CustomSanH3Server::spawn(
            server_rt,
            "[::1]:0",
            vec![rcgen::SanType::DnsName("localhost".try_into().unwrap())],
        )
    });

    R::block_on(async {
        let mut suites: Vec<(
            &str,
            &CustomSanH3Server,
            &CustomSanH3Server,
            &CustomSanH3Server,
        )> = vec![("127.0.0.1", &ok_v4, &wrong_v4, &dns_v4)];
        if let (Some(ok), Some(wrong), Some(dns)) =
            (v6_ok.as_ref(), v6_wrong.as_ref(), v6_dns.as_ref())
        {
            suites.push(("[::1]", ok, wrong, dns));
        }

        for (host, ok_srv, wrong_srv, dns_srv) in suites {
            let ok_client = HttpEngine::<R, C, NoopObserver, M>::builder()
                .tls(RustlsConnector::with_extra_roots(std::slice::from_ref(
                    &ok_srv.ca,
                )))
                .http3(Http3Mode::Strict)
                .http3_config(loopback_quic_config())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let resp = ok_client
                .get(&ok_srv.url(host, "/ok"))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(resp.version(), Version::HTTP_3);
            assert_eq!(resp.text().await.unwrap(), "h3-ip-ok");
            assert_eq!(
                ok_srv.observed_sni.lock().unwrap().as_slice(),
                &[None],
                "H3 IP literal `{host}` must omit SNI per RFC 6066 §3"
            );

            for (label, srv) in [
                (format!("H3 wrong IP SAN for {host}"), wrong_srv),
                (format!("H3 DNS-only SAN for {host}"), dns_srv),
            ] {
                let client = HttpEngine::<R, C, NoopObserver, M>::builder()
                    .tls(RustlsConnector::with_extra_roots(std::slice::from_ref(
                        &srv.ca,
                    )))
                    .http3(Http3Mode::Strict)
                    .http3_config(loopback_quic_config())
                    .timeout(Duration::from_secs(5))
                    .build()
                    .unwrap();
                let err = client
                    .get(&srv.url(host, "/bad"))
                    .unwrap()
                    .send()
                    .await
                    .unwrap_err();
                assert_h3_tls_cert_rejection(&err, &label);
                assert_eq!(
                    srv.observed_sni.lock().unwrap().as_slice(),
                    &[None],
                    "{label}: IP literal must omit SNI per RFC 6066 §3"
                );
            }
        }
    })
    .unwrap();
}
