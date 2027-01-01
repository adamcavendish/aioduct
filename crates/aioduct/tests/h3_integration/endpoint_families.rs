use super::{Bytes, Duration, install_crypto_provider};
use aioduct::AddressFamily;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[tokio::test]
async fn mapped_dns_result_uses_ipv4_preference_and_original_tls_name() {
    let (peer, cert, count) = aioduct_test_server::h3::h3_server().await;
    let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), peer.port());
    let tls =
        aioduct::tls::RustlsConnector::new(aioduct_test_server::tls::make_client_config(&cert));
    for family in [AddressFamily::Ipv4Only, AddressFamily::Ipv6Only] {
        let client = aioduct::TokioClient::builder()
            .tls(tls.clone())
            .http3(aioduct::Http3Mode::Strict)
            .resolve_to_addrs("localhost", &[mapped])
            .address_family(family)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let result = client.get("https://localhost/").unwrap().send().await;
        if family == AddressFamily::Ipv4Only {
            assert_eq!(result.unwrap().version(), http::Version::HTTP_3);
        } else {
            let error = result.unwrap_err();
            assert!(matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::InvalidUrl(_)
            ));
            assert!(client.pool_stats().hosts.is_empty());
        }
    }
    assert_eq!(count.requests(), 1);
}

#[tokio::test]
async fn unavailable_explicit_local_address_fails_at_build() {
    install_crypto_provider();
    let local = "192.0.2.247".parse::<IpAddr>().unwrap();
    let Err(expected) = std::net::UdpSocket::bind((local, 0)) else {
        // Some hosts explicitly permit nonlocal binds.
        return;
    };
    let result = aioduct::TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .local_address(local)
        .build();
    assert!(matches!(result, Err(aioduct::AioductError::Io(e)) if e.kind() == expected.kind()));
}

#[tokio::test]
async fn literal_uses_its_transport_family_even_with_opposite_dns_preference() {
    let (v4, _, count) = aioduct_test_server::h3::h3_server().await;
    let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), v4.port());
    for limit in [0, 1] {
        for remote in [v4, mapped] {
            let response = aioduct::TokioClient::builder()
                .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
                .http3(aioduct::Http3Mode::Strict)
                .local_address(mapped.ip())
                .address_family(AddressFamily::Ipv6Only)
                .pool_max_connections_per_key(limit)
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap()
                .get(&format!("https://{remote}/"))
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(response.version(), http::Version::HTTP_3);
        }
    }
    assert_eq!(count.requests(), 4);
}

#[tokio::test]
async fn shared_endpoints_race_both_families_and_accept_an_ipv6_literal() {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    if let Err(error) = std::net::UdpSocket::bind((v6, 0)) {
        #[cfg(unix)]
        if matches!(
            error.raw_os_error(),
            Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
        ) {
            return;
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Networking::WinSock::{WSAEAFNOSUPPORT, WSAEPROTONOSUPPORT};
            if matches!(
                error.raw_os_error(),
                Some(WSAEAFNOSUPPORT | WSAEPROTONOSUPPORT)
            ) {
                return;
            }
        }
        assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);
        return;
    }
    for (leading, winning) in [(v6, v4), (v4, v6)] {
        let sink = tokio::net::UdpSocket::bind((leading, 0)).await.unwrap();
        let (peer, _, count) =
            aioduct_test_server::h3::h3_server_on((winning, 0).into(), |_, _| {
                (http::StatusCode::OK, Bytes::new())
            })
            .await;
        let client = aioduct::TokioClient::builder()
            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
            .http3(aioduct::Http3Mode::Strict)
            .resolve_to_addrs("race.test", &[sink.local_addr().unwrap(), peer])
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let response = client
            .get("https://race.test/")
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.version(), http::Version::HTTP_3);
        let (len, from) = sink.try_recv_from(&mut [0; 2048]).unwrap();
        assert!(len >= 1200);
        assert_eq!(from.ip(), leading);
        assert_eq!(count.requests(), 1);
        if winning.is_ipv6() {
            let client = aioduct::TokioClient::builder()
                .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
                .http3(aioduct::Http3Mode::Strict)
                .local_address(v6)
                .address_family(AddressFamily::Ipv4Only)
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            for host in ["[::1]", "[0:0:0:0:0:0:0:1]"] {
                let url = format!("https://{host}:{}/", peer.port());
                let response = client.get(&url).unwrap().send().await.unwrap();
                assert_eq!(response.status(), http::StatusCode::OK);
                response.bytes().await.unwrap();
            }
            assert_eq!((count.requests(), count.connections()), (3, 2));
        }
    }
}

#[tokio::test]
async fn different_origins_on_client_clones_share_the_ipv4_source_socket() {
    use tokio::net::UdpSocket;
    install_crypto_provider();
    let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = aioduct::TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .resolve("a.test", first.local_addr().unwrap())
        .resolve("b.test", second.local_addr().unwrap())
        .build()
        .unwrap();
    async fn source(client: aioduct::TokioClient, url: &str, ingress: UdpSocket) -> SocketAddr {
        let mut packet = [0; 2048];
        tokio::select! {
            result = client.get(url).unwrap().send() => panic!("stalled peer returned {result:?}"),
            result = ingress.recv_from(&mut packet) => {
                let (len, source) = result.unwrap();
                assert!(len >= 1200);
                source
            }
        }
    }
    let (a, b) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            source(client.clone(), "https://a.test/", first),
            source(client.clone(), "https://b.test/", second)
        )
    })
    .await
    .unwrap();
    assert_eq!(a, b);
    // Both requests abandoned their in-progress handshakes. Keep the client
    // alive while the candidate rows disappear and its UDP port stays bound.
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.pool_stats().connections != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(client.pool_stats().hosts.is_empty());
    assert_eq!(
        std::net::UdpSocket::bind(a).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
}

#[tokio::test]
async fn mismatched_local_socket_family_returns_addr_not_available() {
    install_crypto_provider();
    for limit in [0, 1] {
        let client = aioduct::TokioClient::builder()
            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
            .http3(aioduct::Http3Mode::Strict)
            .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .pool_max_connections_per_key(limit)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let error = client
            .get("https://[::1]:443/")
            .unwrap()
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::Io(io)
                    if io.kind() == std::io::ErrorKind::AddrNotAvailable
            ),
            "limit={limit}: {error:?}"
        );
        assert!(client.pool_stats().hosts.is_empty());
    }
}

#[test]
fn tokio_shared_h3_builds_outside_runtime_attaches_lazily_and_handles_concurrent_dials() {
    use aioduct::tls::Certificate;
    use aioduct_test_server::h3::h3_server_with;
    use aioduct_test_server::peer_runtime as peers;
    use aioduct_test_server::tls::tls_server_with;
    use http::header::ALT_SVC;
    use http::{Response, StatusCode, Version};
    use http_body_util::Full;
    use std::convert::Infallible;

    assert!(
        tokio::runtime::Handle::try_current().is_err(),
        "test must run outside any Tokio runtime context"
    );

    let ((h3_addr, h3_cert, h3_counter), (tcp_addr, tcp_cert, tcp_counter)) =
        peers().block_on(async {
            let h3 = h3_server_with(|req, _| {
                (
                    StatusCode::OK,
                    Bytes::from(format!("lazy-tokio-h3:{}", req.uri().path())),
                )
            })
            .await;
            let alt_header = format!("h3=\":{}\"; ma=60", h3.0.port());
            let tcp = tls_server_with(&[b"h2", b"http/1.1"], move |_req| {
                let alt_header = alt_header.clone();
                async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(ALT_SVC, alt_header)
                            .body(Full::new(Bytes::from_static(b"lazy-tokio-tcp")))
                            .unwrap(),
                    )
                }
            })
            .await;
            (h3, tcp)
        });

    // Convenience constructors succeed outside Tokio.
    let _ = aioduct::TokioClient::with_http3().unwrap();
    let _ = aioduct::TokioClient::with_alt_svc_h3().unwrap();

    // Unavailable explicit local address still fails eagerly at `.build()` outside Tokio.
    let bad_local = "192.0.2.247".parse::<IpAddr>().unwrap();
    if let Err(expected) = std::net::UdpSocket::bind((bad_local, 0)) {
        let err = aioduct::TokioClient::builder()
            .http3(aioduct::Http3Mode::Strict)
            .local_address(bad_local)
            .build()
            .unwrap_err();
        assert!(
            matches!(err, aioduct::AioductError::Io(ref io_err) if io_err.kind() == expected.kind()),
            "expected eager bind failure outside Tokio, got {err:?}"
        );
    }

    // Build shared H3 and Alt-Svc H3 clients completely outside any Tokio runtime.
    let h3_client = aioduct::TokioClient::builder()
        .add_root_certificates(&[Certificate::from_der(h3_cert.to_vec())])
        .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let alt_client = aioduct::TokioClient::builder()
        .add_root_certificates(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ])
        .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .http3(aioduct::Http3Mode::AltSvc)
        .http3_config(super::loopback_quic_config())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Race 6 concurrent first dials across worker threads to exercise
    // single-flight lazy attachment on a fresh multi-thread Tokio runtime.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let mut tasks = Vec::new();
        for i in 0..6 {
            let client = h3_client.clone();
            let url = format!("https://localhost:{}/race/{i}", h3_addr.port());
            tasks.push(tokio::spawn(async move {
                let resp = client.get(&url).unwrap().send().await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                assert_eq!(resp.version(), Version::HTTP_3);
                (i, resp.text().await.unwrap())
            }));
        }
        for handle in tasks {
            let (i, body) = handle.await.unwrap();
            assert_eq!(body, format!("lazy-tokio-h3:/race/{i}"));
        }
        assert_eq!(h3_counter.requests(), 6);

        // Alt-Svc client built outside Tokio upgrades from H2 to H3 on demand.
        let base = format!("https://localhost:{}", tcp_addr.port());
        let first = alt_client
            .get(&format!("{base}/seed"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(first.version(), Version::HTTP_2);
        assert_eq!(first.text().await.unwrap(), "lazy-tokio-tcp");

        let upgraded = alt_client
            .get(&format!("{base}/upgraded"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(upgraded.version(), Version::HTTP_3);
        assert_eq!(upgraded.text().await.unwrap(), "lazy-tokio-h3:/upgraded");
        assert_eq!(tcp_counter.requests(), 1);
    });
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_tokio_client_http3_reuses_quic_connection_and_alt_svc_upgrades() {
    use aioduct::tls::Certificate;
    use aioduct_test_server::ConnectionCounter;
    use aioduct_test_server::h3::ServerConnection as H3ServerConnection;
    use aioduct_test_server::h3::quic::{
        Endpoint, EndpointConfig, QuicServerConfig, ServerConfig, TokioServerRuntime,
        TransportConfig,
    };
    use aioduct_test_server::peer_runtime as peers;
    use aioduct_test_server::tls::{crypto_provider, generate_self_signed, tls_server_with};
    use http::header::ALT_SVC;
    use http::{Response, StatusCode, Version};
    use http_body_util::Full;
    use std::convert::Infallible;
    use std::sync::Arc;

    assert!(
        tokio::runtime::Handle::try_current().is_err(),
        "BlockingTokioClient HTTP/3 test must run outside any Tokio runtime context"
    );

    let ((h3_addr, h3_cert, h3_counter), (tcp_addr, tcp_cert, tcp_counter)) =
        peers().block_on(async {
            install_crypto_provider();
            let cert = generate_self_signed(&["localhost", "coal-b.example"]);
            let h3_cert = cert.cert_der.clone();
            let mut tls_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.cert_der], cert.key_der)
                .unwrap();
            tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
            tls_cfg.max_early_data_size = 0;

            let mut transport = TransportConfig::default();
            transport.initial_rtt(Duration::from_millis(10));
            let mut server_cfg =
                ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_cfg).unwrap()));
            server_cfg.transport_config(Arc::new(transport));

            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let endpoint = Endpoint::new(
                EndpointConfig::default(),
                Some(server_cfg),
                socket,
                Arc::new(TokioServerRuntime),
            )
            .unwrap();
            let h3_addr = endpoint.local_addr().unwrap();
            let h3_counter = ConnectionCounter::new();
            let counter_srv = h3_counter.clone();
            tokio::spawn(async move {
                while let Some(incoming) = endpoint.accept().await {
                    let counter_srv = counter_srv.clone();
                    counter_srv.inc_connections();
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else { return };
                        let Ok(mut h3_conn) = H3ServerConnection::new(conn).await else {
                            return;
                        };
                        while let Ok(Some(resolver)) = h3_conn.accept().await {
                            let counter_srv = counter_srv.clone();
                            counter_srv.inc_requests();
                            tokio::spawn(async move {
                                let Ok((req, mut stream)) = resolver.resolve_request().await else {
                                    return;
                                };
                                while let Some(_chunk) = stream.recv_data().await.unwrap_or(None) {}
                                let host = req.uri().host().unwrap_or_default().to_owned();
                                let reply = format!("blocking-tokio-h3:{host}{}", req.uri().path());
                                let _ = stream
                                    .send_response(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .body(())
                                            .unwrap(),
                                    )
                                    .await;
                                let _ = stream.send_data(Bytes::from(reply)).await;
                                let _ = stream.finish().await;
                            });
                        }
                    });
                }
            });

            let alt_header = format!("h3=\":{}\"; ma=60", h3_addr.port());
            let tcp = tls_server_with(&[b"h2", b"http/1.1"], move |_req| {
                let alt_header = alt_header.clone();
                async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(ALT_SVC, alt_header)
                            .body(Full::new(Bytes::from_static(b"blocking-tokio-tcp")))
                            .unwrap(),
                    )
                }
            })
            .await;

            ((h3_addr, h3_cert, h3_counter), tcp)
        });

    // 1. Direct shared HTTP/3 BlockingTokioClient built outside Tokio reuses
    //    one QUIC connection across sequential and SAN-coalesced requests.
    let inner = aioduct::TokioClient::builder()
        .add_root_certificates(&[Certificate::from_der(h3_cert.to_vec())])
        .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![h3_addr]) })
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let client = aioduct::BlockingTokioClient::new(inner).unwrap();

    let r1 = client
        .get(&format!("https://localhost:{}/one", h3_addr.port()))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(r1.version(), Version::HTTP_3);
    assert_eq!(r1.text().unwrap(), "blocking-tokio-h3:localhost/one");

    let r2 = client
        .get(&format!("https://localhost:{}/two", h3_addr.port()))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(r2.version(), Version::HTTP_3);
    assert_eq!(r2.text().unwrap(), "blocking-tokio-h3:localhost/two");

    let r3 = client
        .get(&format!("https://coal-b.example:{}/alias", h3_addr.port()))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(r3.version(), Version::HTTP_3);
    assert_eq!(r3.text().unwrap(), "blocking-tokio-h3:coal-b.example/alias");
    assert_eq!(h3_counter.connections(), 1);
    assert_eq!(h3_counter.requests(), 3);
    assert_eq!(client.inner().pool_stats().checkout_coalesced_hits, 1);

    // 2. Alt-Svc BlockingTokioClient built outside Tokio upgrades H2 -> H3.
    let alt_inner = aioduct::TokioClient::builder()
        .add_root_certificates(&[
            Certificate::from_der(h3_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ])
        .http3(aioduct::Http3Mode::AltSvc)
        .http3_config(super::loopback_quic_config())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let alt_client = aioduct::BlockingTokioClient::new(alt_inner).unwrap();
    let base = format!("https://localhost:{}", tcp_addr.port());

    let s1 = alt_client
        .get(&format!("{base}/seed"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(s1.version(), Version::HTTP_2);
    assert_eq!(s1.text().unwrap(), "blocking-tokio-tcp");

    let s2 = alt_client
        .get(&format!("{base}/upgraded"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(s2.version(), Version::HTTP_3);
    assert_eq!(s2.text().unwrap(), "blocking-tokio-h3:localhost/upgraded");
    assert_eq!(tcp_counter.requests(), 1);

    // 3. Exclusive (capped) BlockingTokioClient built outside Tokio reuses QUIC cleanly.
    let before_conns = h3_counter.connections();
    let capped_inner = aioduct::TokioClient::builder()
        .add_root_certificates(&[Certificate::from_der(h3_cert.to_vec())])
        .resolve("localhost", h3_addr)
        .pool_max_connections_per_key(1)
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let capped = aioduct::BlockingTokioClient::new(capped_inner).unwrap();

    for path in ["/cap1", "/cap2"] {
        let resp = capped
            .get(&format!("https://localhost:{}{path}", h3_addr.port()))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(
            resp.text().unwrap(),
            format!("blocking-tokio-h3:localhost{path}")
        );
    }
    assert_eq!(h3_counter.connections(), before_conns + 1);
}
