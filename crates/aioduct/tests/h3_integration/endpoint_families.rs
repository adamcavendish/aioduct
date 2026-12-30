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
            .http3(true)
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
        .http3(true)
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
                .http3(true)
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
            .http3(true)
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
                .http3(true)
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
        .http3(true)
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
            .http3(true)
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
