use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::runtime::TokioRuntime;
use aioduct::tls::RustlsConnector;
use aioduct::{
    AddressFamily, AioductError, H3UdpSocket, H3UdpSocketFactory, Http3Config, NoEndpointsReason,
    TokioClient, wrap_h3_udp_socket,
};
use aioduct_test_server::h3::h3_server;
use bytes::Bytes;
use http::Version;

struct CountingUdpFactory {
    shared_binds: AtomicUsize,
    exclusive_binds: AtomicUsize,
    ipv4_only: bool,
    reject_bind: bool,
    exclusive_remotes: Mutex<Vec<SocketAddr>>,
}

impl CountingUdpFactory {
    fn new(ipv4_only: bool) -> Self {
        Self {
            shared_binds: AtomicUsize::new(0),
            exclusive_binds: AtomicUsize::new(0),
            ipv4_only,
            reject_bind: false,
            exclusive_remotes: Mutex::new(Vec::new()),
        }
    }

    fn wrap_os_udp(addr: SocketAddr) -> io::Result<Box<dyn H3UdpSocket>> {
        let socket = UdpSocket::bind(addr)?;
        wrap_h3_udp_socket::<TokioRuntime>(socket)
    }
}

impl H3UdpSocketFactory for CountingUdpFactory {
    fn bind_shared(&self, local: SocketAddr) -> io::Result<Arc<dyn H3UdpSocket>> {
        if self.ipv4_only && local.is_ipv6() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPv6 disabled in test factory",
            ));
        }
        self.shared_binds.fetch_add(1, Ordering::Relaxed);
        Self::wrap_os_udp(local).map(Arc::from)
    }

    fn bind_exclusive(
        &self,
        local: IpAddr,
        remote: SocketAddr,
    ) -> io::Result<Box<dyn H3UdpSocket>> {
        self.exclusive_binds.fetch_add(1, Ordering::Relaxed);
        self.exclusive_remotes.lock().unwrap().push(remote);
        if self.reject_bind {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        Self::wrap_os_udp(SocketAddr::new(local, 0))
    }
}

#[tokio::test]
async fn custom_udp_socket_factory_shared_mode_serves_requests() {
    let (addr, _cert, counter) = aioduct_test_server::h3::h3_server_with(|req, body| {
        assert_eq!(req.method(), http::Method::POST);
        (http::StatusCode::OK, body)
    })
    .await;

    let factory = Arc::new(CountingUdpFactory::new(/* ipv4_only */ true));
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .h3_udp_socket_factory(factory.clone())
        .build()
        .unwrap();

    assert_eq!(factory.shared_binds.load(Ordering::Relaxed), 1);
    assert_eq!(factory.exclusive_binds.load(Ordering::Relaxed), 0);

    let payload = Bytes::from(vec![0xAB; 64 * 1024]);
    let resp = client
        .post(&format!("https://127.0.0.1:{}/echo", addr.port()))
        .unwrap()
        .body(payload.clone())
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.version(), http::Version::HTTP_3);
    let tls_info = resp
        .tls_info()
        .expect("HTTP/3 response must populate Response::tls_info()");
    assert_eq!(tls_info.tls_version(), Some("TLSv1.3"));
    assert_eq!(tls_info.peer_certificate(), Some(_cert.as_ref()));
    let echoed = resp.bytes().await.unwrap();
    assert_eq!(echoed, payload);
    assert_eq!(counter.requests(), 1);

    // Pooled HTTP/3 connection reuse must continue populating Response::tls_info()
    // with the exact same normalized TLS version and peer certificate.
    let reused = client
        .post(&format!("https://127.0.0.1:{}/echo2", addr.port()))
        .unwrap()
        .body(Bytes::from_static(b"reused"))
        .send()
        .await
        .unwrap();
    assert_eq!(reused.status(), http::StatusCode::OK);
    assert_eq!(reused.version(), http::Version::HTTP_3);
    let reused_tls = reused
        .tls_info()
        .expect("reused pooled HTTP/3 response must populate Response::tls_info()");
    assert_eq!(reused_tls.tls_version(), Some("TLSv1.3"));
    assert_eq!(reused_tls.peer_certificate(), Some(_cert.as_ref()));
    assert_eq!(reused.bytes().await.unwrap(), Bytes::from_static(b"reused"));
    assert_eq!(counter.requests(), 2);
    assert_eq!(counter.connections(), 1);
}

#[tokio::test]
async fn custom_udp_socket_factory_exclusive_mode_serves_and_disposes() {
    let (addr, _cert, counter) = aioduct_test_server::h3::h3_server().await;

    let factory = Arc::new(CountingUdpFactory::new(/* ipv4_only */ true));
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .no_connection_reuse()
        .pool_max_connections_per_key(1)
        .h3_udp_socket_factory(factory.clone())
        .build()
        .unwrap();

    assert_eq!(factory.shared_binds.load(Ordering::Relaxed), 0);

    for _ in 0..2 {
        let resp = client
            .get(&format!("https://127.0.0.1:{}/", addr.port()))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.version(), http::Version::HTTP_3);
        let _ = resp.bytes().await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while client.pool_stats().connections != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    assert_eq!(factory.exclusive_binds.load(Ordering::Relaxed), 2);
    assert_eq!(*factory.exclusive_remotes.lock().unwrap(), vec![addr, addr]);
    assert_eq!(counter.requests(), 2);
}

#[tokio::test]
async fn custom_udp_socket_factory_exclusive_bind_error_releases_pool_slot() {
    let (addr, _cert, counter) = aioduct_test_server::h3::h3_server().await;

    let factory = Arc::new(CountingUdpFactory {
        reject_bind: true,
        ..CountingUdpFactory::new(/* ipv4_only */ true)
    });
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .pool_max_connections_per_key(1)
        .local_address(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .h3_udp_socket_factory(factory.clone())
        .build()
        .unwrap();

    let err = client
        .get(&format!("https://127.0.0.1:{}/", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap_err();

    assert!(
        matches!(err.inner().unwrap_or(&err), AioductError::Io(e)
            if e.kind() == io::ErrorKind::ConnectionRefused),
        "expected ConnectionRefused bind error, got: {err:?}"
    );
    assert_eq!(counter.requests(), 0);

    tokio::time::timeout(Duration::from_secs(5), async {
        while client.pool_stats().connections != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_info_version_format_is_consistent_across_http2_and_http3() {
    let (h3_addr, _h3_cert, _h3_counter) = aioduct_test_server::h3::h3_server().await;
    let (h2_addr, _h2_cert, _h2_counter) = aioduct_test_server::tls::tls_h2_server().await;

    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .build()
        .unwrap();

    let h3_resp = client
        .get(&format!("https://127.0.0.1:{}/", h3_addr.port()))
        .unwrap()
        .version(Version::HTTP_3)
        .send()
        .await
        .unwrap();
    let h2_resp = client
        .get(&format!("https://127.0.0.1:{}/", h2_addr.port()))
        .unwrap()
        .version(Version::HTTP_2)
        .send()
        .await
        .unwrap();

    assert_eq!(h3_resp.version(), Version::HTTP_3);
    assert_eq!(h2_resp.version(), Version::HTTP_2);
    assert_eq!(
        h3_resp.tls_info().and_then(|t| t.tls_version()),
        Some("TLSv1.3")
    );
    assert_eq!(
        h2_resp.tls_info().and_then(|t| t.tls_version()),
        Some("TLSv1.3")
    );
}

#[tokio::test]
async fn http3_config_windows_and_idle_timeout_take_effect() {
    let (addr, _cert, counter) =
        aioduct_test_server::h3::h3_server_with(|_req, body| (http::StatusCode::OK, body)).await;

    let h3_cfg = Http3Config::new()
        .stream_receive_window(16 * 1024 * 1024)
        .receive_window(32 * 1024 * 1024)
        .send_window(32 * 1024 * 1024)
        .initial_rtt(Duration::from_millis(1))
        .initial_mtu(1400)
        .enable_mtu_discovery(false)
        .keep_alive_interval(None)
        .max_idle_timeout(Some(Duration::from_millis(100)));

    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(h3_cfg)
        .build()
        .unwrap();

    let payload = Bytes::from(vec![0x5A; 256 * 1024]);
    let url = format!("https://127.0.0.1:{}/upload", addr.port());

    let first = client
        .post(&url)
        .unwrap()
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(first.version(), http::Version::HTTP_3);
    assert_eq!(first.bytes().await.unwrap(), payload);
    assert_eq!(counter.connections(), 1);

    // Without keep-alive, the 100ms QUIC idle timeout must close the first
    // connection so the next request dials a second QUIC connection.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let second = client
        .post(&url)
        .unwrap()
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(second.version(), http::Version::HTTP_3);
    assert_eq!(second.bytes().await.unwrap(), payload);
    assert_eq!(counter.requests(), 2);
    assert_eq!(counter.connections(), 2);
}

#[tokio::test]
async fn tokio_managed_quic_does_not_isolate_a_peer_for_local_bind_errors() {
    let factory = Arc::new(CountingUdpFactory {
        reject_bind: true,
        ..CountingUdpFactory::new(/* ipv4_only */ true)
    });
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[]))
        .http3(aioduct::Http3Mode::Strict)
        .pool_max_connections_per_key(4)
        .client_side_load_balancing(Default::default())
        .resolve("localhost", addr)
        .h3_udp_socket_factory(factory.clone())
        .build()
        .unwrap();
    for _ in 0..3 {
        let error = client
            .get("https://localhost/")
            .unwrap()
            .version(Version::HTTP_3)
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(error.inner().unwrap_or(&error), AioductError::Io(e)
            if e.kind() == io::ErrorKind::ConnectionRefused),
            "{error:?}"
        );
    }
    assert_eq!(factory.exclusive_binds.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn tokio_managed_quic_isolation_excludes_unsupported_shared_socket_families() {
    let (addr, _, peer) = h3_server().await;
    let other = SocketAddr::from((Ipv6Addr::LOCALHOST, addr.port()));
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[]))
        .http3(aioduct::Http3Mode::Strict)
        .client_side_load_balancing(Default::default())
        .address_family(AddressFamily::PreferIpv6)
        .resolve_to_addrs("localhost", &[other, addr])
        .h3_udp_socket_factory(CountingUdpFactory::new(/* ipv4_only */ true))
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let get = || {
        client
            .get("https://localhost/")
            .unwrap()
            .version(Version::HTTP_3)
            .send()
    };
    // The untrusted certificate immediately isolates the only usable address.
    let error = get().await.unwrap_err();
    assert_eq!(error.remote_addr(), Some(addr), "{error:?}");
    let error = get().await.unwrap_err();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            AioductError::NoAvailableEndpoints {
                reason: NoEndpointsReason::AllIsolated,
            }
        ),
        "{error:?}"
    );
    assert_eq!(peer.requests(), 0);
}

#[tokio::test]
async fn tokio_managed_quic_reports_no_compatible_socket_family() {
    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[]))
        .http3(aioduct::Http3Mode::Strict)
        .client_side_load_balancing(Default::default())
        .resolve("localhost", SocketAddr::from((Ipv6Addr::LOCALHOST, 443)))
        .h3_udp_socket_factory(CountingUdpFactory::new(/* ipv4_only */ true))
        .build()
        .unwrap();
    let error = client
        .get("https://localhost/")
        .unwrap()
        .version(Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            AioductError::NoAvailableEndpoints {
                reason: NoEndpointsReason::AddressFamilyMismatch,
            }
        ),
        "{error:?}"
    );
}
