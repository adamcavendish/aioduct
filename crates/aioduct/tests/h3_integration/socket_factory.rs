use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::tls::RustlsConnector;
use aioduct::{
    AddressFamily, AioductError, H3UdpSocketFactory, Http3Config, NoEndpointsReason, TokioClient,
};
use aioduct_test_server::h3::h3_server;
use bytes::Bytes;
use http::Version;
use quinn::{AsyncUdpSocket, Runtime as _};

struct CountingUdpFactory {
    shared_binds: AtomicUsize,
    exclusive_binds: AtomicUsize,
    ipv4_only: bool,
    reject_bind: bool,
    exclusive_remotes: Mutex<Vec<SocketAddr>>,
    retain_exclusive_clone: bool,
    retained: Mutex<Vec<Arc<dyn AsyncUdpSocket>>>,
}

impl CountingUdpFactory {
    fn new(ipv4_only: bool) -> Self {
        Self {
            shared_binds: AtomicUsize::new(0),
            exclusive_binds: AtomicUsize::new(0),
            ipv4_only,
            reject_bind: false,
            exclusive_remotes: Mutex::new(Vec::new()),
            retain_exclusive_clone: false,
            retained: Mutex::new(Vec::new()),
        }
    }

    fn retaining_clones() -> Self {
        Self {
            retain_exclusive_clone: true,
            ..Self::new(true)
        }
    }

    fn wrap_os_udp(local: IpAddr) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let socket = UdpSocket::bind(SocketAddr::new(local, 0))?;
        quinn::TokioRuntime.wrap_udp_socket(socket)
    }
}

impl H3UdpSocketFactory for CountingUdpFactory {
    fn bind_shared(&self, local: IpAddr) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        if self.ipv4_only && local.is_ipv6() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPv6 disabled in test factory",
            ));
        }
        self.shared_binds.fetch_add(1, Ordering::Relaxed);
        Self::wrap_os_udp(local)
    }

    fn bind_exclusive(
        &self,
        local: IpAddr,
        remote: SocketAddr,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        self.exclusive_binds.fetch_add(1, Ordering::Relaxed);
        self.exclusive_remotes.lock().unwrap().push(remote);
        if self.reject_bind {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        let socket = Self::wrap_os_udp(local)?;
        if self.retain_exclusive_clone {
            self.retained.lock().unwrap().push(Arc::clone(&socket));
        }
        Ok(socket)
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
        .http3(true)
        .unwrap()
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
    let echoed = resp.bytes().await.unwrap();
    assert_eq!(echoed, payload);
    assert_eq!(counter.requests(), 1);
}

#[tokio::test]
async fn custom_udp_socket_factory_exclusive_mode_serves_and_disposes() {
    let (addr, _cert, counter) = aioduct_test_server::h3::h3_server().await;

    let factory = Arc::new(CountingUdpFactory::new(/* ipv4_only */ true));
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .unwrap()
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
async fn custom_udp_socket_factory_exclusive_mode_rejects_retained_clone() {
    let (addr, _cert, counter) = aioduct_test_server::h3::h3_server().await;

    let factory = Arc::new(CountingUdpFactory::retaining_clones());
    let client = TokioClient::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .unwrap()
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
        err.to_string().contains("uniquely owned"),
        "expected unique ownership error, got: {err}"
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
        .http3(true)
        .unwrap()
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
        .http3(true)
        .unwrap()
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
        .http3(true)
        .unwrap()
        .client_side_load_balancing(Default::default())
        .address_family(AddressFamily::PreferIpv6)
        .resolve_to_addrs("localhost", &[other, addr])
        .h3_udp_socket_factory(Arc::new(CountingUdpFactory::new(/* ipv4_only */ true)))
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
        .http3(true)
        .unwrap()
        .client_side_load_balancing(Default::default())
        .resolve("localhost", SocketAddr::from((Ipv6Addr::LOCALHOST, 443)))
        .h3_udp_socket_factory(Arc::new(CountingUdpFactory::new(/* ipv4_only */ true)))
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
