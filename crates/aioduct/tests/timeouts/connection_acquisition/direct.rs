#[cfg(feature = "rustls")]
use super::pending;
use super::{
    Bytes, DelayedConnector, DelayedResolver, Duration, Full, HttpEngine, TcpConnector,
    TokioRuntime, assert_connect_timeout,
};
#[cfg(feature = "rustls")]
use aioduct_test_support::observation::TestObserver as RecordingObserver;

#[cfg(feature = "rustls")]
#[tokio::test]
async fn coalescing_dns_uses_the_connection_deadline() {
    let (addr, der, peer) = aioduct_test_server::tls::tls_h2_server().await;
    let observer = RecordingObserver::default();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .add_root_certificates(&[aioduct::tls::Certificate::from_der(der.to_vec())])
        .resolver(move |request: aioduct::ResolveRequest| async move {
            if request.port == addr.port() {
                Ok(vec![addr])
            } else {
                pending().await
            }
        })
        .observer(observer.clone())
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    let warm = client
        .get(&format!("https://localhost:{}/", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(warm.version(), http::Version::HTTP_2);
    warm.bytes().await.unwrap();
    let observed = observer.phases().len();
    let misses = client.pool_stats().checkout_misses;
    // The same certificate name on a different port is a different origin.
    // It has a real SAN candidate, but its DNS resolution never completes.
    let error = client
        .get(&format!("https://localhost:{}/", addr.port() - 1))
        .unwrap()
        .connect_timeout(Duration::from_millis(60))
        .send()
        .await
        .unwrap_err();

    assert_connect_timeout(&error);
    assert!(
        observer.phases()[observed..]
            .iter()
            .any(|phase| phase == "PoolLookup(Miss)"),
        "coalescing timeout must complete the pool checkout observer phase"
    );
    assert_eq!(
        client.pool_stats().checkout_misses,
        misses,
        "alias DNS expired before a fresh dial"
    );
    assert_eq!(peer.connections(), 1);
}

#[tokio::test]
async fn dns_and_tcp_share_one_connection_budget() {
    let (server_addr, _counter) = aioduct_test_server::h1::h1_server().await;
    let phase_delay = Duration::from_millis(80);
    let connector = DelayedConnector {
        inner: TcpConnector,
        delay: phase_delay,
    };
    let client = HttpEngine::<TokioRuntime, DelayedConnector>::builder_with_connector(connector)
        .resolver(DelayedResolver {
            addr: server_addr,
            delay: phase_delay,
        })
        .connect_timeout(Duration::from_millis(130))
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    let error = client
        .get(&format!("http://delayed.test:{}/", server_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap_err();

    assert_connect_timeout(&error);
}

#[tokio::test]
async fn connection_deadline_ends_before_response_waiting() {
    const CONNECT_TIMEOUT: Duration = Duration::from_millis(120);
    let (addr, counter) = aioduct_test_server::h1::h1_server_with(|_request| async {
        // The peer has received the request. Hold its headers past the full setup budget.
        tokio::time::sleep(CONNECT_TIMEOUT + Duration::from_millis(60)).await;
        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(Bytes::from_static(
            b"ok",
        ))))
    })
    .await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    let response = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(response.text().await.unwrap(), "ok");
    assert_eq!(counter.requests(), 1);
}

#[cfg(all(feature = "rustls", feature = "http3"))]
#[tokio::test]
async fn h3_handshake_uses_the_connection_deadline() {
    aioduct_test_server::tls::install_crypto_provider();
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = blackhole.local_addr().unwrap();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .connect_timeout(Duration::from_millis(100))
        .timeout(Duration::from_secs(1))
        .build()
        .unwrap();

    let error = client
        .get(&format!("https://127.0.0.1:{}/", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap_err();

    drop(blackhole);
    assert_connect_timeout(&error);
}

#[cfg(all(feature = "rustls", feature = "http3"))]
#[tokio::test]
async fn h3_force_addr_uses_the_connection_deadline_path() {
    let (addr, _cert, _counter) = aioduct_test_server::h3::h3_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    let response = client
        .get(&format!("https://forced.test:{}/", addr.port()))
        .unwrap()
        .force_addr(addr)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.version(), http::Version::HTTP_3);
}
