use crate::proxy::common::{
    Arc, AtomicBool, AtomicOrdering, AtomicUsize, Bytes, Duration, Full, HttpEngine, Infallible,
    ProxyKeepaliveCountingConnector, Response, SocketAddr, TcpConnector, TcpListener, TokioRuntime,
    assert_connect_for_target_has_auth, captured_connects, connect_proxy,
    connect_proxy_with_capture, connect_target, h1_server, h1_server_with,
};
#[cfg(feature = "rustls")]
use crate::proxy::common::{
    client_config_trusting, negotiated_tls_server, socks4_proxy, socks5_proxy, tls_connect_proxy,
    tls_connect_proxy_with_capture, tls_h2_only_proxy,
};

#[derive(Clone, Default)]
struct ProxyPhaseObserver(Arc<std::sync::Mutex<Vec<&'static str>>>);

impl aioduct::Observer for ProxyPhaseObserver {
    type Context = ();
    type Observation = Self;
    type ConnectionObservation = Self;
    fn begin(&self, _: aioduct::RequestInfo<'_>, _: Option<()>) -> (aioduct::Interest, Self) {
        (aioduct::Interest::CONNECTION_ACQUISITION, self.clone())
    }

    fn begin_connection(&self) -> (aioduct::Interest, Self) {
        (aioduct::Interest::CONNECTION_ESTABLISHMENT, self.clone())
    }
}

impl aioduct::RequestObservation for ProxyPhaseObserver {
    fn on_connection_acquisition(&self, event: &aioduct::ConnectionAcquisitionEvent<'_>) {
        if matches!(
            event,
            aioduct::ConnectionAcquisitionEvent::PhaseCompleted {
                phase: aioduct::ConnectionAcquisitionPhase::Dns,
                ..
            }
        ) {
            self.0.lock().unwrap().push("dns");
        }
    }
}

impl aioduct::ConnectionObservation for ProxyPhaseObserver {
    fn on_connection(&self, event: &aioduct::ConnectionObservationEvent<'_>) {
        let phase = match event {
            aioduct::ConnectionObservationEvent::PhaseCompleted {
                phase: aioduct::ConnectionEstablishmentPhase::TcpConnect,
                ..
            } => Some("tcp"),
            aioduct::ConnectionObservationEvent::PhaseCompleted {
                phase: aioduct::ConnectionEstablishmentPhase::TlsHandshake,
                ..
            } => Some("tls"),
            _ => None,
        };
        if let Some(phase) = phase {
            self.0.lock().unwrap().push(phase);
        }
    }
}

impl ProxyPhaseObserver {
    fn phases(&self) -> Vec<&'static str> {
        self.0.lock().unwrap().clone()
    }
}

#[cfg(feature = "rustls")]
#[derive(Clone, Default)]
struct TlsCompletionObserver(Arc<std::sync::Mutex<usize>>);
#[cfg(feature = "rustls")]
aioduct_test_support::impl_connection_observer!(TlsCompletionObserver);
#[cfg(feature = "rustls")]
impl aioduct::ConnectionObservation for TlsCompletionObserver {
    fn on_connection(&self, event: &aioduct::ConnectionObservationEvent<'_>) {
        if matches!(
            event,
            aioduct::ConnectionObservationEvent::PhaseCompleted {
                phase: aioduct::ConnectionEstablishmentPhase::TlsHandshake,
                ..
            }
        ) {
            *self.0.lock().unwrap() += 1;
        }
    }
}
#[cfg(feature = "rustls")]
impl TlsCompletionObserver {
    fn completions(&self) -> usize {
        *self.0.lock().unwrap()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum LiveProxyPhase {
    Tcp,
    Tls,
}
#[derive(Clone)]
struct LiveProxyPhaseObserver(tokio::sync::mpsc::UnboundedSender<LiveProxyPhase>);
aioduct_test_support::impl_connection_observer!(LiveProxyPhaseObserver);
impl aioduct::ConnectionObservation for LiveProxyPhaseObserver {
    fn on_connection(&self, event: &aioduct::ConnectionObservationEvent<'_>) {
        let phase = match event {
            aioduct::ConnectionObservationEvent::PhaseCompleted {
                phase: aioduct::ConnectionEstablishmentPhase::TcpConnect,
                ..
            } => Some(LiveProxyPhase::Tcp),
            aioduct::ConnectionObservationEvent::PhaseCompleted {
                phase: aioduct::ConnectionEstablishmentPhase::TlsHandshake,
                ..
            } => Some(LiveProxyPhase::Tls),
            _ => None,
        };
        if let Some(phase) = phase {
            let _ = self.0.send(phase);
        }
    }
}

#[tokio::test]
async fn proxy_tcp_observer_phase_fires_while_connect_is_stalled() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let release = Arc::new(tokio::sync::Notify::new());
    let server_release = release.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        server_release.notified().await;
        drop(stream);
    });

    let (phase_tx, mut phase_rx) = tokio::sync::mpsc::unbounded_channel();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .observer(LiveProxyPhaseObserver(phase_tx))
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let request = tokio::spawn(async move {
        client
            .get("http://origin.test/observer-stall")
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
    });

    let phase = tokio::time::timeout(std::time::Duration::from_secs(1), phase_rx.recv())
        .await
        .expect("proxy TCP observer event was buffered behind CONNECT")
        .unwrap();
    assert_eq!(phase, LiveProxyPhase::Tcp);
    assert!(
        !request.is_finished(),
        "request completed before CONNECT resumed"
    );

    release.notify_one();
    assert!(request.await.unwrap().is_err());
}

#[tokio::test]
async fn invalid_proxy_plans_fail_before_opening_a_proxy_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();

    let invalid_header = aioduct::ProxyConfig::http(&format!("http://{proxy_addr}"))
        .unwrap()
        .header(
            http::header::HeaderName::from_static("x-binary"),
            http::HeaderValue::from_bytes(&[0x80]).unwrap(),
        );
    let error = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(invalid_header)
        .build()
        .unwrap()
        .get("http://origin.test/header")
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("CONNECT headers"));

    let framing_header = aioduct::ProxyConfig::http(&format!("http://{proxy_addr}"))
        .unwrap()
        .header(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("1"),
        );
    let error = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(framing_header)
        .build()
        .unwrap()
        .get("http://origin.test/framing-header")
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("controlled by aioduct"));

    let conflicting_auth = aioduct::ProxyConfig::http(&format!("http://{proxy_addr}"))
        .unwrap()
        .basic_auth("user", "password")
        .header(
            http::header::PROXY_AUTHORIZATION,
            http::HeaderValue::from_static("Bearer token"),
        );
    let error = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(conflicting_auth)
        .build()
        .unwrap()
        .get("http://origin.test/conflicting-auth")
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("one Proxy-Authorization source"));

    let socks4a = aioduct::ProxyConfig::socks4(&format!("socks4a://{proxy_addr}")).unwrap();
    let error = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(socks4a)
        .build()
        .unwrap()
        .get("http://[::1]/ipv6")
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("SOCKS4"));
    assert!(error.to_string().contains("IPv6"));

    let nul_user =
        aioduct::ProxyConfig::socks4(&format!("socks4://user%00name@{proxy_addr}")).unwrap();
    let error = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(nul_user)
        .build()
        .unwrap()
        .get("http://origin.test/nul-user")
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("NUL"));

    let long_user = "u".repeat(256);
    let long_credentials = aioduct::ProxyConfig::socks5(&format!("socks5://{proxy_addr}"))
        .unwrap()
        .basic_auth(&long_user, "password");
    let error = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(long_credentials)
        .build()
        .unwrap()
        .get("http://origin.test/long-credentials")
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("255 bytes"));

    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "invalid proxy configuration reached the network"
    );
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn proxy_tls_observer_phase_fires_while_connect_is_stalled() {
    aioduct_test_server::tls::install_crypto_provider();
    let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
    let cert_der = cert.cert_der.clone();
    let mut server_config =
        rustls::ServerConfig::builder_with_provider(aioduct_test_server::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der], cert.key_der)
            .unwrap();
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("localhost:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let release = Arc::new(tokio::sync::Notify::new());
    let server_release = release.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        server_release.notified().await;
        drop(tls);
    });

    let (phase_tx, mut phase_rx) = tokio::sync::mpsc::unbounded_channel();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .add_root_certificates(&[aioduct::tls::Certificate::from_der(cert_der.to_vec())])
        .proxy(
            aioduct::ProxyConfig::https(&format!("https://localhost:{}", proxy_addr.port()))
                .unwrap(),
        )
        .observer(LiveProxyPhaseObserver(phase_tx))
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let request = tokio::spawn(async move {
        client
            .get("http://origin.test/proxy-tls-observer-stall")
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
    });

    let proxy_phases = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        let mut phases = Vec::new();
        loop {
            let phase = phase_rx.recv().await.unwrap();
            let done = matches!(phase, LiveProxyPhase::Tls);
            phases.push(phase);
            if done {
                break phases;
            }
        }
    })
    .await
    .expect("proxy TLS observer event was buffered behind CONNECT");
    assert_eq!(proxy_phases, [LiveProxyPhase::Tcp, LiveProxyPhase::Tls,]);
    assert!(
        !request.is_finished(),
        "request completed before CONNECT resumed"
    );

    release.notify_one();
    assert!(request.await.unwrap().is_err());
}

#[tokio::test]
async fn proxy_establishment_reports_dns_and_tcp_observer_phases() {
    let (target_addr, _counter) = h1_server().await;
    let (proxy_addr, _conns) = connect_proxy().await;
    let observer = ProxyPhaseObserver::default();

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(
            aioduct::ProxyConfig::http(&format!(
                "http://observer-proxy.test:{}",
                proxy_addr.port()
            ))
            .unwrap(),
        )
        .resolve("observer-proxy.test", proxy_addr)
        .observer(observer.clone())
        .build()
        .unwrap();

    let response = client
        .get(&format!("http://{target_addr}/observer"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "hello aioduct");

    let phases = observer.phases();
    assert!(
        phases.contains(&"dns"),
        "missing proxy DNS phase: {phases:?}"
    );
    assert!(
        phases.contains(&"tcp"),
        "missing proxy TCP phase: {phases:?}"
    );
    assert!(
        !phases.contains(&"tls"),
        "plain proxy path emitted TLS: {phases:?}"
    );
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn proxy_establishment_reports_origin_tls_observer_phase() {
    aioduct_test_server::tls::install_crypto_provider();
    let (target_addr, cert_der, _counter) =
        aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await;
    let (proxy_addr, _conns) = connect_proxy().await;
    let observer = ProxyPhaseObserver::default();
    let certificate = aioduct::tls::Certificate::from_der(cert_der.to_vec());

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .add_root_certificates(&[certificate])
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .observer(observer.clone())
        .build()
        .unwrap();

    let response = client
        .get(&format!(
            "https://localhost:{}/observer",
            target_addr.port()
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "hello tls");

    let phases = observer.phases();
    assert!(
        phases.contains(&"dns"),
        "missing proxy DNS phase: {phases:?}"
    );
    assert!(
        phases.contains(&"tcp"),
        "missing proxy TCP phase: {phases:?}"
    );
    assert!(
        phases.contains(&"tls"),
        "missing origin TLS phase: {phases:?}"
    );
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn https_proxy_establishment_reports_proxy_tls_observer_phase() {
    aioduct_test_server::tls::install_crypto_provider();
    let (target_addr, _counter) = h1_server().await;
    let (proxy_addr, proxy_cert, _connections) = tls_connect_proxy().await;
    let observer = ProxyPhaseObserver::default();
    let certificate = aioduct::tls::Certificate::from_der(proxy_cert.to_vec());

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .add_root_certificates(&[certificate])
        .proxy(
            aioduct::ProxyConfig::https(&format!("https://localhost:{}", proxy_addr.port()))
                .unwrap(),
        )
        .observer(observer.clone())
        .build()
        .unwrap();

    let response = client
        .get(&format!("http://{target_addr}/secure-proxy-observer"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "hello aioduct");

    let phases = observer.phases();
    assert!(
        phases.contains(&"dns"),
        "missing proxy DNS phase: {phases:?}"
    );
    assert!(
        phases.contains(&"tcp"),
        "missing proxy TCP phase: {phases:?}"
    );
    assert!(
        phases.contains(&"tls"),
        "missing proxy TLS phase: {phases:?}"
    );
}

#[tokio::test]
async fn http_proxy_uri_auth_reaches_connect_tunnel() {
    let (target_addr, _counter) = h1_server().await;
    let captured_connects = captured_connects();
    let (proxy_addr, _conns) = connect_proxy_with_capture(Some(captured_connects.clone())).await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(
            aioduct::ProxyConfig::http(&format!("http://Aladdin:open%20sesame@{proxy_addr}"))
                .unwrap(),
        )
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{target_addr}/uri-auth"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
    assert_connect_for_target_has_auth(&captured_connects, &target_addr.to_string());
}

#[tokio::test]
async fn test_http_proxy_preserves_host_header() {
    // With CONNECT tunnel, the target directly receives the Host header.
    let (target_addr, _counter) = h1_server_with(|req| async move {
        let host = req
            .headers()
            .get("host")
            .map(|v| v.to_str().unwrap_or("").to_owned())
            .unwrap_or_default();
        let method = req.method().to_string();
        let body = format!("method={method} host={host}");
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
    })
    .await;
    let (proxy_addr, _conns) = connect_proxy().await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{target_addr}/path"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();
    assert!(body.contains("host="), "expected host in body, got: {body}");
}

// Reject the tunnel locally so inspecting CONNECT never needs origin DNS or TLS.
async fn rejecting_connect_proxy() -> (
    SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<http::request::Parts>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let (addr, _) = h1_server_with(move |req| {
        tx.send(req.into_parts().0).unwrap();
        async {
            Ok(Response::builder()
                .status(http::StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                .body(Full::new(Bytes::new()))
                .unwrap())
        }
    })
    .await;
    (addr, rx)
}

const CONNECT_TARGETS: &[(&str, &str)] = &[
    ("http://origin.test/path", "origin.test:80"),
    ("http://origin.test:8080/path", "origin.test:8080"),
    #[cfg(feature = "rustls")]
    ("https://origin.test/path", "origin.test:443"),
    #[cfg(feature = "rustls")]
    ("https://origin.test:8443/path", "origin.test:8443"),
];

#[cfg(not(feature = "rustls"))]
#[tokio::test]
async fn https_without_tls_fails_before_dialing_the_proxy() {
    let (proxy_addr, counter) = h1_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .build()
        .unwrap();
    let err = client
        .get("https://origin.test/")
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(err.inner().unwrap_or(&err), aioduct::AioductError::Tls(_)),
        "{err:?}"
    );
    assert_eq!(counter.connections(), 0);
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn test_proxy_settings_routes_http_and_https_separately() {
    let (http_target_addr, _http_counter) = h1_server().await;
    let (https_target_addr, https_cert, _https_counter) =
        aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await;

    let http_connects = captured_connects();
    let https_connects = captured_connects();
    let (http_proxy_addr, _http_proxy_conns) =
        connect_proxy_with_capture(Some(http_connects.clone())).await;
    let (https_proxy_addr, _https_proxy_conns) =
        connect_proxy_with_capture(Some(https_connects.clone())).await;

    let settings = aioduct::ProxySettings::default()
        .http(aioduct::ProxyConfig::http(&format!("http://{http_proxy_addr}")).unwrap())
        .https(aioduct::ProxyConfig::http(&format!("http://{https_proxy_addr}")).unwrap());

    let connector = aioduct::tls::RustlsConnector::new(
        aioduct_test_server::tls::make_client_config(&https_cert),
    );

    let client: HttpEngine<TokioRuntime, TcpConnector> = HttpEngine::builder()
        .tls(connector)
        .proxy_settings(settings)
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{http_target_addr}/test"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");

    let resp = client
        .get(&format!(
            "https://localhost:{}/test",
            https_target_addr.port()
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "hello tls");

    let http_reqs = http_connects.lock().unwrap();
    assert!(
        http_reqs
            .iter()
            .any(|req| connect_target(req) == http_target_addr.to_string()),
        "HTTP proxy should receive HTTP target CONNECT, got: {http_reqs:?}"
    );
    assert!(
        !http_reqs
            .iter()
            .any(|req| connect_target(req) == format!("localhost:{}", https_target_addr.port())),
        "HTTP proxy should not receive HTTPS target CONNECT, got: {http_reqs:?}"
    );
    drop(http_reqs);

    let https_reqs = https_connects.lock().unwrap();
    assert!(
        https_reqs
            .iter()
            .any(|req| connect_target(req) == format!("localhost:{}", https_target_addr.port())),
        "HTTPS proxy should receive HTTPS target CONNECT, got: {https_reqs:?}"
    );
    assert!(
        !https_reqs
            .iter()
            .any(|req| connect_target(req) == http_target_addr.to_string()),
        "HTTPS proxy should not receive HTTP target CONNECT, got: {https_reqs:?}"
    );
}

#[test]
fn test_socks5h_constructor() {
    assert!(
        aioduct::ProxyConfig::socks5h("socks5h://proxy.example.com:1080").is_ok(),
        "socks5h:// should be accepted"
    );
}

#[test]
fn test_socks5h_constructor_rejects_wrong_scheme() {
    assert!(aioduct::ProxyConfig::socks5h("socks5://proxy.example.com:1080").is_err());
    assert!(aioduct::ProxyConfig::socks5h("http://proxy.example.com:1080").is_err());
}

#[test]
fn test_https_proxy_constructor() {
    assert!(
        aioduct::ProxyConfig::https("https://proxy.example.com:443").is_ok(),
        "https:// should be accepted"
    );
}

#[test]
fn test_https_proxy_constructor_rejects_wrong_scheme() {
    assert!(aioduct::ProxyConfig::https("http://proxy.example.com:443").is_err());
    assert!(aioduct::ProxyConfig::https("socks5://proxy.example.com:443").is_err());
}

#[test]
fn test_socks5_constructor_without_port() {
    // Should accept URI without explicit port (defaults to 1080)
    assert!(
        aioduct::ProxyConfig::socks5("socks5://proxy.example.com").is_ok(),
        "socks5:// without port should be accepted"
    );
}

#[test]
fn test_https_proxy_constructor_without_port() {
    // Should accept URI without explicit port (defaults to 443)
    assert!(
        aioduct::ProxyConfig::https("https://proxy.example.com").is_ok(),
        "https:// without port should be accepted"
    );
}

// --- Integration tests ---

#[tokio::test]
async fn system_proxy_integration() {
    // Run the client with its own proxy environment. Other tests may read
    // process-wide variables concurrently, even while this test holds a lock.
    const CHILD: &str = "AIODUCT_TEST_SYSTEM_PROXY_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
            .system_proxy()
            .build()
            .unwrap();
        for &(url, _) in CONNECT_TARGETS {
            let err = client.get(url).unwrap().send().await.unwrap_err();
            assert!(err.to_string().contains("407"), "{err:?}");
        }
        return;
    }

    let (proxy_addr, mut requests) = rejecting_connect_proxy().await;
    let test_name = format!(
        "{}::system_proxy_integration",
        module_path!().split_once("::").map_or("", |(_, rest)| rest)
    );
    let output = tokio::task::spawn_blocking(move || {
        let proxy_url = format!("http://{proxy_addr}");
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test_name, "--nocapture"])
            .env(CHILD, "1")
            .env("HTTP_PROXY", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("running 1 test"),
        "child failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
        output.status
    );
    for &(_, target) in CONNECT_TARGETS {
        let request = requests.try_recv().unwrap();
        assert_eq!(request.method, http::Method::CONNECT);
        assert_eq!(request.uri, target);
    }
}

#[tokio::test]
async fn proxy_chain_integration() {
    let (target_addr, _) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("target-reached"))))
    })
    .await;

    let captured_connects = captured_connects();
    let (proxy_addr, _conns) = connect_proxy_with_capture(Some(captured_connects.clone())).await;

    let chain = aioduct::ProxyChain::single(
        aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap(),
    );

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy_chain(chain)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{target_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();
    assert_eq!(body, "target-reached");

    let connect_reqs = captured_connects.lock().unwrap();
    assert!(
        connect_reqs
            .iter()
            .any(|req| connect_target(req) == target_addr.to_string()),
        "proxy chain should CONNECT to the target, got: {connect_reqs:?}"
    );
}

#[tokio::test]
async fn force_addr_only_overrides_origin_in_two_hop_proxy_chain() {
    let (target_addr, _) = h1_server().await;
    let first_connects = captured_connects();
    let second_connects = captured_connects();
    let (second_addr, _) = connect_proxy_with_capture(Some(second_connects.clone())).await;
    let (first_addr, _) = connect_proxy_with_capture(Some(first_connects.clone())).await;
    let chain = aioduct::ProxyChain::new(vec![
        aioduct::ProxyConfig::http(&format!("http://{first_addr}")).unwrap(),
        aioduct::ProxyConfig::http(&format!("http://{second_addr}")).unwrap(),
    ]);
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy_chain(chain)
        .build()
        .unwrap();

    let response = client
        .get("http://unresolvable-force-addr.invalid:1/two-hop-forced")
        .unwrap()
        .force_addr(target_addr)
        .send()
        .await
        .unwrap();

    assert_eq!(response.text().await.unwrap(), "hello aioduct");
    let first = first_connects.lock().unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(connect_target(&first[0]), second_addr.to_string());
    let second = second_connects.lock().unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(connect_target(&second[0]), target_addr.to_string());
}

#[cfg(feature = "rustls")]
async fn assert_https_then_socks_chain(second: aioduct::ProxyConfig, expected_second: String) {
    let (target_addr, _) = h1_server().await;
    let first_connects = captured_connects();
    let (first_addr, first_cert, _) =
        tls_connect_proxy_with_capture(Some(first_connects.clone())).await;
    let connector = aioduct::tls::RustlsConnector::new(
        aioduct_test_server::tls::make_client_config(&first_cert),
    );
    let chain = aioduct::ProxyChain::new(vec![
        aioduct::ProxyConfig::https(&format!("https://localhost:{}", first_addr.port())).unwrap(),
        second,
    ]);
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(connector)
        .proxy_chain(chain)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let response = client
        .get(&format!("http://{target_addr}/https-then-socks"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(response.text().await.unwrap(), "hello aioduct");
    let first = first_connects.lock().unwrap();
    assert!(
        first
            .iter()
            .any(|request| connect_target(request) == expected_second),
        "first HTTPS proxy did not CONNECT to the SOCKS proxy: {first:?}"
    );
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn https_then_socks5_chain_executes_both_hops() {
    let second_addr = socks5_proxy().await;
    assert_https_then_socks_chain(
        aioduct::ProxyConfig::socks5(&format!("socks5://{second_addr}")).unwrap(),
        second_addr.to_string(),
    )
    .await;
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn https_then_socks4_chain_executes_both_hops() {
    let second_addr = socks4_proxy().await;
    assert_https_then_socks_chain(
        aioduct::ProxyConfig::socks4(&format!("socks4://{second_addr}")).unwrap(),
        second_addr.to_string(),
    )
    .await;
}

#[tokio::test]
async fn invalid_proxy_chain_fails_before_first_network_io() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first_addr = listener.local_addr().unwrap();
    let chain = aioduct::ProxyChain::new(vec![
        aioduct::ProxyConfig::http(&format!("http://{first_addr}")).unwrap(),
        aioduct::ProxyConfig::http("http://127.0.0.1:9").unwrap(),
        aioduct::ProxyConfig::http("http://127.0.0.1:10").unwrap(),
    ]);
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy_chain(chain)
        .build()
        .unwrap();

    let error = client
        .get("http://127.0.0.1:11/preflight")
        .unwrap()
        .send()
        .await
        .unwrap_err();

    assert!(error.to_string().contains("longer than 2 hops"), "{error}");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "invalid proxy plan opened a network connection"
    );
}

#[cfg(all(feature = "rustls", feature = "http3"))]
#[tokio::test]
async fn exact_h3_proxy_route_fails_before_first_network_io() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .build()
        .unwrap();

    let error = client
        .forward(
            hyper::Request::builder()
                .uri("/ingress")
                .header(http::header::HOST, "downstream.test")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .upstream("https://127.0.0.1:9".parse::<http::Uri>().unwrap())
        .on_request(|parts| parts.version = http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();

    assert!(
        error.to_string().contains("HTTP/3 through a proxy"),
        "{error}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "unsupported HTTP/3 proxy route opened a network connection"
    );
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn required_h2_alpn_survives_https_origin_tunnel() {
    let (target_addr, target_cert, _) = aioduct_test_server::tls::tls_h2_server().await;
    let (proxy_addr, _) = connect_proxy().await;
    let connector = aioduct::tls::RustlsConnector::new(
        aioduct_test_server::tls::make_client_config(&target_cert),
    );
    let observer = TlsCompletionObserver::default();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(connector)
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .observer(observer.clone())
        .build()
        .unwrap();

    let response = client
        .get(&format!(
            "https://localhost:{}/h2-through-proxy",
            target_addr.port()
        ))
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();

    assert_eq!(response.version(), http::Version::HTTP_2);
    assert_eq!(response.text().await.unwrap(), "hello tls");
    assert_eq!(observer.completions(), 1);
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn forwarded_exact_h1_and_h2_survive_https_origin_tunnel() {
    let (target_addr, target_cert) = negotiated_tls_server().await;
    let (proxy_addr, _) = connect_proxy().await;
    let connector = aioduct::tls::RustlsConnector::new(
        aioduct_test_server::tls::make_client_config(&target_cert),
    );
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(connector)
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .build()
        .unwrap();
    let upstream = format!("https://localhost:{}", target_addr.port())
        .parse::<http::Uri>()
        .unwrap();

    let exact_h1 = client
        .forward(
            hyper::Request::builder()
                .uri("/ingress")
                .version(http::Version::HTTP_2)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .upstream(upstream.clone())
        .on_request(|parts| parts.version = http::Version::HTTP_11)
        .send()
        .await
        .unwrap();
    assert_eq!(exact_h1.version(), http::Version::HTTP_2);
    assert_eq!(exact_h1.text().await.unwrap(), "HTTP/1.1");

    let exact_h2 = client
        .forward(
            hyper::Request::builder()
                .uri("/ingress")
                .version(http::Version::HTTP_11)
                .header(http::header::HOST, "downstream.test")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .upstream(upstream)
        .on_request(|parts| parts.version = http::Version::HTTP_2)
        .send()
        .await
        .unwrap();
    assert_eq!(exact_h2.version(), http::Version::HTTP_11);
    assert_eq!(exact_h2.text().await.unwrap(), "HTTP/2.0");
}

#[tokio::test]
async fn no_proxy_cidr_integration() {
    // Target server on localhost
    let (target_addr, _) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("direct"))))
    })
    .await;

    // A "proxy" server that labels responses
    let (proxy_addr, _) = h1_server_with(|req| async move {
        let uri = req.uri().to_string();
        let body = format!("proxied: {uri}");
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
    })
    .await;

    // NoProxy with CIDR 127.0.0.0/8 — covers all localhost IPs
    let settings = aioduct::ProxySettings::all(
        aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap(),
    )
    .no_proxy(aioduct::NoProxy::new("127.0.0.0/8"));

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy_settings(settings)
        .build()
        .unwrap();

    // Request to localhost target should bypass the proxy
    let resp = client
        .get(&format!("http://{target_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "direct");
}

#[tokio::test]
async fn no_proxy_port_specific() {
    let (target_addr, _) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("direct"))))
    })
    .await;

    let captured_connects = captured_connects();
    let (proxy_addr, _) = connect_proxy_with_capture(Some(captured_connects.clone())).await;

    let target_ip = target_addr.ip().to_string();
    let non_matching_port = if target_addr.port() == u16::MAX {
        target_addr.port() - 1
    } else {
        target_addr.port() + 1
    };
    let no_proxy_rule = format!("{target_ip}:{non_matching_port}");

    let settings = aioduct::ProxySettings::all(
        aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap(),
    )
    .no_proxy(aioduct::NoProxy::new(&no_proxy_rule));

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy_settings(settings)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{target_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "direct");
    assert!(
        captured_connects
            .lock()
            .unwrap()
            .iter()
            .any(|req| connect_target(req) == target_addr.to_string()),
        "port mismatch should use proxy CONNECT"
    );

    let before_matching_rule = captured_connects.lock().unwrap().len();
    let settings = aioduct::ProxySettings::all(
        aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap(),
    )
    .no_proxy(aioduct::NoProxy::new(&format!(
        "{target_ip}:{}",
        target_addr.port()
    )));

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy_settings(settings)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{target_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "direct");
    assert_eq!(
        captured_connects.lock().unwrap().len(),
        before_matching_rule,
        "matching host:port no_proxy rule should bypass the proxy"
    );
}

#[tokio::test]
async fn proxy_failure_dns() {
    // Use a hostname that will never resolve to trigger DNS failure
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(
            aioduct::ProxyConfig::http("http://this.hostname.does.not.exist.invalid:80").unwrap(),
        )
        .build()
        .unwrap();

    let err = client
        .get("http://example.com/path")
        .unwrap()
        .send()
        .await
        .unwrap_err();

    assert!(
        err.is_dns(),
        "expected DNS error, got: {err} (is_dns={})",
        err.is_dns()
    );
}

#[tokio::test]
async fn proxy_failure_connection_refused() {
    // Bind a port, get its address, then drop the listener so the port is closed
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(aioduct::ProxyConfig::http(&format!("http://{addr}")).unwrap())
        .build()
        .unwrap();

    let err = client
        .get("http://example.com/path")
        .unwrap()
        .send()
        .await
        .unwrap_err();

    assert!(
        err.is_connect(),
        "expected connect error, got: {err} (is_connect={})",
        err.is_connect()
    );
}

// ── Proxy edge-case tests ─────────────────────────────────────────────

#[tokio::test]
async fn proxy_settings_custom_with_no_proxy_precedence() {
    // Verify no_proxy is checked before custom (settings.rs:96).
    let (proxy_addr, _counter) = h1_server_with(|_req| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("proxied"))))
    })
    .await;

    let (target_addr, _counter) = h1_server().await;

    let called = Arc::new(AtomicBool::new(false));
    let called2 = called.clone();

    let settings = aioduct::ProxySettings::default()
        .custom(move |_url| {
            called2.store(true, AtomicOrdering::SeqCst);
            Some(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        })
        .no_proxy(aioduct::NoProxy::new("127.0.0.1"));

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy_settings(settings)
        .build()
        .unwrap();

    // Target is localhost — no_proxy matches, custom should NOT be called.
    let resp = client
        .get(&format!("http://{target_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    let body = resp.text().await.unwrap();
    assert_eq!(body, "hello aioduct");
    assert!(!called.load(AtomicOrdering::SeqCst));
}

#[tokio::test]
async fn rotating_proxy_selection_binds_credentials_pool_and_transport() {
    let (target_addr, _) = h1_server().await;
    let first_connects = captured_connects();
    let second_connects = captured_connects();
    let (first_addr, first_connections) =
        connect_proxy_with_capture(Some(first_connects.clone())).await;
    let (second_addr, second_connections) =
        connect_proxy_with_capture(Some(second_connects.clone())).await;

    let selector_calls = Arc::new(AtomicUsize::new(0));
    let observed_selector_calls = selector_calls.clone();
    let first = aioduct::ProxyConfig::http(&format!("http://{first_addr}")).unwrap();
    let second = aioduct::ProxyConfig::http(&format!("http://{second_addr}")).unwrap();

    struct CountingResolver(Arc<AtomicUsize>);
    impl aioduct::CredentialResolver for CountingResolver {
        fn resolve(&self, _key: &str) -> Option<(String, String)> {
            self.0.fetch_add(1, AtomicOrdering::SeqCst);
            Some(("Aladdin".to_owned(), "open sesame".to_owned()))
        }
    }
    let resolver_calls = Arc::new(AtomicUsize::new(0));

    let settings = aioduct::ProxySettings::default()
        .custom(move |_uri| {
            let call = observed_selector_calls.fetch_add(1, AtomicOrdering::SeqCst);
            Some(if call.is_multiple_of(2) {
                first.clone()
            } else {
                second.clone()
            })
        })
        .proxy_credential_resolver(CountingResolver(resolver_calls.clone()));
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy_settings(settings)
        .pool_idle_timeout(Duration::from_secs(60))
        .build()
        .unwrap();

    for _ in 0..3 {
        let response = client
            .get(&format!("http://{target_addr}/snapshot"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "hello aioduct");
    }

    assert_eq!(selector_calls.load(AtomicOrdering::SeqCst), 3);
    assert_eq!(resolver_calls.load(AtomicOrdering::SeqCst), 3);
    assert_eq!(first_connections.load(AtomicOrdering::SeqCst), 1);
    assert_eq!(second_connections.load(AtomicOrdering::SeqCst), 1);
    assert_connect_for_target_has_auth(&first_connects, &target_addr.to_string());
    assert_connect_for_target_has_auth(&second_connects, &target_addr.to_string());
}

#[tokio::test]
async fn canonical_proxy_routes_share_pool_identity() {
    let (target_addr, _) = h1_server().await;
    let captured = captured_connects();
    let (proxy_addr, proxy_connections) = connect_proxy_with_capture(Some(captured.clone())).await;
    let selector_calls = Arc::new(AtomicUsize::new(0));
    let observed_selector_calls = selector_calls.clone();
    let first = aioduct::ProxyConfig::http(&format!(
        "http://old:credentials@{proxy_addr}/ignored?route=first"
    ))
    .unwrap()
    .basic_auth("Aladdin", "open sesame");
    let second =
        aioduct::ProxyConfig::http(&format!("http://{proxy_addr}/another-path?route=second"))
            .unwrap()
            .basic_auth("Aladdin", "open sesame");
    let settings = aioduct::ProxySettings::default().custom(move |_uri| {
        let call = observed_selector_calls.fetch_add(1, AtomicOrdering::SeqCst);
        Some(if call.is_multiple_of(2) {
            first.clone()
        } else {
            second.clone()
        })
    });
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy_settings(settings)
        .pool_idle_timeout(Duration::from_secs(60))
        .build()
        .unwrap();

    for path in ["first", "second", "third"] {
        let response = client
            .get(&format!("http://{target_addr}/{path}"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "hello aioduct");
    }

    assert_eq!(selector_calls.load(AtomicOrdering::SeqCst), 3);
    assert_eq!(proxy_connections.load(AtomicOrdering::SeqCst), 1);
    assert_connect_for_target_has_auth(&captured, &target_addr.to_string());
}

#[tokio::test]
async fn proxy_pool_diagnostics_use_engine_scoped_opaque_route_labels() {
    let (target_addr, _) = h1_server().await;
    let (proxy_addr, _) = connect_proxy().await;
    let proxy = aioduct::ProxyConfig::http(&format!("http://{proxy_addr}"))
        .unwrap()
        .basic_auth("diagnostic-user", "diagnostic-password")
        .header(
            http::header::HeaderName::from_static("x-route-token"),
            http::HeaderValue::from_static("diagnostic-secret"),
        );

    let first = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(proxy.clone())
        .build()
        .unwrap();
    let second = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(proxy)
        .build()
        .unwrap();

    for client in [&first, &second] {
        let response = client
            .get(&format!("http://{target_addr}/opaque-route"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "hello aioduct");
    }

    let first_label = first.pool_stats().hosts[0].route.clone();
    assert_eq!(first.pool_stats().hosts[0].route, first_label);
    let second_label = second.pool_stats().hosts[0].route.clone();

    assert!(first_label.starts_with("proxy-"), "{first_label}");
    assert_ne!(first_label, second_label);
    for secret in [
        "diagnostic-user",
        "diagnostic-password",
        "diagnostic-secret",
    ] {
        assert!(!first_label.contains(secret));
        assert!(!second_label.contains(secret));
    }
}

#[tokio::test]
async fn proxy_with_redirect_routing() {
    // Target server (behind proxy).
    let (target_addr, _counter) = h1_server().await;

    // Server that redirects to the target.
    let (redirect_addr, _counter) = h1_server_with(move |_req| {
        let target = format!("http://{target_addr}/");
        async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(302)
                    .header("location", target)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        }
    })
    .await;

    // Raw TCP proxy that counts connections and forwards to the redirect server.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let proxy_req_count = Arc::new(AtomicUsize::new(0));
    let prc = Arc::clone(&proxy_req_count);

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(c) => c,
                Err(_) => return,
            };
            prc.fetch_add(1, AtomicOrdering::SeqCst);
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await;
            // Reply with a redirect to the target — the redirect follow-up
            // will also go through the proxy.
            let target = format!("http://{target_addr}/");
            let resp =
                format!("HTTP/1.1 302 Found\r\nlocation: {target}\r\nContent-Length: 0\r\n\r\n");
            stream.write_all(resp.as_bytes()).await.ok();
        }
    });

    // Client configured with the proxy.
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .build()
        .unwrap();

    // Send request to the redirect server through proxy.
    // The redirect server redirects to target; the redirect target also
    // goes through the proxy which redirects again to target (infinite loop).
    // The client will exhaust max_redirects. We verify the proxy saw
    // the request.
    let result = client
        .get(&format!("http://{redirect_addr}/start"))
        .unwrap()
        .send()
        .await;

    // The redirect chain will exhaust max_redirects because the proxy always
    // issues 302 back to the target.
    assert!(
        result.is_err(),
        "redirect loop should exhaust max_redirects"
    );

    // Proxy saw at least the initial request.
    let count = proxy_req_count.load(AtomicOrdering::SeqCst);
    assert!(
        count >= 1,
        "proxy should see the initial request, got {count}"
    );
}

#[test]
fn credential_resolver_global_env() {
    use aioduct::{CredentialResolver, EnvCredentialResolver};

    const CHILD: &str = "AIODUCT_TEST_PROXY_CREDENTIALS";
    if let Ok(case) = std::env::var(CHILD) {
        let expected = (case == "set").then(|| ("user".to_owned(), "pass".to_owned()));
        for key in ["proxy:8080", "other:3128"] {
            assert_eq!(EnvCredentialResolver.resolve(key), expected);
        }
        return;
    }

    let test_name = format!(
        "{}::credential_resolver_global_env",
        module_path!().split_once("::").map_or("", |(_, rest)| rest)
    );
    for case in ["missing", "empty-password", "set"] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", &test_name, "--nocapture"])
            .env(CHILD, case)
            .env_remove("AIODUCT_PROXY_USER")
            .env_remove("AIODUCT_PROXY_PASS");
        if case != "missing" {
            command.env("AIODUCT_PROXY_USER", "user").env(
                "AIODUCT_PROXY_PASS",
                if case == "set" { "pass" } else { "" },
            );
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("running 1 test"),
            "{case}: status={:?}\nstdout={stdout}\nstderr={stderr}",
            output.status
        );
    }
}

#[tokio::test]
async fn proxy_connection_pooling_keeps_targets_separate() {
    let (first_addr, _first_counter) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("first"))))
    })
    .await;
    let (second_addr, _second_counter) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("second"))))
    })
    .await;
    let (proxy_addr, conn_count) = connect_proxy().await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .pool_idle_timeout(std::time::Duration::from_secs(60))
        .pool_max_idle_connections_per_key(5)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{first_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "first");

    let resp = client
        .get(&format!("http://{second_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "second");

    let count = conn_count.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(count, 2, "different targets should use distinct tunnels");
}

#[tokio::test]
async fn proxy_failure_reset_deterministic() {
    // Raw TCP server that accepts then immediately closes (RST).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        // Immediately drop — sends RST, no HTTP response.
        drop(stream);
    });

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy(aioduct::ProxyConfig::http(&format!("http://{addr}")).unwrap())
        .build()
        .unwrap();

    let result = client.get("http://example.com/path").unwrap().send().await;

    assert!(result.is_err(), "proxy reset should produce an error");
}

// ── CONNECT tunnel proxy tests ────────────────────────────────────────────

#[tokio::test]
async fn http_proxy_tunnel_applies_tcp_keepalive_to_proxy_connection() {
    let (target_addr, _counter) = h1_server().await;
    let (proxy_addr, _conns) = connect_proxy().await;

    let connector = ProxyKeepaliveCountingConnector::new();
    let connector_ref = connector.clone();

    let client =
        HttpEngine::<TokioRuntime, ProxyKeepaliveCountingConnector>::builder_with_connector(
            connector,
        )
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .tcp_keepalive(Duration::from_secs(30))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{target_addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");

    assert_eq!(
        connector_ref.keepalive_calls(),
        1,
        "configured tcp_keepalive should apply to the proxy tunnel TCP stream"
    );
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn https_proxy_rejects_h2_only_endpoint_before_connect_bytes() {
    let (proxy_addr, proxy_cert, application_data_seen) = tls_h2_only_proxy().await;
    let connector = aioduct::tls::RustlsConnector::new(
        aioduct_test_server::tls::make_client_config(&proxy_cert),
    );
    let client: HttpEngine<TokioRuntime, TcpConnector> = HttpEngine::builder()
        .tls(connector)
        .proxy(
            aioduct::ProxyConfig::https(&format!("https://localhost:{}", proxy_addr.port()))
                .unwrap(),
        )
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    let result = client
        .get("http://127.0.0.1:9/unreachable")
        .unwrap()
        .send()
        .await;

    assert!(result.is_err(), "an H2-only proxy must be rejected");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !application_data_seen.load(AtomicOrdering::SeqCst),
        "textual CONNECT bytes were sent after non-HTTP/1.1 proxy negotiation"
    );
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn https_proxy_http_target_connect_includes_proxy_auth() {
    let (target_addr, _counter) = h1_server().await;
    let captured = captured_connects();
    let (proxy_addr, proxy_cert, _conns) =
        tls_connect_proxy_with_capture(Some(captured.clone())).await;

    let client_config = aioduct_test_server::tls::make_client_config(&proxy_cert);
    let connector = aioduct::tls::RustlsConnector::new(client_config);

    let client: HttpEngine<TokioRuntime, TcpConnector> = HttpEngine::builder()
        .tls(connector)
        .proxy(
            aioduct::ProxyConfig::https(&format!("https://localhost:{}", proxy_addr.port()))
                .unwrap()
                .basic_auth("Aladdin", "open sesame"),
        )
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{target_addr}/path"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");

    assert_connect_for_target_has_auth(&captured, &target_addr.to_string());
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn https_proxy_https_target_connect_includes_proxy_auth() {
    let (origin_addr, origin_cert, _origin_counter) =
        aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await;
    let captured = captured_connects();
    let (proxy_addr, proxy_cert, _conns) =
        tls_connect_proxy_with_capture(Some(captured.clone())).await;

    let client_config = client_config_trusting(&[proxy_cert, origin_cert]);
    let connector = aioduct::tls::RustlsConnector::new(client_config);

    let client: HttpEngine<TokioRuntime, TcpConnector> = HttpEngine::builder()
        .tls(connector)
        .proxy(
            aioduct::ProxyConfig::https(&format!("https://localhost:{}", proxy_addr.port()))
                .unwrap()
                .basic_auth("Aladdin", "open sesame"),
        )
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("https://localhost:{}/", origin_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello tls");

    assert_connect_for_target_has_auth(&captured, &format!("localhost:{}", origin_addr.port()));
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn http_proxy_auth_survives_http_to_https_redirect() {
    let (target_addr, target_cert, _target_counter) =
        aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await;
    let location = format!("https://localhost:{}/final", target_addr.port());
    let (redirect_addr, _redirect_counter) = h1_server_with(move |_req| {
        let location = location.clone();
        async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(http::StatusCode::FOUND)
                    .header(http::header::LOCATION, location)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        }
    })
    .await;

    let captured = captured_connects();
    let (proxy_addr, _conns) = connect_proxy_with_capture(Some(captured.clone())).await;
    let connector = aioduct::tls::RustlsConnector::new(
        aioduct_test_server::tls::make_client_config(&target_cert),
    );

    let client: HttpEngine<TokioRuntime, TcpConnector> = HttpEngine::builder()
        .tls(connector)
        .proxy(
            aioduct::ProxyConfig::http(&format!("http://{proxy_addr}"))
                .unwrap()
                .basic_auth("Aladdin", "open sesame"),
        )
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{redirect_addr}/start"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello tls");

    assert_connect_for_target_has_auth(&captured, &redirect_addr.to_string());
    assert_connect_for_target_has_auth(&captured, &format!("localhost:{}", target_addr.port()));
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn http_proxy_auth_survives_https_to_http_redirect() {
    let (target_addr, _target_counter) = h1_server().await;
    let location = format!("http://{target_addr}/final");
    let (redirect_addr, redirect_cert, _redirect_counter) =
        aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], move |_req| {
            let location = location.clone();
            async move {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(http::StatusCode::FOUND)
                        .header(http::header::LOCATION, location)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            }
        })
        .await;

    let captured = captured_connects();
    let (proxy_addr, _conns) = connect_proxy_with_capture(Some(captured.clone())).await;
    let connector = aioduct::tls::RustlsConnector::new(
        aioduct_test_server::tls::make_client_config(&redirect_cert),
    );

    let client: HttpEngine<TokioRuntime, TcpConnector> = HttpEngine::builder()
        .tls(connector)
        .proxy(
            aioduct::ProxyConfig::http(&format!("http://{proxy_addr}"))
                .unwrap()
                .basic_auth("Aladdin", "open sesame"),
        )
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("https://localhost:{}/start", redirect_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");

    assert_connect_for_target_has_auth(&captured, &format!("localhost:{}", redirect_addr.port()));
    assert_connect_for_target_has_auth(&captured, &target_addr.to_string());
}

/// End-to-end double-TLS: an HTTPS target reached through an `https://` proxy.
/// This is the other branch of the HTTPS-proxy connect logic
/// (`connect_tunnel_send`): client→proxy TLS, then HTTP CONNECT over that pipe,
/// then a second client→origin TLS handshake *inside* the tunnel. The proxy
/// relays raw bytes, so the inner origin TLS is opaque to it. The single client
/// connector must trust both the proxy cert and the origin cert.
#[cfg(feature = "rustls")]
#[tokio::test]
async fn https_proxy_tls_to_proxy_reaches_https_target() {
    let (origin_addr, origin_cert, _origin_counter) =
        aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await;
    let (proxy_addr, proxy_cert, conns) = tls_connect_proxy().await;

    // One connector trusting both the proxy and the origin certs.
    let client_config = client_config_trusting(&[proxy_cert, origin_cert]);
    let connector = aioduct::tls::RustlsConnector::new(client_config);

    let client: HttpEngine<TokioRuntime, TcpConnector> = HttpEngine::builder()
        .tls(connector)
        .proxy(
            aioduct::ProxyConfig::https(&format!("https://localhost:{}", proxy_addr.port()))
                .unwrap(),
        )
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    // The origin uses a `localhost` cert, so the CONNECT target and origin SNI
    // must be `localhost` for verification to pass inside the tunnel.
    let resp = client
        .get(&format!("https://localhost:{}/", origin_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello tls");
    assert!(
        conns.load(AtomicOrdering::SeqCst) >= 1,
        "the TLS proxy should have accepted at least one connection"
    );
}

/// When HTTP/3 is enabled on a client that also has a proxy configured, the
/// proxy must not be bypassed: the client must still tunnel through the proxy
/// rather than attempt a direct HTTP/3 connection to the origin.
#[cfg(all(feature = "rustls", feature = "http3"))]
#[tokio::test]
async fn http3_with_proxy_uses_connect_tunnel() {
    aioduct_test_server::tls::install_crypto_provider();

    let (origin_addr, origin_cert, _origin_counter) =
        aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await;
    let captured = captured_connects();
    let (proxy_addr, _conns) = connect_proxy_with_capture(Some(captured.clone())).await;

    let connector = aioduct::tls::RustlsConnector::new(
        aioduct_test_server::tls::make_client_config(&origin_cert),
    );

    let client: HttpEngine<TokioRuntime, TcpConnector> = HttpEngine::builder()
        .tls(connector)
        .http3(aioduct::Http3Mode::Strict)
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("https://localhost:{}/", origin_addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello tls");

    let connect_reqs = captured.lock().unwrap();
    assert!(
        connect_reqs
            .iter()
            .any(|req| connect_target(req) == format!("localhost:{}", origin_addr.port())),
        "proxy CONNECT tunnel should be used, got: {connect_reqs:?}"
    );
}

/// Two-hop chain: SOCKS5 (first hop) → HTTP second hop.  The second hop
/// requires its own CONNECT before relaying to the origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_chain_socks_then_http_connect() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (target_addr, _counter) = h1_server().await;
    let second_connects = captured_connects();
    let (second_addr, _second_connections) =
        connect_proxy_with_capture(Some(second_connects.clone())).await;

    // SOCKS5 mock: after SOCKS5 handshake, connects to second hop and relays.
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    let second = second_addr;

    tokio::spawn(async move {
        let (mut client, _) = socks_listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let n = client.read(&mut buf).await.unwrap();
        assert!(n >= 3 && buf[0] == 0x05);
        client.write_all(&[0x05, 0x00]).await.unwrap();

        let n = client.read(&mut buf).await.unwrap();
        assert!(n >= 7 && buf[0] == 0x05 && buf[1] == 0x01);

        let mut upstream = tokio::net::TcpStream::connect(second).await.unwrap();
        client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();

        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let chain = aioduct::ProxyChain::new(vec![
        aioduct::ProxyConfig::socks5(&format!("socks5://{socks_addr}")).unwrap(),
        aioduct::ProxyConfig::http(&format!("http://{second_addr}")).unwrap(),
    ]);

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .proxy_chain(chain)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{target_addr}/through-chain"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
    let requests = second_connects.lock().unwrap();
    assert!(
        requests
            .iter()
            .any(|request| connect_target(request) == target_addr.to_string()),
        "second proxy did not CONNECT to the origin: {requests:?}"
    );
}

#[cfg(all(feature = "rustls", feature = "http3"))]
#[tokio::test]
async fn alt_svc_never_bypasses_proxy_or_no_proxy_and_proxied_responses_do_not_poison_cache() {
    let (h3_addr, _, h3_counter) = aioduct_test_server::h3::h3_server().await;
    let h3_port = h3_addr.port();

    // Case 1: Direct origin (matched by port-scoped NO_PROXY) advertises an
    // Alt-Svc on a different host/port that is NOT in NO_PROXY. The client must
    // NOT bypass the proxy via direct QUIC to the advertised host or port.
    let alt_other_host = format!("h3=\"alt-proxied.test:{h3_port}\"; ma=3600");
    let alt_other_port = format!("h3=\":{h3_port}\"; ma=3600");
    for advertisement in [alt_other_host, alt_other_port] {
        let header_value = advertisement.clone();
        let (origin_addr, _, origin_counter) =
            aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], move |_req| {
                let header_value = header_value.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .header(http::header::ALT_SVC, header_value)
                            .body(Full::new(Bytes::from_static(b"origin-tcp")))
                            .unwrap(),
                    )
                }
            })
            .await;
        let (proxy_addr, _) = connect_proxy().await;
        let origin_port = origin_addr.port();
        let settings = aioduct::ProxySettings::all(
            aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap(),
        )
        .no_proxy(aioduct::NoProxy::new(&format!("origin.test:{origin_port}")));

        let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
            .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
            .http3(aioduct::Http3Mode::AltSvc)
            .proxy_settings(settings)
            .resolver(move |req: aioduct::ResolveRequest| async move {
                if req.host == "alt-proxied.test" || req.port == h3_port {
                    Ok(vec![h3_addr])
                } else {
                    Ok(vec![origin_addr])
                }
            })
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!("https://origin.test:{origin_port}/check");
        for _ in 0..2 {
            let resp = client.get(&url).unwrap().send().await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            assert_eq!(
                resp.version(),
                http::Version::HTTP_11,
                "Alt-Svc `{advertisement}` must not bypass proxy/NO_PROXY via direct QUIC"
            );
            assert_eq!(resp.text().await.unwrap(), "origin-tcp");
        }
        assert_eq!(origin_counter.requests(), 2);
        assert_eq!(h3_counter.requests(), 0);
    }

    // Case 2: Proxied HTTPS response carrying Alt-Svc must NOT poison the cache.
    let (proxied_origin_addr, _, proxied_origin_counter) =
        aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], move |_req| async move {
            Ok::<_, std::convert::Infallible>(
                http::Response::builder()
                    .header(http::header::ALT_SVC, format!("h3=\":{h3_port}\"; ma=3600"))
                    .body(Full::new(Bytes::from_static(b"proxied-tcp")))
                    .unwrap(),
            )
        })
        .await;
    let connects = captured_connects();
    let (proxy_addr, _) = connect_proxy_with_capture(Some(connects.clone())).await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::AltSvc)
        .proxy(aioduct::ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let url = format!("https://127.0.0.1:{}/proxied", proxied_origin_addr.port());
    for _ in 0..2 {
        let resp = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.version(), http::Version::HTTP_11);
        assert_eq!(resp.text().await.unwrap(), "proxied-tcp");
    }
    assert_eq!(proxied_origin_counter.requests(), 2);
    assert_eq!(h3_counter.requests(), 0);
    assert!(
        !connects.lock().unwrap().is_empty(),
        "proxied requests must stay on the proxy tunnel"
    );

    // Case 3: Stateful CustomProxy returning proxied on request 1 and direct on
    // request 2 must NOT poison the Alt-Svc cache from request 1 (and must not
    // re-invoke CustomProxy post-response).
    let (stateful_origin_addr, _, stateful_origin_counter) =
        aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], move |_req| async move {
            Ok::<_, std::convert::Infallible>(
                http::Response::builder()
                    .header(http::header::ALT_SVC, format!("h3=\":{h3_port}\"; ma=3600"))
                    .body(Full::new(Bytes::from_static(b"stateful-tcp")))
                    .unwrap(),
            )
        })
        .await;
    let (stateful_proxy_addr, _) = connect_proxy().await;
    let custom_calls = Arc::new(AtomicUsize::new(0));
    let custom_calls_cb = Arc::clone(&custom_calls);
    let proxy_cfg = aioduct::ProxyConfig::http(&format!("http://{stateful_proxy_addr}")).unwrap();
    let stateful_settings = aioduct::ProxySettings::default().custom(move |_uri| {
        if custom_calls_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            Some(proxy_cfg.clone())
        } else {
            None
        }
    });
    let stateful_client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::AltSvc)
        .proxy_settings(stateful_settings)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let stateful_url = format!("https://127.0.0.1:{}/stateful", stateful_origin_addr.port());
    let first = stateful_client
        .get(&stateful_url)
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(first.version(), http::Version::HTTP_11);
    assert_eq!(first.text().await.unwrap(), "stateful-tcp");
    assert_eq!(
        custom_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "CustomProxy must not be re-invoked post-response when checking Alt-Svc caching"
    );
    // Request 2 is direct; because request 1 was proxied, its Alt-Svc was NOT cached,
    // so request 2 uses TCP rather than dialing h3_addr!
    let second = stateful_client
        .get(&stateful_url)
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(second.version(), http::Version::HTTP_11);
    assert_eq!(second.text().await.unwrap(), "stateful-tcp");
    assert_eq!(stateful_origin_counter.requests(), 2);
    assert_eq!(h3_counter.requests(), 0);

    // Case 4: Proxied `forward()` responses must strip the internal
    // ProxiedResponse marker so no private extensions leak to callers.
    let forwarded = client
        .forward(
            hyper::Request::builder()
                .uri("/proxied-forward")
                .header(http::header::HOST, "downstream.test")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .upstream(
            format!("https://127.0.0.1:{}/proxied", proxied_origin_addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(forwarded.status(), http::StatusCode::OK);
    assert!(
        forwarded.extensions().is_empty(),
        "proxied forward response must not leak internal extensions"
    );
}
