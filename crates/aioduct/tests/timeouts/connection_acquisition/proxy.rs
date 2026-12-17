use super::{
    Duration, HttpEngine, ProxyConfig, TcpConnector, TokioRuntime, assert_connect_timeout,
    start_connect_then_stall, start_stalled_tcp_server, start_tls_connect_then_stall,
};
use aioduct_test_support::observation::TestObserver as RecordingObserver;

#[tokio::test]
async fn https_proxy_tls_handshake_uses_the_connection_deadline() {
    let (proxy_addr, task) = start_stalled_tcp_server().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .proxy(ProxyConfig::https(&format!("https://{proxy_addr}")).unwrap())
        .connect_timeout(Duration::from_millis(50))
        .timeout(Duration::from_secs(1))
        .build()
        .unwrap();

    let error = client
        .get("http://origin.test/")
        .unwrap()
        .send()
        .await
        .unwrap_err();

    task.abort();
    assert_connect_timeout(&error);
}

#[tokio::test]
async fn completed_https_proxy_phases_survive_connection_deadline_cancellation() {
    let (proxy_addr, proxy_cert, task) = start_tls_connect_then_stall().await;
    let observer = RecordingObserver::default();
    let connector = aioduct::tls::RustlsConnector::new(
        aioduct_test_server::tls::make_client_config(&proxy_cert),
    );
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(connector)
        .proxy(ProxyConfig::https(&format!("https://localhost:{}", proxy_addr.port())).unwrap())
        .observer(observer.clone())
        .connect_timeout(Duration::from_millis(120))
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    let error = client
        .get("http://origin.test/")
        .unwrap()
        .send()
        .await
        .unwrap_err();

    task.abort();
    assert_connect_timeout(&error);
    let phases = observer.phases();
    assert!(
        phases
            .iter()
            .any(|phase| phase == "EstablishmentComplete(TcpConnect)"),
        "completed proxy TCP phase was lost on cancellation: {phases:?}"
    );
    assert!(
        phases
            .iter()
            .any(|phase| phase == "EstablishmentComplete(TlsHandshake)"),
        "completed proxy TLS phase was lost on cancellation: {phases:?}"
    );
}

#[tokio::test]
async fn proxied_origin_tls_handshake_uses_the_connection_deadline() {
    let (proxy_addr, task) = start_connect_then_stall().await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .proxy(ProxyConfig::http(&format!("http://{proxy_addr}")).unwrap())
        .connect_timeout(Duration::from_millis(50))
        .timeout(Duration::from_secs(1))
        .build()
        .unwrap();

    let error = client
        .get("https://origin.test/")
        .unwrap()
        .send()
        .await
        .unwrap_err();

    task.abort();
    assert_connect_timeout(&error);
}
