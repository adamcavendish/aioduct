use std::convert::Infallible;
use std::time::Duration;

use aioduct::runtime::{ConnectorSend, RuntimePoll, TokioRuntime, tokio_rt::TcpConnector};
use aioduct::{HttpEngine, HttpEngineBuilder, RetryConfig, RetryDecision, RetryOutcome};
use aioduct_test_server::ConnectionCounter;
use bytes::Bytes;
use http::{StatusCode, Version, header::ALT_SVC};
use http_body_util::Full;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Advertisement {
    FromOrigin421,
    SeparateLinesOnOrigin421(&'static str),
    SeparateClearAndAdOnOrigin421,
    OneService,
    TwoServices,
    InvalidPort(StatusCode),
}

struct Peers {
    url: String,
    tcp: ConnectionCounter,
    a: ConnectionCounter,
    b: ConnectionCounter,
}

async fn peers(scenario: Advertisement) -> Peers {
    let (a_addr, _, a) =
        aioduct_test_server::h3::h3_server_streaming(move |req, mut stream| async move {
            let head = match (req.uri().path(), scenario) {
                ("/reject", Advertisement::InvalidPort(status)) => http::Response::builder()
                    .status(status)
                    .header(ALT_SVC, r#"h3=":bad-port""#),
                ("/reject", _) => http::Response::builder().status(StatusCode::MISDIRECTED_REQUEST),
                ("/clear", _) => http::Response::builder()
                    .status(StatusCode::MISDIRECTED_REQUEST)
                    .header(ALT_SVC, "clear"),
                _ => http::Response::builder(),
            };
            stream.send_response(head.body(()).unwrap()).await.unwrap();
            stream.send_data(Bytes::from_static(b"A")).await.unwrap();
            stream.finish().await.unwrap();
        })
        .await;
    let (b_addr, _, b) =
        aioduct_test_server::h3::h3_server_with(|_, _| (StatusCode::OK, Bytes::from_static(b"B")))
            .await;
    let (addr, _, tcp) =
        aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], move |req| async move {
            let mut head = http::Response::builder();
            if req.uri().path() == "/seed" {
                if scenario == Advertisement::SeparateClearAndAdOnOrigin421 {
                    head = head
                        .header(ALT_SVC, "clear")
                        .header(ALT_SVC, format!(r#"h3=":{}""#, b_addr.port()))
                        .status(StatusCode::MISDIRECTED_REQUEST);
                } else {
                    let mut ad = format!("h3=\":{}\"", a_addr.port());
                    if scenario == Advertisement::TwoServices {
                        ad.push_str(&format!(", h3=\":{}\"", b_addr.port()));
                    }
                    head = head.header(ALT_SVC, ad);
                    if let Advertisement::SeparateLinesOnOrigin421(protocol) = scenario {
                        head = head.header(ALT_SVC, format!(r#"{protocol}=":{}""#, b_addr.port()));
                    }
                    if matches!(
                        scenario,
                        Advertisement::FromOrigin421 | Advertisement::SeparateLinesOnOrigin421(_)
                    ) {
                        head = head.status(StatusCode::MISDIRECTED_REQUEST);
                    }
                }
            }
            Ok::<_, Infallible>(head.body(Full::new(Bytes::from_static(b"TCP"))).unwrap())
        })
        .await;
    Peers {
        url: format!("https://{addr}"),
        tcp,
        a,
        b,
    }
}

fn builder<R: RuntimePoll, C: ConnectorSend + Default>() -> HttpEngineBuilder<R, C> {
    HttpEngine::<R, C>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .alt_svc_h3(true)
        .unwrap()
        .http3_config(super::loopback_quic_config())
        .retry(RetryConfig::default().max_retries(0))
        .timeout(Duration::from_secs(5))
}

async fn check_routes<R: RuntimePoll, C: ConnectorSend + Default>(
    peers: Peers,
    scenario: Advertisement,
) {
    let client = builder::<R, C>().build().unwrap();
    let get = |path| client.get(&format!("{}{path}", peers.url)).unwrap();
    let seed = get("/seed").send().await.unwrap();
    let seed_status = if matches!(
        scenario,
        Advertisement::FromOrigin421
            | Advertisement::SeparateLinesOnOrigin421(_)
            | Advertisement::SeparateClearAndAdOnOrigin421
    ) {
        StatusCode::MISDIRECTED_REQUEST
    } else {
        StatusCode::OK
    };
    assert_eq!(
        (seed.status(), seed.version()),
        (seed_status, Version::HTTP_11)
    );
    assert_eq!(seed.text().await.unwrap(), "TCP");
    if seed_status == StatusCode::OK {
        let reject = get("/reject").send().await.unwrap();
        let status = if let Advertisement::InvalidPort(status) = scenario {
            assert_eq!(reject.headers()[ALT_SVC], r#"h3=":bad-port""#);
            status
        } else {
            StatusCode::MISDIRECTED_REQUEST
        };
        assert_eq!(
            (reject.status(), reject.version()),
            (status, Version::HTTP_3)
        );
        assert_eq!(reject.text().await.unwrap(), "A");
    }
    let next = get("/next").send().await.unwrap();
    if scenario == Advertisement::SeparateClearAndAdOnOrigin421 {
        assert_eq!(
            (next.status(), next.version()),
            (StatusCode::OK, Version::HTTP_11)
        );
        assert_eq!(next.text().await.unwrap(), "TCP");
        assert_eq!(
            (peers.tcp.requests(), peers.a.requests(), peers.b.requests()),
            (2, 0, 0)
        );
        return;
    }
    assert_eq!(
        (next.status(), next.version()),
        (StatusCode::OK, Version::HTTP_3)
    );
    let (peer, a_count, b_count) = match scenario {
        Advertisement::FromOrigin421 | Advertisement::SeparateLinesOnOrigin421(_) => ("A", 1, 0),
        _ => ("A", 2, 0),
    };
    assert_eq!(next.text().await.unwrap(), peer);
    assert_eq!(
        (peers.tcp.requests(), peers.a.requests(), peers.b.requests()),
        (1, a_count, b_count)
    );
}

fn check(scenario: Advertisement) {
    let run = || async {
        check_routes::<TokioRuntime, TcpConnector>(peers(scenario).await, scenario).await
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run());
    let multi = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    multi.block_on(run());
    #[cfg(feature = "smol")]
    smol::block_on(check_routes::<
        aioduct::runtime::SmolRuntime,
        aioduct::runtime::smol_rt::TcpConnector,
    >(multi.block_on(peers(scenario)), scenario));
}

#[test]
fn origin_421_can_advertise_h3() {
    check(Advertisement::FromOrigin421);
}

//= references/rfc/rfc7838.txt#section-3
//# A field value containing the special value "clear" indicates that the
//# origin requests all alternatives for that origin to be invalidated
//# (including those specified in the same response, in case of an
//# invalid reply containing both "clear" and alternative services).
#[test]
fn origin_421_combines_separate_alt_svc_lines_with_clear_precedence() {
    check(Advertisement::SeparateLinesOnOrigin421("h3"));
    check(Advertisement::SeparateLinesOnOrigin421("h3-29"));
    check(Advertisement::SeparateClearAndAdOnOrigin421);
}

#[test]
fn service_421_without_alt_svc_keeps_the_only_service() {
    check(Advertisement::OneService);
}

#[test]
fn service_421_without_alt_svc_keeps_service_order() {
    check(Advertisement::TwoServices);
}

#[test]
fn service_421_with_an_invalid_port_keeps_the_advertised_service() {
    check(Advertisement::InvalidPort(StatusCode::MISDIRECTED_REQUEST));
}

#[test]
fn service_200_with_an_invalid_port_keeps_the_advertised_service() {
    check(Advertisement::InvalidPort(StatusCode::OK));
}

async fn check_advertisement_before_classifier(scenario: Advertisement, seed_status: StatusCode) {
    let peers = peers(scenario).await;
    let client = builder::<TokioRuntime, TcpConnector>().build().unwrap();
    let other = client.clone();
    let clear = format!("{}/clear", peers.url);
    let (start, ready) = tokio::sync::oneshot::channel();
    let (finished, cleared) = std::sync::mpsc::sync_channel(1);
    let clearing = tokio::spawn(async move {
        ready.await.unwrap();
        let response = other.get(&clear).unwrap().send().await.unwrap();
        assert_eq!(
            (response.status(), response.version()),
            (StatusCode::MISDIRECTED_REQUEST, Version::HTTP_3)
        );
        assert_eq!(response.text().await.unwrap(), "A");
        finished.send(()).unwrap();
    });
    let exchange = std::sync::Mutex::new(Some((start, cleared)));
    let policy = RetryConfig::default().max_retries(1).classify(move |ctx| {
        if matches!(ctx.outcome(), RetryOutcome::Status(status) if *status == seed_status) {
            let (start, cleared) = exchange.lock().unwrap().take().unwrap();
            start.send(()).unwrap();
            tokio::task::block_in_place(|| cleared.recv_timeout(Duration::from_secs(5)).unwrap());
        }
        RetryDecision::DoNotRetry
    });
    let get = |path| client.get(&format!("{}{path}", peers.url)).unwrap();
    let seed = get("/seed").retry(policy).send().await.unwrap();
    clearing.await.unwrap();
    assert_eq!(seed.status(), seed_status);
    seed.bytes().await.unwrap();
    assert_eq!(
        get("/next").send().await.unwrap().text().await.unwrap(),
        "TCP"
    );
    assert_eq!((peers.tcp.requests(), peers.a.requests()), (2, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn returned_421_applies_its_advertisement_once_before_the_retry_classifier() {
    check_advertisement_before_classifier(
        Advertisement::FromOrigin421,
        StatusCode::MISDIRECTED_REQUEST,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn returned_200_applies_its_advertisement_once_before_the_retry_classifier() {
    check_advertisement_before_classifier(Advertisement::OneService, StatusCode::OK).await;
}

#[tokio::test]
async fn forwarding_a_421_leaves_discovery_to_the_downstream_client() {
    let peers = peers(Advertisement::FromOrigin421).await;
    let client = builder::<TokioRuntime, TcpConnector>().build().unwrap();
    let request = http::Request::get("/seed")
        .header(http::header::HOST, "downstream.test")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client
        .forward(request)
        .upstream(peers.url.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
    assert!(response.headers().contains_key(ALT_SVC));
    response.bytes().await.unwrap();

    let next = client
        .get(&format!("{}/next", peers.url))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(next.version(), Version::HTTP_11);
    assert_eq!(next.text().await.unwrap(), "TCP");
    assert_eq!((peers.tcp.requests(), peers.a.requests()), (2, 0));
}

//= references/rfc/rfc7838.txt#section-3.1
//# When an Alt-Svc response header field is received from an origin, its
//# value invalidates and replaces all cached alternative services for
//# that origin.
#[tokio::test]
async fn late_421_clear_removes_the_current_advertisement() {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let (b, _, b_count) =
        aioduct_test_server::h3::h3_server_with(|_, _| (StatusCode::OK, Bytes::from_static(b"B")))
            .await;
    let held = Arc::new(Notify::new());
    let reject = Arc::new(Notify::new());
    let (a, _, a_count) = aioduct_test_server::h3::h3_server_streaming({
        let held = held.clone();
        let reject = reject.clone();
        move |request, mut stream| {
            let held = held.clone();
            let reject = reject.clone();
            async move {
                let head = match request.uri().path() {
                    "/held" => {
                        held.notify_one();
                        reject.notified().await;
                        http::Response::builder()
                            .status(StatusCode::MISDIRECTED_REQUEST)
                            .header(ALT_SVC, "clear")
                    }
                    "/rotate" => {
                        http::Response::builder().header(ALT_SVC, format!("h3=\":{}\"", b.port()))
                    }
                    path => panic!("unexpected path on A: {path}"),
                };
                stream.send_response(head.body(()).unwrap()).await.unwrap();
                stream.finish().await.unwrap();
            }
        }
    })
    .await;
    let (origin, _, tcp) =
        aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], move |request| async move {
            let mut head = http::Response::builder();
            if request.uri().path() == "/seed" {
                head = head.header(ALT_SVC, format!("h3=\":{}\"", a.port()));
            }
            Ok::<_, Infallible>(head.body(Full::new(Bytes::from_static(b"TCP"))).unwrap())
        })
        .await;
    let client = builder::<TokioRuntime, TcpConnector>()
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let get = |path| client.get(&format!("https://{origin}{path}")).unwrap();
    assert_eq!(
        get("/seed").send().await.unwrap().text().await.unwrap(),
        "TCP"
    );
    let mut old = Box::pin(get("/held").send());
    tokio::select! {
        _ = held.notified() => {}
        result = &mut old => panic!("A responded before B was advertised: {result:?}"),
    }
    let rotated = get("/rotate").send().await.unwrap();
    assert_eq!(rotated.version(), Version::HTTP_3);
    rotated.bytes().await.unwrap();
    assert_eq!(
        get("/confirm").send().await.unwrap().text().await.unwrap(),
        "B"
    );
    reject.notify_one();
    let late = old.await.unwrap();
    assert_eq!(late.status(), StatusCode::MISDIRECTED_REQUEST);
    late.bytes().await.unwrap();
    let next = get("/next").send().await.unwrap();
    let observed = (
        next.version(),
        next.text().await.unwrap(),
        tcp.requests(),
        a_count.requests(),
        b_count.requests(),
        b_count.connections(),
    );
    assert_eq!(observed, (Version::HTTP_11, "TCP".into(), 2, 2, 1, 1));
}
