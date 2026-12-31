#![cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]

#[cfg(any(feature = "tokio", feature = "compio"))]
use std::time::Duration;

#[cfg(any(feature = "compio", feature = "blocking"))]
use aioduct_test_server::h1::H1Server;

#[cfg(any(feature = "tokio", feature = "compio"))]
use crate::AddressFamily;
use crate::{AioductError, ClientSideLoadBalancingConfig, NoopObserver};

#[cfg(feature = "tokio")]
#[test]
fn tokio_validates_only_the_final_load_balancing_settings() {
    let conflicting = || {
        crate::TokioClient::builder()
            .address_family(AddressFamily::Ipv6Only)
            .local_address("127.0.0.1".parse().unwrap())
    };
    assert!(
        !conflicting()
            .build()
            .unwrap()
            .inner
            .core
            .client_side_load_balancing
    );
    assert!(conflicting().build().unwrap().inner.discovery.is_none());
    assert!(matches!(
        conflicting()
            .client_side_load_balancing(Default::default())
            .build(),
        Err(AioductError::IncompatibleAddressFamily)
    ));
    conflicting()
        .client_side_load_balancing(Default::default())
        .address_family(AddressFamily::PreferIpv6)
        .build()
        .unwrap();

    let config = ClientSideLoadBalancingConfig::default();
    for (invalid, expected) in [
        (
            config.clone().refresh_interval(Duration::ZERO),
            "client_side_load_balancing.refresh_interval",
        ),
        (
            config.clone().min_refresh_interval(Duration::ZERO),
            "client_side_load_balancing.min_refresh_interval",
        ),
    ] {
        assert!(matches!(
            crate::TokioClient::builder()
                .client_side_load_balancing(invalid)
                .build(),
            Err(AioductError::ZeroLimit { field }) if field == expected
        ));
    }
    crate::TokioClient::builder()
        .client_side_load_balancing(config.clone().min_refresh_interval(Duration::ZERO))
        .observer(NoopObserver)
        .client_side_load_balancing(
            config
                .refresh_interval(Duration::ZERO)
                .refresh_interval(Duration::from_secs(3))
                .max_stale(Duration::ZERO),
        )
        .build()
        .unwrap();

    #[cfg(unix)]
    assert!(matches!(
        crate::TokioClient::builder()
            .client_side_load_balancing(Default::default())
            .unix_socket("/tmp/aioduct.sock")
            .build(),
        Err(AioductError::Unsupported(_))
    ));
}

#[cfg(any(feature = "tokio", feature = "smol"))]
fn check_route_error(error: AioductError, expected: &str) {
    assert!(
        matches!(error.inner().unwrap_or(&error), AioductError::Unsupported(msg)
        if msg.contains(expected)),
        "{error:?}"
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_load_balancing_uses_the_current_origin_across_requests_and_clones() {
    let (addr, counter) = aioduct_test_server::h1::h1_server().await;
    let builder = || {
        crate::TokioClient::builder()
            .base_url("http://infer.test/api/")
            .unwrap()
            .resolve("infer.test", addr)
            .resolve("jobs.test", addr)
    };
    let ordinary = builder().build().unwrap();
    assert_eq!(
        ordinary.get("one").unwrap().send().await.unwrap().status(),
        200
    );

    let client = builder()
        .client_side_load_balancing(
            ClientSideLoadBalancingConfig::default().max_stale(Duration::from_secs(30)),
        )
        .observer(NoopObserver)
        .build()
        .unwrap();
    let cloned = client.clone();
    assert!(std::sync::Arc::ptr_eq(
        client.inner.discovery.as_ref().unwrap(),
        cloned.inner.discovery.as_ref().unwrap()
    ));

    for url in [
        "two",
        "http://INFER.test:8080/three",
        "http://jobs.test/four",
    ] {
        let response = cloned.get(url).unwrap().send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), "hello aioduct");
    }
    assert_eq!(counter.requests(), 4);
    let forced = client
        .get("five")
        .unwrap()
        .force_addr(addr)
        .send()
        .await
        .unwrap();
    assert_eq!(forced.status(), 200);
    let literal = client
        .get(&format!("http://{addr}/six"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(literal.status(), 200);
    assert_eq!(counter.requests(), 6);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_load_balancing_checks_the_forward_upstream_even_when_preserving_host() {
    let (addr, counter) =
        aioduct_test_server::h1::h1_server_with(aioduct_test_server::h1::echo_headers).await;
    let client = crate::TokioClient::builder()
        .client_side_load_balancing(Default::default())
        .resolve("jobs.test", addr)
        .build()
        .unwrap();
    let request = http::Request::builder()
        .uri("/jobs")
        .header(http::header::HOST, "127.0.0.1")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let response = client
        .forward(request)
        .upstream("http://jobs.test")
        .preserve_host()
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "host=127.0.0.1\npath=/jobs");
    assert_eq!(counter.requests(), 1);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_load_balancing_checks_the_redirect_target_after_an_ip_literal() {
    let (addr, counter) = aioduct_test_server::h1::h1_server_with(|_| async {
        Ok(http::Response::builder()
            .status(302)
            .header(http::header::LOCATION, "http://jobs.test/next")
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .unwrap())
    })
    .await;
    let (next, target) = aioduct_test_server::h1::h1_server().await;
    let client = crate::TokioClient::builder()
        .client_side_load_balancing(Default::default())
        .resolve("jobs.test", next)
        .build()
        .unwrap();
    let response = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(target.requests(), 1);
    assert_eq!(counter.requests(), 1);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_load_balancing_keeps_force_addr_only_for_same_origin_redirects() {
    let (addr, counter) = aioduct_test_server::h1::h1_server_with(|request| async move {
        let target = match request.uri().path() {
            "/start" => "http://INFER.test:80/same",
            "/same" => "http://jobs.test/next",
            "/port" => "http://infer.test:8080/next",
            "/scheme" => "https://infer.test:80/next",
            _ => return aioduct_test_server::h1::hello(request).await,
        };
        Ok(http::Response::builder()
            .status(302)
            .header(http::header::LOCATION, target)
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .unwrap())
    })
    .await;
    let client = crate::TokioClient::builder()
        .resolver(|_: crate::ResolveRequest| async { panic!("ordinary DNS must not run") })
        .client_side_load_balancing(Default::default())
        .build()
        .unwrap();
    for (path, expected_requests) in [("start", 2), ("port", 1), ("scheme", 1)] {
        let before = counter.requests();
        let error = client
            .get(&format!("http://infer.test/{path}"))
            .unwrap()
            .force_addr(addr)
            .send()
            .await
            .unwrap_err();
        check_route_error(error, "complete endpoint sets");
        assert_eq!(counter.requests() - before, expected_requests, "{path}");
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_stale_if_error_does_not_hide_load_balancing_rejection() {
    let (addr, counter) = aioduct_test_server::h1::h1_server_with(|_| async {
        Ok(http::Response::builder()
            .header(http::header::CACHE_CONTROL, "max-age=0, stale-if-error=600")
            .header(http::header::ETAG, "\"v1\"")
            .body(http_body_util::Full::new(bytes::Bytes::from_static(
                b"cached",
            )))
            .unwrap())
    })
    .await;
    let cache = crate::HttpCache::for_runtime();
    let client = crate::TokioClient::builder()
        .resolver(|_: crate::ResolveRequest| async { panic!("ordinary DNS must not run") })
        .client_side_load_balancing(Default::default())
        .cache(cache.clone())
        .build()
        .unwrap();
    let url = "http://infer.test/";
    let response = client
        .get(url)
        .unwrap()
        .force_addr(addr)
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "cached");
    assert!(!cache.is_empty());
    let error = client.get(url).unwrap().send().await.unwrap_err();
    check_route_error(error, "complete endpoint sets");
    assert_eq!(counter.requests(), 1);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_load_balancing_keeps_a_pin_when_a_redirect_normalizes_ipv6() {
    let (addr, counter) = aioduct_test_server::h1::h1_server_with(|request| async move {
        if request.uri().path() == "/next" {
            return aioduct_test_server::h1::hello(request).await;
        }
        Ok(http::Response::builder()
            .status(302)
            .header(http::header::LOCATION, "/next")
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .unwrap())
    })
    .await;
    let client = crate::TokioClient::builder()
        .client_side_load_balancing(Default::default())
        .build()
        .unwrap();
    let response = client
        .get("http://[0:0:0:0:0:0:0:1]:0/start")
        .unwrap()
        .force_addr(addr)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(counter.requests(), 2);
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_load_balancing_keeps_ipv6_literals_on_the_ordinary_route() {
    let client = crate::TokioClient::builder()
        .client_side_load_balancing(Default::default())
        .build()
        .unwrap();
    for url in ["http://[::1]:8080/", "https://[::ffff:127.0.0.1]/"] {
        let route = crate::proxy::ProxyDispatchRoute::resolve(
            &url.parse().unwrap(),
            None,
            None,
            crate::pool::ProtocolHint::Auto,
            None,
        )
        .unwrap();
        assert!(!client.inner.core.balanced_route(&route, None).unwrap());
    }
}

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
#[tokio::test]
async fn tokio_managed_https_requires_an_enabled_h3_transport() {
    let client = crate::TokioClient::builder()
        .client_side_load_balancing(Default::default())
        .build()
        .unwrap();
    let error = client
        .get("https://localhost/")
        .unwrap()
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    check_route_error(error, "HTTP/3");
}

#[cfg(feature = "smol")]
#[test]
fn smol_load_balancing_rejects_proxy_routes_even_with_force_addr() {
    let proxy = crate::ProxyConfig::http("http://proxy.test:8080").unwrap();
    let client = crate::SmolClient::builder()
        .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
        .observer(NoopObserver)
        .proxy(proxy)
        .build()
        .unwrap();
    let error = smol::block_on(client.get("http://infer.test/").unwrap().send()).unwrap_err();
    check_route_error(error, "proxy");
    let forced = client
        .get("http://infer.test/")
        .unwrap()
        .force_addr("127.0.0.1:80".parse().unwrap());
    check_route_error(smol::block_on(forced.send()).unwrap_err(), "proxy");
}

#[cfg(feature = "compio")]
#[test]
fn compio_build_local_honors_load_balancing_and_bind_family() {
    let builder = || {
        crate::CompioClient::builder()
            .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
            .observer(NoopObserver)
            .local_address("::1".parse().unwrap())
    };
    assert!(matches!(
        builder().address_family(AddressFamily::Ipv4Only).build(),
        Err(AioductError::IncompatibleAddressFamily)
    ));
    let client = builder()
        .resolve("infer.test", "127.0.0.1:1234".parse().unwrap())
        .address_family(AddressFamily::PreferIpv4)
        .build()
        .unwrap();
    let copy = client.clone();
    let error = compio_runtime::Runtime::new()
        .unwrap()
        .block_on(copy.get("http://infer.test/path").unwrap().send())
        .unwrap_err();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            AioductError::NoAvailableEndpoints { .. }
        ),
        "{error:?}"
    );
}

#[cfg(feature = "compio")]
#[test]
fn compio_load_balancing_retry_does_not_restore_a_pin_after_redirect() {
    let destination = H1Server::spawn(|_| async {
        Ok(http::Response::builder()
            .status(503)
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .unwrap())
    });
    let addr = destination.addr;
    let origin = H1Server::spawn(move |_| async move {
        Ok(http::Response::builder()
            .status(302)
            .header(http::header::LOCATION, format!("http://{addr}/next"))
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .unwrap())
    });
    let client = crate::CompioClient::builder()
        .client_side_load_balancing(Default::default())
        .retry(
            crate::RetryConfig::default()
                .max_retries(1)
                .initial_backoff(Duration::ZERO),
        )
        .build()
        .unwrap();
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let response = client
            .get("http://infer.test/start")
            .unwrap()
            .force_addr(origin.addr)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 503);
    });
    assert_eq!(origin.counter.requests(), 1);
    assert_eq!(destination.counter.requests(), 2);
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_clones_honor_load_balancing() {
    fn check<C: crate::HttpClient, R: crate::BlockingRuntime>(
        client: crate::blocking::BlockingClient<C, R>,
    ) {
        let copy = client.clone();
        let response = copy.get("http://infer.test/").unwrap().send().unwrap();
        assert_eq!(response.status(), 200);
    }

    let peer = H1Server::spawn(aioduct_test_server::h1::hello);

    #[cfg(feature = "tokio")]
    check(
        crate::BlockingTokioClient::new(
            crate::TokioClient::builder()
                .resolve("infer.test", peer.addr)
                .client_side_load_balancing(Default::default())
                .build()
                .unwrap(),
        )
        .unwrap(),
    );

    #[cfg(feature = "smol")]
    check(
        crate::BlockingSmolClient::new(
            crate::SmolClient::builder()
                .resolve("infer.test", peer.addr)
                .client_side_load_balancing(Default::default())
                .build()
                .unwrap(),
        )
        .unwrap(),
    );

    #[cfg(feature = "compio")]
    check(
        crate::BlockingCompioClient::new(
            crate::CompioClient::builder()
                .resolve("infer.test", peer.addr)
                .client_side_load_balancing(Default::default())
                .build()
                .unwrap(),
        )
        .unwrap(),
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_withdrawal_before_first_claim_reselects_without_submitting_the_body() {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use crate::body::BoxBodySend;
    use crate::endpoint_discovery::membership::Member;
    use crate::pool::{MemberPublisher, PoolOrigin};
    use crate::{
        ConnectionAcquisitionEvent, ConnectionObservation, ConnectionObservationEvent,
        EndpointIdentity, Interest, Observer, RequestInfo, RequestObservation,
    };

    #[derive(Debug, PartialEq)]
    enum Fact {
        Winner(SocketAddr),
        Claimed(u64, EndpointIdentity),
    }

    // Publish synchronously in the last poll of the dial or handshake. This
    // isolates the window between readiness and the scheduler's final claim.
    #[derive(Clone)]
    struct Replace {
        after_handshake: bool,
        publisher: Arc<Mutex<Option<MemberPublisher<BoxBodySend>>>>,
        replacement: Member,
        events: Arc<Mutex<Vec<Fact>>>,
    }

    impl Observer for Replace {
        type Context = ();
        type Observation = Self;
        type ConnectionObservation = Self;

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (Interest::CONNECTION_ACQUISITION, self.clone())
        }

        fn begin_connection(&self) -> (Interest, Self) {
            (Interest::CONNECTION_ESTABLISHMENT, self.clone())
        }
    }

    impl RequestObservation for Replace {
        fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
            if let ConnectionAcquisitionEvent::ConnectionAcquired {
                attempt, endpoint, ..
            } = *event
            {
                self.events
                    .lock()
                    .unwrap()
                    .push(Fact::Claimed(attempt, endpoint.unwrap()));
            }
        }
    }

    impl ConnectionObservation for Replace {
        fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
            let after_handshake = match event {
                ConnectionObservationEvent::ConnectAttemptSelected { attempt, .. } => {
                    self.events
                        .lock()
                        .unwrap()
                        .push(Fact::Winner(attempt.remote_addr));
                    return;
                }
                ConnectionObservationEvent::ConnectAttemptSucceeded { .. } => false,
                ConnectionObservationEvent::Established { .. } => true,
                _ => return,
            };
            if self.after_handshake == after_handshake {
                let publisher = self.publisher.lock().unwrap().take();
                if let Some(publisher) = publisher {
                    publisher
                        .publish(std::iter::once((&self.replacement, None)))
                        .run();
                }
            }
        }
    }

    for after_handshake in [false, true] {
        let (a, first) = aioduct_test_server::h1::h1_server().await;
        let (b, second) = aioduct_test_server::h1::h1_server().await;
        let publisher = Arc::new(Mutex::new(None));
        let events = Arc::new(Mutex::new(Vec::new()));
        let client = crate::TokioClient::builder()
            .client_side_load_balancing(Default::default())
            .resolve("jobs.test", a)
            .pool_max_connections_per_key(1)
            .pool_connection_wait_timeout(Duration::ZERO)
            .timeout(Duration::from_secs(3))
            .observer(Replace {
                after_handshake,
                publisher: publisher.clone(),
                events: events.clone(),
                replacement: Member {
                    address: b,
                    generation: 2,
                    sources: Default::default(),
                },
            })
            .build()
            .unwrap();
        let origin = PoolOrigin::new(http::uri::Scheme::HTTP, &"jobs.test".parse().unwrap());
        *publisher.lock().unwrap() = Some(client.inner.core.pool.member_publisher(&origin));
        let response = client
            .post("http://jobs.test/")
            .unwrap()
            .body("one")
            .send()
            .await
            .unwrap();
        assert_eq!(response.remote_addr(), Some(b));
        assert_eq!(response.text().await.unwrap(), "hello aioduct");
        assert!(publisher.lock().unwrap().is_none());
        let mut expected = Vec::new();
        if after_handshake {
            expected.push(Fact::Winner(a));
        }
        expected.push(Fact::Winner(b));
        expected.push(Fact::Claimed(
            1,
            EndpointIdentity {
                address: b,
                generation: 2,
            },
        ));
        assert_eq!(*events.lock().unwrap(), expected);
        assert_eq!(first.requests(), 0);
        assert_eq!((second.connections(), second.requests()), (1, 1));
    }
}
