#![cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]

#[cfg(feature = "tokio")]
use std::time::Duration;

#[cfg(any(feature = "tokio", feature = "compio"))]
use crate::AddressFamily;
use crate::{AioductError, EndpointDiscovery, NoopObserver};

#[cfg(feature = "tokio")]
#[test]
fn tokio_rejects_non_origins_and_ip_literals_without_logging_credentials() {
    for input in [
        "example.test",
        "ftp://example.test",
        "http://",
        "http://:80",
        "https://user:secret@example.test",
        "https://@example.test",
        "https://example.test/path",
        "https://example.test/other/..",
        "https://example.test/%2e",
        "https://example.test?",
        "https://example.test/#",
        "https://example.test#frag",
        "https://example.test:/",
        "https://example.test:+443",
        "https://example.test:65536",
        "https://.",
        "https://example..test",
        "https://-example.test",
        "https://example-.test",
        "https://*.test",
        "http://127.0.0.1",
        "http://127.1",
        "http://[::1]:80",
        "http://[::ffff:127.0.0.1]",
    ] {
        let error = crate::TokioClient::builder()
            .endpoint_discovery(input)
            .build()
            .unwrap_err();
        assert!(
            matches!(error, AioductError::InvalidEndpointDiscovery(_)),
            "{input}: {error}"
        );
        assert!(!format!("{error:?}").contains("secret"));
    }
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_rejects_duplicates_after_normalizing_scheme_host_and_effective_port() {
    let result = crate::TokioClient::builder()
        .endpoint_discovery("HTTPS://Example.test:0443/")
        .observer(NoopObserver)
        .endpoint_discovery(String::from("https://example.test"))
        .build();
    assert!(matches!(
        result,
        Err(AioductError::InvalidEndpointDiscovery(_))
    ));
    crate::TokioClient::builder()
        .endpoint_discovery("https://example.test")
        .endpoint_discovery("http://example.test:443")
        .endpoint_discovery("https://example.test:8443")
        .endpoint_discovery("https://example.test.")
        .build()
        .unwrap();
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_validates_only_the_final_settings_of_registered_origins() {
    let conflicting = || {
        crate::TokioClient::builder()
            .address_family(AddressFamily::Ipv6Only)
            .local_address("127.0.0.1".parse().unwrap())
    };
    assert!(
        conflicting()
            .build()
            .unwrap()
            .core
            .endpoint_discovery
            .is_none()
    );
    assert!(matches!(
        conflicting().endpoint_discovery("http://infer").build(),
        Err(AioductError::InvalidEndpointDiscovery(_))
    ));
    conflicting()
        .endpoint_discovery("http://infer")
        .address_family(AddressFamily::PreferIpv6)
        .build()
        .unwrap();

    let config = EndpointDiscovery::new("http://infer");
    for invalid in [
        config.clone().refresh_interval(Duration::ZERO),
        config.clone().min_refresh_interval(Duration::ZERO),
    ] {
        assert!(matches!(
            crate::TokioClient::builder()
                .endpoint_discovery(invalid)
                .build(),
            Err(AioductError::ZeroLimit { .. })
        ));
    }
    crate::TokioClient::builder()
        .endpoint_discovery(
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
            .endpoint_discovery("http://infer")
            .unix_socket("/tmp/aioduct.sock")
            .build(),
        Err(AioductError::Unsupported(_))
    ));
}

fn check_route_error(error: AioductError, expected: &str) {
    assert!(
        matches!(error.inner().unwrap_or(&error), AioductError::Unsupported(msg)
        if msg.contains(expected)),
        "{error:?}"
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_registered_routes_never_fall_back_to_ordinary_checkout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = crate::TokioClient::builder()
        .endpoint_discovery(
            EndpointDiscovery::new("http://infer.test").max_stale(Duration::from_secs(30)),
        )
        .observer(NoopObserver)
        .resolve("infer.test", addr)
        .build()
        .unwrap();
    let cloned = client.clone();
    assert!(std::sync::Arc::ptr_eq(
        client.core.endpoint_discovery.as_ref().unwrap(),
        cloned.core.endpoint_discovery.as_ref().unwrap()
    ));

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 2048];
            assert_ne!(socket.read(&mut buf).await.unwrap(), 0);
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
    });
    let forced = client
        .get("http://infer.test/one")
        .unwrap()
        .force_addr(addr)
        .send()
        .await
        .unwrap();
    assert_eq!(forced.status(), http::StatusCode::NO_CONTENT);
    let ordinary = cloned
        .get("http://infer.test:8080/two")
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ordinary.status(), http::StatusCode::NO_CONTENT);
    server.await.unwrap();
    let error = cloned
        .get("http://INFER.test:80/three")
        .unwrap()
        .send()
        .await
        .unwrap_err();
    check_route_error(error, "endpoint discovery");
}

#[cfg(feature = "smol")]
#[test]
fn smol_checks_the_selected_proxy_at_request_time() {
    let proxy = crate::ProxyConfig::http("http://proxy.test:8080").unwrap();
    let client = crate::SmolClient::builder()
        .endpoint_discovery(EndpointDiscovery::new("http://infer.test"))
        .observer(NoopObserver)
        .proxy(proxy)
        .build()
        .unwrap();
    let error = smol::block_on(client.get("http://infer.test/").unwrap().send()).unwrap_err();
    check_route_error(error, "proxy");
}

#[cfg(feature = "compio")]
#[test]
fn compio_build_local_honors_registrations_and_bind_family() {
    let builder = || {
        crate::CompioClient::builder()
            .endpoint_discovery(EndpointDiscovery::new("http://infer.test"))
            .observer(NoopObserver)
            .local_address("::1".parse().unwrap())
    };
    assert!(matches!(
        builder()
            .address_family(AddressFamily::Ipv4Only)
            .build_local(),
        Err(AioductError::InvalidEndpointDiscovery(_))
    ));
    let client = builder()
        .address_family(AddressFamily::PreferIpv4)
        .build_local()
        .unwrap();
    let copy = client.clone();
    assert!(std::sync::Arc::ptr_eq(
        client.core.endpoint_discovery.as_ref().unwrap(),
        copy.core.endpoint_discovery.as_ref().unwrap()
    ));
    let error = compio_runtime::Runtime::new()
        .unwrap()
        .block_on(copy.get_local("http://infer.test/path").unwrap().send())
        .unwrap_err();
    check_route_error(error, "endpoint discovery");
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_clones_honor_the_underlying_registrations() {
    fn check<C: crate::HttpClient, R: crate::BlockingRuntime>(
        client: crate::blocking::BlockingClient<C, R>,
    ) {
        let copy = client.clone();
        let error = copy.get("http://infer.test/").unwrap().send().unwrap_err();
        check_route_error(error, "endpoint discovery");
    }

    #[cfg(feature = "tokio")]
    check(
        crate::BlockingTokioClient::new(
            crate::TokioClient::builder()
                .endpoint_discovery("http://infer.test")
                .build()
                .unwrap(),
        )
        .unwrap(),
    );

    #[cfg(feature = "smol")]
    check(
        crate::BlockingSmolClient::new(
            crate::SmolClient::builder()
                .endpoint_discovery("http://infer.test")
                .build()
                .unwrap(),
        )
        .unwrap(),
    );

    #[cfg(feature = "compio")]
    check(
        crate::BlockingCompioClient::new(
            crate::CompioClient::builder()
                .endpoint_discovery("http://infer.test")
                .build_local()
                .unwrap(),
        )
        .unwrap(),
    );
}
