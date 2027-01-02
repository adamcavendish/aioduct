use super::*;
use std::time::Duration;

#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
#[tokio::test]
async fn version_fallback_keeps_the_h1_first_byte_deadline_after_a_stale_checkout() {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    let (quic, h3_count) = version_fallback_peer().await;
    let (pooled, observer) = h1_closed_after_checkout().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (resolver, started, release) = stalled_origin_dns(listener.local_addr().unwrap());
    let engine = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .observer(observer)
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::AltSvc)
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(25)))
        .resolver(resolver)
        .pool_max_connections_per_key(1)
        .build()
        .unwrap();
    let uri: Uri = "https://origin.test/".parse().unwrap();
    advertise_quic(&engine.inner.core, &uri, quic);
    let auto = PoolKey::new(http::uri::Scheme::HTTPS, uri.authority().unwrap().clone());
    engine.inner.core.pool.checkin(auto, pooled);

    let get = engine
        .forward(empty_forwarded_get())
        .upstream(uri.to_string())
        .connect_timeout(STALE_CONNECT)
        .first_byte_timeout(STALE_FIRST_BYTE)
        .timeout(Duration::from_secs(5));
    check_parked_first_byte::<DevPollRuntime, _>(get.send(), started, release, &listener).await;
    assert_eq!(h3_count.requests(), 1);
    assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
}

#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
fn advertise_quic(core: &Core, origin: &Uri, peer: std::net::SocketAddr) {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::ALT_SVC,
        format!("h3=\"{peer}\"").parse().unwrap(),
    );
    core.cache_alt_svc(origin, &headers, std::time::Duration::ZERO);
}

#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
#[tokio::test]
async fn version_fallback_exact_h1_return_expires_queued_and_assigned_dials() {
    for assigned in [false, true] {
        tokio::time::timeout(
            Duration::from_secs(8),
            Box::pin(check_expired_h1_ticket(assigned)),
        )
        .await
        .expect("successor did not complete before the parked caller's connect or total deadline");
    }
}

#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
async fn check_expired_h1_ticket(assigned: bool) {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    let (quic, h3) = version_fallback_peer().await;
    let (addr, _, tcp) = aioduct_test_server::tls::tls_server_with(
        &[b"h2", b"http/1.1"],
        aioduct_test_server::h1::echo,
    )
    .await;
    let (mut pooled, observer) = h1_closed_after_checkout().await;
    let engine = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .observer(observer)
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::AltSvc)
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(25)))
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let origin: Uri = format!("https://{addr}").parse().unwrap();
    advertise_quic(&engine.inner.core, &origin, quic);
    let auto = PoolKey::new(
        http::uri::Scheme::HTTPS,
        origin.authority().unwrap().clone(),
    );
    let pool = &engine.inner.core.pool;
    let (dials, mut active) = pool.reserve_tcp(&auto).unwrap();
    let (candidate, ticket, observe) = dials.start::<DevPollRuntime>().await.unwrap();
    tokio::spawn(observe.run());
    let (lifetime, returned) = ticket.start().unwrap();
    returned.send(()).unwrap();
    pooled.task_group = Some(candidate.group());
    candidate.attach(&mut pooled);
    pool.attach_active_reservation(&mut pooled, &mut active);
    pool.checkin(auto, pooled);

    let first = engine
        .forward(empty_forwarded_get())
        .upstream(origin.to_string())
        .first_byte_timeout(Duration::from_millis(350));
    let mut first = Box::pin(first.send());
    poll_to_h1_queue(pool, first.as_mut(), 1).await;
    assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
    let next = engine.get(&format!("https://{addr}/successor")).unwrap();
    let mut next = Box::pin(next.send());
    poll_to_h1_queue(pool, next.as_mut(), 2).await;
    assert_eq!((h3.requests(), tcp.connections()), (2, 0));

    if assigned {
        lifetime.finish(Ok(()));
        // Disposal has moved the physical slot from Auto to the parked Http1 ticket.
        while !engine
            .pool_stats()
            .hosts
            .iter()
            .any(|host| host.protocol_hint == "Http1" && host.connections == 1 && host.waiters == 2)
        {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    } else {
        while engine.pool_stats().waiters != 1 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(tcp.connections(), 0);
        lifetime.finish(Ok(()));
    }

    let response = next.await.unwrap();
    assert_eq!(response.version(), http::Version::HTTP_11);
    assert!(response.text().await.unwrap().contains("path=/successor\n"));
    assert_eq!((tcp.connections(), tcp.requests()), (1, 1));
    assert!(matches!(first.await, Err(crate::AioductError::ReadTimeout)));
    assert_eq!(engine.pool_stats().waiters, 0);
}

#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
async fn poll_to_h1_queue(
    pool: &crate::pool::ConnectionPool<BoxBodySend>,
    mut request: std::pin::Pin<&mut impl Future>,
    waiters: usize,
) {
    std::future::poll_fn(|cx| {
        assert!(request.as_mut().poll(cx).is_pending());
        if pool
            .snapshot()
            .hosts
            .iter()
            .any(|host| host.protocol_hint == "Http1" && host.waiters == waiters)
        {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await
}

const STALE_CONNECT: Duration = Duration::from_millis(350);
const STALE_FIRST_BYTE: Duration = Duration::from_millis(150);

fn empty_forwarded_get() -> http::Request<http_body_util::Empty<bytes::Bytes>> {
    http::Request::get("/fallback")
        .header(http::header::HOST, "downstream.test")
        .body(http_body_util::Empty::new())
        .unwrap()
}

fn stalled_origin_dns(
    addr: std::net::SocketAddr,
) -> (
    impl crate::Resolve,
    Arc<tokio::sync::Notify>,
    tokio::sync::oneshot::Sender<()>,
) {
    let started = Arc::new(tokio::sync::Notify::new());
    let dns = started.clone();
    let (release, gate) = tokio::sync::oneshot::channel();
    let gate = Mutex::new(Some(gate));
    let resolver = move |request: crate::ResolveRequest| {
        assert_eq!(request.host, "origin.test");
        let gate = gate.lock().unwrap().take().unwrap();
        dns.notify_one();
        async move {
            gate.await.unwrap();
            Ok(vec![addr])
        }
    };
    (resolver, started, release)
}

async fn check_parked_first_byte<R: crate::runtime::RuntimeCompletion, T: std::fmt::Debug>(
    get: impl Future<Output = Result<T, crate::AioductError>>,
    started: Arc<tokio::sync::Notify>,
    release: tokio::sync::oneshot::Sender<()>,
    listener: &tokio::net::TcpListener,
) {
    let mut get = Box::pin(get);
    tokio::select! {
        () = started.notified() => {}
        result = &mut get => panic!("forwarder finished before replacement DNS: {result:?}"),
    }
    // Let both clocks expire with DNS ready for the caller's next poll.
    R::sleep(STALE_CONNECT).await;
    release.send(()).unwrap();
    let error = get.await.unwrap_err();
    assert!(
        matches!(error, crate::AioductError::ReadTimeout),
        "{error:?}"
    );
    assert!(futures_util::poll!(Box::pin(listener.accept())).is_pending());
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn local_exact_h1_recovery_keeps_the_first_byte_deadline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (resolver, started, release) = stalled_origin_dns(listener.local_addr().unwrap());
    tokio::task::spawn_blocking(move || {
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let (pooled, observer, _drivers_guard) = h1_closed_after_checkout_local().await;
            let engine = crate::CompioClient::builder()
                .observer(observer)
                .resolver(resolver)
                .pool_max_connections_per_key(1)
                .build()
                .unwrap();
            let uri: Uri = "http://origin.test".parse().unwrap();
            engine.inner.core.pool.checkin(
                PoolKey::new(http::uri::Scheme::HTTP, uri.authority().unwrap().clone()),
                pooled,
            );
            let get = engine
                .forward(empty_forwarded_get())
                .upstream(uri.to_string())
                .connect_timeout(STALE_CONNECT)
                .first_byte_timeout(STALE_FIRST_BYTE)
                .timeout(Duration::from_secs(5));
            check_parked_first_byte::<crate::runtime::CompioRuntime, _>(
                get.send(),
                started,
                release,
                &listener,
            )
            .await;
            assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
        })
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn exact_h1_recovery_keeps_the_first_byte_deadline() {
    check_send_h1_dns::<DevPollRuntime, DevTcpConnector>().await;
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_exact_h1_recovery_keeps_the_first_byte_deadline() {
    tokio::task::spawn_blocking(|| {
        smol::block_on(check_send_h1_dns::<
            crate::runtime::SmolRuntime,
            crate::runtime::smol_rt::TcpConnector,
        >())
    })
    .await
    .unwrap();
}

async fn check_send_h1_dns<R: crate::RuntimePoll, C: crate::ConnectorSend + Default>() {
    let (pooled, observer) = h1_closed_after_checkout().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (resolver, started, release) = stalled_origin_dns(listener.local_addr().unwrap());
    let engine = HttpEngineSend::<R, C>::builder()
        .observer(observer)
        .resolver(resolver)
        .pool_max_connections_per_key(1)
        .build()
        .unwrap();
    let uri: Uri = "http://origin.test".parse().unwrap();
    engine.inner.core.pool.checkin(
        PoolKey::new(http::uri::Scheme::HTTP, uri.authority().unwrap().clone()),
        pooled,
    );
    let request = engine
        .forward(empty_forwarded_get())
        .upstream(uri.to_string())
        .connect_timeout(STALE_CONNECT)
        .first_byte_timeout(STALE_FIRST_BYTE)
        .timeout(Duration::from_secs(5));
    check_parked_first_byte::<R, _>(request.send(), started, release, &listener).await;
    assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
}

#[tokio::test]
async fn exact_h1_recovery_stops_a_parked_proxy_handshake_at_the_first_byte_deadline() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = crate::proxy::ProxyConfig::socks5h(&format!("socks5h://{addr}")).unwrap();
    let uri: Uri = "http://origin.test".parse().unwrap();
    let key = PoolKey::with_hint_and_route(
        http::uri::Scheme::HTTP,
        uri.authority().unwrap().clone(),
        ProtocolHint::Auto,
        ProxyRoute::proxied(proxy.route_identity()),
    );
    let (pooled, observer) = h1_closed_after_checkout().await;
    let engine = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .observer(observer)
        .proxy(proxy)
        .pool_max_connections_per_key(1)
        .build()
        .unwrap();
    engine.inner.core.pool.checkin(key, pooled);
    let get = engine
        .forward(empty_forwarded_get())
        .upstream(uri.to_string())
        .connect_timeout(STALE_CONNECT)
        .first_byte_timeout(STALE_FIRST_BYTE)
        .timeout(Duration::from_secs(5));
    let mut get = Box::pin(get.send());
    let greeting = async {
        let (mut proxy, _) = listener.accept().await.unwrap();
        let mut methods = [0; 3];
        proxy.read_exact(&mut methods).await.unwrap();
        assert_eq!(methods, [5, 1, 0]);
        proxy.write_all(&[5, 0]).await.unwrap();
        proxy
    };
    let mut proxy = tokio::select! {
        peer = greeting => peer,
        result = &mut get => panic!("expected a pending proxy handshake, got {result:?}"),
    };
    tokio::time::sleep(STALE_CONNECT).await;
    let error = get.await.unwrap_err();
    let mut command = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(3), proxy.read_to_end(&mut command))
        .await
        .expect("proxy connection was not disposed");
    if let Err(error) = closed {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
    assert!(
        matches!(error, crate::AioductError::ReadTimeout) && command.is_empty(),
        "expected first-byte expiry before SOCKS CONNECT, got {error:?} and {command:?}"
    );
    assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
}
