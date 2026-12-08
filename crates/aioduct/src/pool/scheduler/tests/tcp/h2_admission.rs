//! A response larger than the stream window stays open until the caller reads it.
use super::super::poll;
use super::*;
use crate::error::PoolLimitKind;
use crate::pool::ProtocolHint;
use aioduct_test_server::ConnectionCounter;
use bytes::Bytes;
use http_body_util::Full;

const BODY_LEN: usize = 128 * 1024;

async fn respond(
    req: http::Request<::hyper::body::Incoming>,
) -> aioduct_test_server::h1::HandlerResult {
    assert_eq!(req.version(), http::Version::HTTP_2);
    let data = if req.uri().path() == "/held" {
        Bytes::from(vec![0x61; BODY_LEN])
    } else {
        Bytes::copy_from_slice(req.uri().path().as_bytes())
    };
    Ok(http::Response::new(Full::new(data)))
}

fn client_settings<R, C>(
    builder: crate::HttpEngineBuilder<R, C>,
    cap: usize,
    wait: Duration,
) -> crate::HttpEngineBuilder<R, C> {
    builder
        .http2_initial_stream_window_size(1024)
        .http2_adaptive_window(false)
        .pool_max_connections_per_key(cap)
        .pool_max_in_flight_requests_per_connection(std::num::NonZeroUsize::MIN)
        .pool_connection_wait_timeout(wait)
        .pool_max_waiters(if wait.is_zero() { 0 } else { 2 })
}

async fn exercise<B, T>(
    pool: &ConnectionPool<B>,
    counter: &ConnectionCounter,
    wait: Duration,
    hint: ProtocolHint,
    request: impl AsyncFn(&str) -> Result<crate::Response<T>, crate::AioductError>,
) where
    B: 'static,
    T: http_body::Body<Data = Bytes, Error = crate::AioductError>,
{
    let before = counter.requests();
    let held = request("/held").await.unwrap();
    let physical = pool.inner.lock().unwrap().physical.clone();
    assert_eq!(
        physical
            .0
            .lock()
            .unwrap()
            .physical
            .values()
            .next()
            .unwrap()
            .lookup
            .protocol,
        hint
    );
    let mut blocked = Box::pin(request("/blocked"));
    let result = if wait.is_zero() {
        let std::task::Poll::Ready(result) = poll(&mut blocked) else {
            panic!("a zero wait at capacity must return immediately")
        };
        result
    } else {
        blocked.await
    };
    let error = result.expect_err("unread A occupies the only exchange");
    if wait.is_zero() {
        assert_eq!(
            (error.pool_limit_kind(), error.pool_limit_value()),
            (Some(PoolLimitKind::MaxConnectionsPerKey), Some(1))
        );
    } else {
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                crate::AioductError::PoolWaitTimeout
            ),
            "{error:?}"
        );
    }
    assert!(physical.0.lock().unwrap().waiters.is_empty());
    assert_eq!(counter.requests() - before, 1);
    if wait.is_zero() {
        assert_eq!(held.bytes().await.unwrap().len(), BODY_LEN);
    } else {
        let mut b = Box::pin(request("/first"));
        let mut c = Box::pin(request("/second"));
        assert!(poll(&mut b).is_pending() && poll(&mut c).is_pending());
        assert_eq!(physical.0.lock().unwrap().waiters.len(), 2);
        assert_eq!(held.bytes().await.unwrap().len(), BODY_LEN);
        assert!(poll(&mut c).is_pending(), "the younger waiter overtook B");
        assert_eq!(b.await.unwrap().bytes().await.unwrap(), "/first");
        assert_eq!(c.await.unwrap().bytes().await.unwrap(), "/second");

        let held = request("/held").await.unwrap();
        let mut b = Box::pin(request("/b"));
        let mut c = Box::pin(request("/c"));
        assert!(poll(&mut b).is_pending() && poll(&mut c).is_pending());
        assert_eq!(physical.0.lock().unwrap().waiters.len(), 2);
        drop(b);
        assert_eq!(physical.0.lock().unwrap().waiters.len(), 1);
        assert_eq!(counter.requests() - before, 4);
        assert_eq!(held.bytes().await.unwrap().len(), BODY_LEN);
        assert_eq!(c.await.unwrap().bytes().await.unwrap(), "/c");
        assert!(physical.0.lock().unwrap().waiters.is_empty());
    }
    assert_eq!(
        request("/after").await.unwrap().bytes().await.unwrap(),
        "/after"
    );
    assert_eq!(
        counter.requests() - before,
        if wait.is_zero() { 2 } else { 6 }
    );
    assert_eq!(charged(&physical), 1);
}

macro_rules! test_routes {
    ($clear:ident, $https:ident, $budget:ident, $rt:ident, $module:ident, $client:ident, $build:ident, $get:ident, $forward:ident) => {
        #[test]
        fn $budget() {
            use crate::runtime::{$module::TcpConnector, $rt};
            let server = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            for (configured, limit) in [(None, 256), (std::num::NonZeroUsize::new(320), 320)] {
                let (release, gate) = tokio::sync::watch::channel(false);
                let (addr, counter) =
                    server.block_on(aioduct_test_server::h2::h2_server_with(move |req| {
                        let mut gate = gate.clone();
                        async move {
                            if req.uri().path() == "/hold" {
                                gate.wait_for(|open| *open).await.unwrap();
                            }
                            Ok(http::Response::new(Full::new(Bytes::new())))
                        }
                    }));
                $rt::block_on(async {
                    let mut builder = crate::$client::<$rt, TcpConnector>::builder()
                        .pool_max_connections_per_key(1);
                    if let Some(max) = configured {
                        builder = builder.pool_max_in_flight_requests_per_connection(max);
                    }
                    let client = builder.$build().unwrap();
                    let get = |path: &str| {
                        client
                            .$get(&format!("http://{addr}/{path}"))
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                    };
                    let warm = get("warm").await.unwrap();
                    assert_eq!(warm.version(), http::Version::HTTP_2);
                    warm.bytes().await.unwrap();
                    let mut held = Vec::with_capacity(limit);
                    for _ in 0..limit {
                        let mut request = Box::pin(get("hold"));
                        assert!(poll(&mut request).is_pending());
                        held.push(request);
                    }
                    assert_eq!(client.pool_stats().in_flight_requests, limit);
                    let error = futures_util::FutureExt::now_or_never(get("overflow"))
                        .expect("a full local budget must reject immediately with zero wait")
                        .unwrap_err();
                    assert_eq!(
                        error.pool_limit_kind(),
                        Some(PoolLimitKind::MaxConnectionsPerKey)
                    );
                    release.send(true).unwrap();
                    for request in held {
                        assert_eq!(request.await.unwrap().status(), http::StatusCode::OK);
                    }
                    assert_eq!((counter.connections(), counter.requests()), (1, limit + 1));
                })
                .unwrap();
            }
        }

        #[test]
        fn $clear() {
            use crate::runtime::{$module::TcpConnector, $rt};
            let server = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let (addr, counter) = server.block_on(aioduct_test_server::h2::h2_server_with(respond));
            $rt::block_on(async {
                for wait in [Duration::from_millis(500), Duration::ZERO] {
                    let client =
                        client_settings(crate::$client::<$rt, TcpConnector>::builder(), 1, wait)
                            .$build()
                            .unwrap();
                    let before = counter.connections();
                    exercise(
                        &client.core.pool,
                        &counter,
                        wait,
                        ProtocolHint::H2c,
                        async |path| {
                            let response = client
                                .$get(&format!("http://{addr}{path}"))?
                                .h2c_prior_knowledge()
                                .send()
                                .await?;
                            assert_eq!(response.version(), http::Version::HTTP_2);
                            Ok(response)
                        },
                    )
                    .await;
                    assert_eq!(counter.connections() - before, 1);
                }
            })
            .unwrap();
        }

        #[cfg(feature = "rustls")]
        #[test]
        fn $https() {
            use crate::runtime::{$module::TcpConnector, $rt};
            let server = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let (addr, cert, counter) =
                server.block_on(aioduct_test_server::tls::tls_h2_server_with(respond));
            $rt::block_on(async {
                for wait in [Duration::from_millis(500), Duration::ZERO] {
                    let client =
                        client_settings(crate::$client::<$rt, TcpConnector>::builder(), 1, wait)
                            .tls(crate::tls::RustlsConnector::new(
                                aioduct_test_server::tls::make_client_config(&cert),
                            ))
                            .resolve_to_addrs("localhost", &[addr])
                            .$build()
                            .unwrap();
                    let upstream: http::Uri = format!("https://localhost:{}", addr.port())
                        .parse()
                        .unwrap();
                    let before = counter.connections();
                    exercise(
                        &client.core.pool,
                        &counter,
                        wait,
                        ProtocolHint::Http2,
                        async |path| {
                            let request = http::Request::get(path)
                                .header(http::header::HOST, "downstream.test")
                                .body(http_body_util::Empty::<Bytes>::new())
                                .unwrap();
                            client
                                .$forward(request)
                                .upstream(upstream.clone())
                                .on_request(|parts| parts.version = http::Version::HTTP_2)
                                .send()
                                .await
                        },
                    )
                    .await;
                    assert_eq!(counter.connections() - before, 1);
                }
            })
            .unwrap();
        }
    };
}

#[cfg(feature = "tokio")]
test_routes!(
    tokio_h2c,
    tokio_explicit_tls,
    tokio_h2_exchange_limits,
    TokioRuntime,
    tokio_rt,
    HttpEngineSend,
    build,
    get,
    forward
);
#[cfg(feature = "smol")]
test_routes!(
    smol_h2c,
    smol_explicit_tls,
    smol_h2_exchange_limits,
    SmolRuntime,
    smol_rt,
    HttpEngineSend,
    build,
    get,
    forward
);
#[cfg(feature = "compio")]
test_routes!(
    compio_h2c,
    compio_explicit_tls,
    compio_h2_exchange_limits,
    CompioRuntime,
    compio_rt,
    HttpEngineLocal,
    build_local,
    get_local,
    forward_local
);

#[cfg(feature = "tokio")]
#[tokio::test]
async fn uncapped_cold_setup_does_not_wait_on_an_occupied_exchange() {
    let (addr, counter) = aioduct_test_server::h2::h2_server_with(respond).await;
    let client = client_settings(crate::TokioClient::builder(), 0, Duration::ZERO)
        .connect_timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    let request = async |path: &str| {
        client
            .get(&format!("http://{addr}{path}"))
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
    };
    let mut a = Box::pin(request("/held"));
    let mut b = Box::pin(request("/second"));
    assert!(poll(&mut a).is_pending() && poll(&mut b).is_pending());
    let held = a.await.unwrap();
    assert_eq!(b.await.unwrap().bytes().await.unwrap(), "/second");
    assert_eq!(held.bytes().await.unwrap().len(), BODY_LEN);
    assert_eq!((counter.connections(), counter.requests()), (2, 2));
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn incompatible_hint_replaces_only_an_idle_h2_at_the_physical_cap() {
    let (addr, cert, counter) = aioduct_test_server::tls::tls_h2_server_with(respond).await;
    let client = client_settings(crate::TokioClient::builder(), 1, Duration::from_secs(2))
        .tls(crate::tls::RustlsConnector::new(
            aioduct_test_server::tls::make_client_config(&cert),
        ))
        .resolve_to_addrs("localhost", &[addr])
        .connection_coalescing(false)
        .build()
        .unwrap();
    let upstream: http::Uri = format!("https://localhost:{}", addr.port())
        .parse()
        .unwrap();
    let explicit = async |path: &str| {
        let request = http::Request::get(path)
            .header(http::header::HOST, "downstream.test")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        client
            .forward(request)
            .upstream(upstream.clone())
            .on_request(|parts| parts.version = http::Version::HTTP_2)
            .send()
            .await
            .unwrap()
    };
    let held = explicit("/held").await;
    let mut next = Box::pin(client.get(&format!("{upstream}next")).unwrap().send());
    assert!(poll(&mut next).is_pending());
    assert_eq!((counter.connections(), counter.requests()), (1, 1));
    assert_eq!(held.bytes().await.unwrap().len(), BODY_LEN);
    assert_eq!(next.await.unwrap().bytes().await.unwrap(), "/next");
    assert_eq!(counter.connections(), 2);
    assert_eq!(explicit("/back").await.bytes().await.unwrap(), "/back");
    assert_eq!((counter.connections(), counter.requests()), (3, 3));
}
