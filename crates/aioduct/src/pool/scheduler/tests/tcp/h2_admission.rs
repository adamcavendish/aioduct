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
        .pool_max_in_flight_requests_per_connection(1)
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
    ($clear:ident, $https:ident, $budget:ident, $blocking:ident, $rt:ident, $module:ident, $client:ident, $build:ident, $get:ident, $forward:ident) => {
        #[cfg(all(feature = "blocking", feature = "rustls"))]
        #[test]
        fn $blocking() {
            use crate::runtime::{$module::TcpConnector, $rt};
            let server = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let (addr, cert, counter) =
                server.block_on(aioduct_test_server::tls::tls_h2_server_with(respond));
            let engine = client_settings(
                crate::$client::<$rt, TcpConnector>::builder(),
                0,
                Duration::ZERO,
            )
            .pool_http2_expand_to(2)
            .tls(crate::tls::RustlsConnector::new(
                aioduct_test_server::tls::make_client_config(&cert),
            ))
            .resolve_to_addrs("localhost", &[addr])
            .$build()
            .unwrap();
            let client = crate::blocking::BlockingClient::<_, $rt>::new(engine).unwrap();
            let held = format!("https://localhost:{}/held", addr.port());
            let first = client.get(&held).unwrap().send().unwrap();
            let second = client.get(&held).unwrap().send().unwrap();
            let busy = client.get(&held).unwrap().send().unwrap_err();
            assert_eq!(busy.pool_limit_kind(), Some(PoolLimitKind::Http2Busy));
            assert_eq!((counter.connections(), counter.requests()), (2, 2));
            assert_eq!(first.bytes().unwrap().len(), BODY_LEN);
            assert_eq!(second.bytes().unwrap().len(), BODY_LEN);
        }

        #[test]
        fn $budget() {
            use crate::runtime::{$module::TcpConnector, $rt};
            let server = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            for (configured, limit) in [(None, 256), (Some(320), 320)] {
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
                    let mut builder = crate::$client::<$rt, TcpConnector>::builder();
                    if let Some(max) = configured {
                        builder = builder
                            .pool_max_in_flight_requests_per_connection(max)
                            .pool_max_connections_per_key(1)
                            .pool_connection_wait_timeout(Duration::ZERO);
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
                    let mut overflow = Box::pin(get("overflow"));
                    if configured.is_none() {
                        let mut cancelled = Box::pin(get("cancelled"));
                        assert!(poll(&mut cancelled).is_pending());
                        assert!(poll(&mut overflow).is_pending());
                        assert_eq!(client.pool_stats().waiters, 2);
                        drop(cancelled);
                        assert_eq!(client.pool_stats().waiters, 1);
                    } else {
                        let error = futures_util::FutureExt::now_or_never(&mut overflow)
                            .expect("zero wait at capacity must fail immediately")
                            .unwrap_err();
                        assert_eq!(
                            error.pool_limit_kind(),
                            Some(PoolLimitKind::MaxConnectionsPerKey)
                        );
                    }
                    release.send(true).unwrap();
                    for request in held {
                        assert_eq!(request.await.unwrap().status(), http::StatusCode::OK);
                    }
                    if configured.is_none() {
                        assert_eq!(overflow.await.unwrap().status(), http::StatusCode::OK);
                    }
                    assert_eq!(client.pool_stats().waiters, 0);
                    assert_eq!(
                        (counter.connections(), counter.requests()),
                        (1, limit + 1 + usize::from(configured.is_none()))
                    );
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
    tokio_blocking_h2_expansion,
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
    smol_blocking_h2_expansion,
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
    compio_blocking_h2_expansion,
    CompioRuntime,
    compio_rt,
    HttpEngineLocal,
    build_local,
    get_local,
    forward_local
);

#[cfg(feature = "tokio")]
#[tokio::test]
async fn default_waits_for_the_first_exchange_even_with_spare_physical_slots() {
    for cap in [0, 4] {
        let (addr, counter) = aioduct_test_server::h2::h2_server_with(respond).await;
        let client = crate::TokioClient::builder()
            .pool_max_connections_per_key(cap)
            .pool_max_in_flight_requests_per_connection(1)
            .http2_initial_stream_window_size(1024)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let get = |path: &str| {
            client
                .get(&format!("http://{addr}/{path}"))
                .unwrap()
                .h2c_prior_knowledge()
                .send()
        };
        let held = get("held").await.unwrap();
        let mut b = Box::pin(get("second"));
        let mut c = Box::pin(get("third"));
        assert!(poll(&mut b).is_pending() && poll(&mut c).is_pending());
        assert_eq!(client.pool_stats().waiters, 2);
        drop(b);
        assert_eq!(client.pool_stats().waiters, 1);
        assert_eq!(held.bytes().await.unwrap().len(), BODY_LEN);
        assert_eq!(c.await.unwrap().bytes().await.unwrap(), "/third");
        assert_eq!((counter.connections(), counter.requests()), (1, 2));
        assert_eq!(client.pool_stats().waiters, 0);
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn explicit_expansion_allows_another_connection_after_cold_setup() {
    let (addr, counter) = aioduct_test_server::h2::h2_server_with(respond).await;
    let client = crate::TokioClient::builder()
        .http2_initial_stream_window_size(1024)
        .http2_adaptive_window(false)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_http2_expand_to(2)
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

#[cfg(feature = "tokio")]
#[tokio::test]
async fn an_unclaimed_expansion_prefers_a_newly_available_exchange() {
    let (addr, counter) = aioduct_test_server::h2::h2_server_with(respond).await;
    let client = crate::TokioClient::builder()
        .pool_max_in_flight_requests_per_connection(1)
        .pool_http2_expand_to(2)
        .http2_initial_stream_window_size(1024)
        .http2_adaptive_window(false)
        .timeout(Duration::from_secs(4))
        .build()
        .unwrap();
    let get = |path: &str| {
        client
            .get(&format!("http://{addr}/{path}"))
            .unwrap()
            .h2c_prior_knowledge()
            .send()
    };
    let mut first = Box::pin(get("held"));
    let mut next = Box::pin(get("next"));
    assert!(poll(&mut first).is_pending() && poll(&mut next).is_pending());
    let first = first.await.unwrap();
    // The follower owns an unclaimed dial, but no second socket has started.
    assert_eq!(client.pool_stats().connections, 2);
    assert_eq!(counter.connections(), 1);
    assert_eq!(first.bytes().await.unwrap().len(), BODY_LEN);
    assert_eq!(next.await.unwrap().bytes().await.unwrap(), "/next");
    assert_eq!((counter.connections(), counter.requests()), (1, 2));
    assert_eq!(client.pool_stats().connections, 1);
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn auto_followers_observe_the_h1_wait_policy_after_alpn() {
    for wait in [None, Some(Duration::ZERO), Some(Duration::from_secs(2))] {
        let (addr, cert, counter) =
            aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], |_| async {
                Ok(http::Response::new(Full::new(Bytes::from_static(b"body"))))
            })
            .await;
        let mut builder = crate::TokioClient::builder()
            .pool_max_connections_per_key(1)
            .timeout(Duration::from_secs(4))
            .tls(crate::tls::RustlsConnector::new(
                aioduct_test_server::tls::make_client_config(&cert),
            ))
            .resolve_to_addrs("localhost", &[addr]);
        if let Some(wait) = wait {
            builder = builder.pool_connection_wait_timeout(wait);
        }
        let client = builder.build().unwrap();
        let url = format!("https://localhost:{}/", addr.port());
        let mut first = Box::pin(client.get(&url).unwrap().send());
        let mut next = Box::pin(client.get(&url).unwrap().send());
        assert!(poll(&mut first).is_pending());
        let early = poll(&mut next);
        assert_eq!(early.is_pending(), wait != Some(Duration::ZERO));
        let held = first.await.unwrap();
        assert_eq!(held.version(), http::Version::HTTP_11);
        let mut late = Box::pin(client.get(&url).unwrap().send());
        if wait.unwrap_or_default().is_zero() {
            let early = if early.is_pending() {
                poll(&mut next)
            } else {
                early
            };
            for result in [early, poll(&mut late)] {
                let std::task::Poll::Ready(Err(error)) = result else {
                    panic!("a busy H1 at the cap must fail fast before and after ALPN");
                };
                assert_eq!(
                    error.pool_limit_kind(),
                    Some(PoolLimitKind::MaxConnectionsPerKey)
                );
            }
            assert_eq!(held.bytes().await.unwrap(), "body");
        } else {
            assert!(poll(&mut next).is_pending());
            assert!(poll(&mut late).is_pending());
            assert_eq!(client.pool_stats().waiters, 2);
            assert_eq!(held.bytes().await.unwrap(), "body");
            assert_eq!(next.await.unwrap().bytes().await.unwrap(), "body");
            assert_eq!(late.await.unwrap().bytes().await.unwrap(), "body");
        }
        assert_eq!(counter.connections(), 1);
        assert_eq!(client.pool_stats().waiters, 0);
    }
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn auto_and_explicit_h2_share_negotiation_and_the_expansion_limit() {
    for cap in [0, 1] {
        let (addr, cert, counter) = aioduct_test_server::tls::tls_h2_server_with(respond).await;
        let client = client_settings(crate::TokioClient::builder(), cap, Duration::from_secs(2))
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
        let mut held = Box::pin(explicit("/held"));
        let mut next = Box::pin(client.get(&format!("{upstream}next")).unwrap().send());
        assert!(poll(&mut held).is_pending() && poll(&mut next).is_pending());
        assert_eq!(client.pool_stats().connections, 1);
        assert_eq!(client.pool_stats().waiters, 1);
        let held = held.await;
        assert!(poll(&mut next).is_pending());
        assert_eq!(client.pool_stats().waiters, 1);
        assert_eq!((counter.connections(), counter.requests()), (1, 1));
        assert_eq!(held.bytes().await.unwrap().len(), BODY_LEN);
        assert_eq!(next.await.unwrap().bytes().await.unwrap(), "/next");
        assert_eq!(counter.connections(), 1);
        assert_eq!(explicit("/back").await.bytes().await.unwrap(), "/back");
        assert_eq!((counter.connections(), counter.requests()), (1, 3));
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn expansion_is_serial_and_bounded_by_both_limits() {
    for (cap, expected) in [(0, 4), (2, 2)] {
        let (addr, counter) = aioduct_test_server::h2::h2_server_with(respond).await;
        let client = crate::TokioClient::builder()
            .pool_http2_expand_to(4)
            .pool_max_connections_per_key(cap)
            .pool_max_in_flight_requests_per_connection(1)
            .http2_initial_stream_window_size(1024)
            .http2_adaptive_window(false)
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap();
        let get = |path: &str| {
            client
                .get(&format!("http://{addr}/{path}"))
                .unwrap()
                .h2c_prior_knowledge()
                .send()
        };
        let mut held = vec![get("held").await.unwrap()];
        assert_eq!(counter.connections(), 1);
        let mut pending = (1..expected)
            .map(|_| Box::pin(get("held")))
            .collect::<Vec<_>>();
        for request in &mut pending {
            assert!(poll(request).is_pending());
        }
        let mut last = Box::pin(get("last"));
        assert!(poll(&mut last).is_pending());
        // Only one expansion may start before the second connection publishes.
        assert_eq!(client.pool_stats().connections, 2);
        for request in pending {
            held.push(request.await.unwrap());
        }
        assert_eq!(client.pool_stats().connections, expected);
        assert_eq!(client.pool_stats().waiters, 1);
        assert_eq!(
            (counter.connections(), counter.requests()),
            (expected, expected)
        );
        assert_eq!(held.pop().unwrap().bytes().await.unwrap().len(), BODY_LEN);
        assert_eq!(last.await.unwrap().bytes().await.unwrap(), "/last");
        assert_eq!(counter.connections(), expected);
        for response in held {
            assert_eq!(response.bytes().await.unwrap().len(), BODY_LEN);
        }
        assert_eq!(client.pool_stats().waiters, 0);
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h2_wait_policy_is_independent_of_the_physical_cap() {
    assert!(matches!(
        crate::TokioClient::builder()
            .pool_http2_expand_to(0)
            .build(),
        Err(crate::AioductError::ZeroLimit {
            field: "pool_http2_expand_to"
        })
    ));
    for cap in [0, 4] {
        for wait in [None, Some(Duration::ZERO), Some(Duration::from_millis(60))] {
            let (addr, counter) = aioduct_test_server::h2::h2_server_with(respond).await;
            let mut builder = crate::TokioClient::builder()
                .pool_max_connections_per_key(cap)
                .pool_max_in_flight_requests_per_connection(1)
                .http2_initial_stream_window_size(1024)
                .http2_adaptive_window(false);
            builder = match wait {
                None => builder.pool_max_waiters(0),
                Some(duration) => builder.pool_connection_wait_timeout(duration),
            };
            let client = builder.build().unwrap();
            let get = |path: &str| {
                client
                    .get(&format!("http://{addr}/{path}"))
                    .unwrap()
                    .h2c_prior_knowledge()
                    .send()
            };
            let held = get("held").await.unwrap();
            let mut blocked = Box::pin(get("blocked"));
            let error = if wait.is_some_and(|duration| !duration.is_zero()) {
                assert!(poll(&mut blocked).is_pending());
                assert_eq!(client.pool_stats().waiters, 1);
                blocked.await.unwrap_err()
            } else {
                futures_util::FutureExt::now_or_never(blocked)
                    .unwrap()
                    .unwrap_err()
            };
            match wait {
                None => assert_eq!(error.pool_limit_kind(), Some(PoolLimitKind::MaxWaiters)),
                Some(Duration::ZERO) => {
                    assert_eq!(error.pool_limit_kind(), Some(PoolLimitKind::Http2Busy));
                    assert_eq!(error.pool_limit_value(), None);
                }
                Some(_) => assert!(matches!(
                    error.inner().unwrap_or(&error),
                    crate::AioductError::PoolWaitTimeout
                )),
            }
            assert_eq!(client.pool_stats().waiters, 0);
            assert_eq!(held.bytes().await.unwrap().len(), BODY_LEN);
            assert_eq!(get("after").await.unwrap().bytes().await.unwrap(), "/after");
            assert_eq!((counter.connections(), counter.requests()), (1, 2));
        }
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn zero_wait_allows_immediate_expansion_but_never_a_parallel_negotiation() {
    let (addr, counter) = aioduct_test_server::h2::h2_server_with(respond).await;
    let client = client_settings(crate::TokioClient::builder(), 0, Duration::ZERO)
        .pool_http2_expand_to(2)
        .build()
        .unwrap();
    let get = |path: &str| {
        client
            .get(&format!("http://{addr}/{path}"))
            .unwrap()
            .h2c_prior_knowledge()
            .send()
    };
    let mut starting = Box::pin(get("held"));
    assert!(poll(&mut starting).is_pending());
    let busy = || {
        futures_util::FutureExt::now_or_never(get("blocked"))
            .unwrap()
            .unwrap_err()
    };
    assert_eq!(busy().pool_limit_kind(), Some(PoolLimitKind::Http2Busy));
    let first = starting.await.unwrap();
    let second = get("held").await.unwrap();
    assert_eq!(busy().pool_limit_kind(), Some(PoolLimitKind::Http2Busy));
    assert_eq!(client.pool_stats().waiters, 0);
    assert_eq!((counter.connections(), counter.requests()), (2, 2));
    assert_eq!(first.bytes().await.unwrap().len(), BODY_LEN);
    assert_eq!(second.bytes().await.unwrap().len(), BODY_LEN);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_late_setup_callback_cannot_displace_an_unclaimed_successor() {
    use crate::client::AttemptTimeouts;
    use crate::observer::SendAttemptObserver;
    use crate::pool::{PoolKey, TcpAdmission};
    use crate::runtime::TokioRuntime;
    let client = crate::TokioClient::builder()
        .pool_max_waiters(2)
        .build()
        .unwrap();
    let pool = &client.core.pool;
    let key = PoolKey::new(http::uri::Scheme::HTTPS, "setup.test".parse().unwrap());
    let acquire = async |timeout| {
        let mut budget = AttemptTimeouts::new(timeout, None).start_connection();
        pool.acquire_tcp::<TokioRuntime, SendAttemptObserver>(&key, true, &mut budget, None)
            .await
    };
    let TcpAdmission::Dial(first, active) = acquire(None).await.unwrap() else {
        panic!("first acquisition must dial")
    };
    let mut second = Box::pin(acquire(Some(Duration::from_secs(30))));
    let mut third = Box::pin(acquire(None));
    assert!(poll(&mut second).is_pending() && poll(&mut third).is_pending());
    drop(first);
    // The first reservation failed before it created a socket. Its logical
    // completion arrives after the oldest ticket has been assigned the dial.
    drop(active);
    assert!(poll(&mut third).is_pending());
    let Err(full) = acquire(None).await else {
        panic!("assigned tickets count toward the bound")
    };
    assert_eq!(full.pool_limit_kind(), Some(PoolLimitKind::MaxWaiters));
    assert_eq!(pool.snapshot().connections, 1);
    let physical = pool.inner.lock().unwrap().physical.clone();
    // Expire the unclaimed dial while its caller remains parked.
    let end = physical.lock().waiter_deadlines.first().unwrap().0;
    physical.expire_waiters(end);
    assert_eq!(pool.snapshot().waiters, 1);
    assert!(matches!(
        second.await,
        Err(crate::AioductError::ConnectTimeout)
    ));
    let final_dial = third.await.unwrap();
    assert!(matches!(final_dial, TcpAdmission::Dial(..)));
    drop(final_dial);
    assert_eq!(pool.snapshot().connections, 0);
    assert_eq!(pool.snapshot().waiters, 0);
    assert!(physical.lock().negotiating.is_empty());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn idle_handoff_only_sender_does_not_block_an_immediate_replacement() {
    let (addr, counter) = aioduct_test_server::h2::h2_server_with(respond).await;
    let client = crate::TokioClient::builder()
        .pool_max_idle_connections_per_key(0)
        .pool_connection_wait_timeout(Duration::ZERO)
        .build()
        .unwrap();
    let url = format!("http://{addr}/next");
    for _ in 0..2 {
        let response = client
            .get(&url)
            .unwrap()
            .h2c_prior_knowledge()
            .send()
            .await
            .unwrap();
        assert_eq!(response.bytes().await.unwrap(), "/next");
        // Start the next request before the asynchronous idle reaper runs.
    }
    assert_eq!((counter.connections(), counter.requests()), (2, 2));
}
