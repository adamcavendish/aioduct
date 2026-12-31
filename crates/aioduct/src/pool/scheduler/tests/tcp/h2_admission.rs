//! A response larger than the stream window stays open until the caller reads it.
use std::future::ready;
use std::pin::pin;
#[cfg(feature = "tokio")]
use std::task::{Context, Waker};
#[cfg(any(feature = "tokio", feature = "compio"))]
use std::time::Instant;

use aioduct_test_server::ConnectionCounter;
use aioduct_test_server::h1::h1_server_with;
use bytes::Bytes;
#[cfg(feature = "tokio")]
use futures_util::FutureExt;
#[cfg(any(feature = "tokio", feature = "compio"))]
use http::Version;
use http::{Request, Uri, header::HOST};
use http_body_util::{Empty, Full};
#[cfg(feature = "tokio")]
use tokio::io::AsyncReadExt;
#[cfg(all(feature = "tokio", feature = "rustls"))]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(feature = "tokio")]
use tokio::sync::Notify;
use tokio::sync::watch;

#[cfg(feature = "tokio")]
use super::super::WakeCount;
use super::super::poll;
use super::*;
#[cfg(feature = "compio")]
use crate::CompioClient;
use crate::error::PoolLimitKind;
use crate::pool::ProtocolHint;
#[cfg(feature = "compio")]
use crate::runtime::CompioRuntime;
#[cfg(feature = "tokio")]
use crate::runtime::{TokioRuntime, tokio_rt::TcpConnector};
#[cfg(all(feature = "tokio", feature = "rustls"))]
use crate::tls::Certificate;
#[cfg(feature = "rustls")]
use crate::tls::RustlsConnector;
#[cfg(feature = "tokio")]
use crate::{AioductError, HttpEngine, Response, TokioClient};

const BODY_LEN: usize = 128 * 1024;

async fn respond(
    req: http::Request<::hyper::body::Incoming>,
) -> Result<http::Response<Full<Bytes>>, std::convert::Infallible> {
    assert_eq!(req.version(), http::Version::HTTP_2);
    let data = if req.uri().path() == "/held" {
        Bytes::from(vec![0x61; BODY_LEN])
    } else {
        Bytes::copy_from_slice(req.uri().path().as_bytes())
    };
    Ok(http::Response::new(Full::new(data)))
}

fn client_settings<R, C, M: crate::ExecutionMode>(
    builder: crate::HttpEngineBuilder<R, C, crate::NoopObserver, M>,
    cap: usize,
    wait: Duration,
) -> crate::HttpEngineBuilder<R, C, crate::NoopObserver, M> {
    builder
        .http2_initial_stream_window_size(1024)
        .http2_adaptive_window(false)
        .pool_max_connections_per_key(cap)
        .pool_max_in_flight_requests_per_connection(1)
        .pool_connection_wait_timeout(wait)
        .pool_max_waiters(if wait.is_zero() { 0 } else { 2 })
}

async fn exercise<R, B, T>(
    pool: &ConnectionPool<B>,
    counter: &ConnectionCounter,
    wait: Duration,
    hint: ProtocolHint,
    request: impl AsyncFn(&str) -> Result<crate::Response<T>, crate::AioductError>,
) where
    R: RuntimeCompletion,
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
        assert!(poll(&mut blocked).is_pending());
        assert_eq!(physical.0.lock().unwrap().waiters.len(), 1);
        make_waiters_due(&physical);
        until::<R>(|| physical.0.lock().unwrap().waiters.is_empty()).await;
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
    ($clear:ident, $https:ident, $budget:ident, $blocking:ident, $follower:ident,
        $rt:ident, $module:ident, $client:ident, $build:ident, $get:ident, $forward:ident) => {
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
                crate::client::$client::<$rt, TcpConnector>::builder(),
                0,
                Duration::ZERO,
            )
            .pool_http2_expand_to(2)
            .tls(RustlsConnector::new(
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
                    let mut builder = crate::client::$client::<$rt, TcpConnector>::builder();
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
                for wait in [Duration::from_secs(2), Duration::ZERO] {
                    let client = client_settings(
                        crate::client::$client::<$rt, TcpConnector>::builder(),
                        1,
                        wait,
                    )
                    .$build()
                    .unwrap();
                    let before = counter.connections();
                    exercise::<$rt, _, _>(
                        &client.inner.core.pool,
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

        #[test]
        fn $follower() {
            use crate::runtime::{$module::TcpConnector, $rt};
            let server = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let (first, h1, release) = server.block_on(held_h1_server());
            let first: SocketAddr = first.authority().unwrap().as_str().parse().unwrap();
            let (second, h2) = server.block_on(aioduct_test_server::h2::h2_server_with(respond));
            $rt::block_on(async {
                let calls = Arc::new(AtomicUsize::new(0));
                let dns = calls.clone();
                let client = crate::client::$client::<$rt, TcpConnector>::builder()
                    .resolver(move |_: crate::ResolveRequest| {
                        let addr = if dns.fetch_add(1, Ordering::SeqCst) == 0 {
                            first
                        } else {
                            second
                        };
                        ready(Ok(vec![addr]))
                    })
                    .pool_max_connections_per_key(3)
                    .timeout(Duration::from_secs(5))
                    .$build()
                    .unwrap();
                let upstream: Uri = "http://mix.test".parse().unwrap();
                let send = |path: &str| {
                    client
                        .$forward(downstream_get(path))
                        .upstream(upstream.clone())
                        .adaptive_h2c()
                        .send()
                };
                let mut leader = pin!(send("/hold"));
                let mut follower = pin!(send("/new"));
                let mut another = pin!(send("/same"));
                assert!(poll(&mut leader).is_pending());
                assert!(poll(&mut follower).is_pending());
                assert!(poll(&mut another).is_pending());
                assert_eq!(client.pool_stats().waiters, 2);

                // A second DNS endpoint must still negotiate H2. Even with two
                // spare physical slots, both followers share that negotiation.
                let (response, ()) = futures_util::future::join(leader, async {
                    let (first, second) = futures_util::future::join(follower, another).await;
                    assert_eq!(first.unwrap().bytes().await.unwrap(), "/new");
                    assert_eq!(second.unwrap().bytes().await.unwrap(), "/same");
                    release.send(true).unwrap();
                })
                .await;
                assert_eq!(response.unwrap().bytes().await.unwrap(), "h1-ok");
                assert_eq!(calls.load(Ordering::SeqCst), 2);
                assert_eq!(h1.requests(), 1);
                assert_eq!((h2.connections(), h2.requests()), (1, 2));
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
                for wait in [Duration::from_secs(2), Duration::ZERO] {
                    let client = client_settings(
                        crate::client::$client::<$rt, TcpConnector>::builder(),
                        1,
                        wait,
                    )
                    .tls(RustlsConnector::new(
                        aioduct_test_server::tls::make_client_config(&cert),
                    ))
                    .resolve_to_addrs("localhost", &[addr])
                    .$build()
                    .unwrap();
                    let upstream: http::Uri = format!("https://localhost:{}", addr.port())
                        .parse()
                        .unwrap();
                    let before = counter.connections();
                    exercise::<$rt, _, _>(
                        &client.inner.core.pool,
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
    tokio_adaptive_h2c_follower_probes_a_new_endpoint_after_h1_fallback,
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
    smol_adaptive_h2c_follower_probes_a_new_endpoint_after_h1_fallback,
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
    compio_adaptive_h2c_follower_probes_a_new_endpoint_after_h1_fallback,
    CompioRuntime,
    compio_rt,
    HttpEngineLocal,
    build,
    get,
    forward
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
            .tls(RustlsConnector::new(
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
            .tls(RustlsConnector::new(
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
                let physical = client
                    .inner
                    .core
                    .pool
                    .inner
                    .lock()
                    .unwrap()
                    .physical
                    .clone();
                make_waiters_due(&physical);
                until::<crate::runtime::TokioRuntime>(|| {
                    physical.0.lock().unwrap().waiters.is_empty()
                })
                .await;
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
    use crate::pool::{PoolKey, TcpAdmission};
    use crate::runtime::TokioRuntime;
    let client = crate::TokioClient::builder()
        .pool_max_waiters(2)
        .build()
        .unwrap();
    let pool = &client.inner.core.pool;
    let key = PoolKey::new(http::uri::Scheme::HTTPS, "setup.test".parse().unwrap());
    let acquire = async |timeout| {
        let mut budget =
            AttemptTimeouts::with_clock(pool.clock(), timeout, None).start_connection();
        pool.acquire_tcp::<TokioRuntime>(&key, true, &mut budget, None)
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

fn downstream_get(path: &str) -> Request<Empty<Bytes>> {
    Request::get(path)
        .header(HOST, "downstream.test")
        .body(Empty::new())
        .unwrap()
}

async fn held_h1_server() -> (Uri, ConnectionCounter, watch::Sender<bool>) {
    let (release, gate) = watch::channel(false);
    let (addr, counter) = h1_server_with(move |req| {
        let mut gate = gate.clone();
        async move {
            if req.uri().path() == "/hold" {
                gate.wait_for(|open| *open).await.unwrap();
            }
            Ok(http::Response::new(Full::new(Bytes::from_static(b"h1-ok"))))
        }
    })
    .await;
    (format!("http://{addr}").parse().unwrap(), counter, release)
}

#[cfg(feature = "tokio")]
async fn send_adaptive(
    client: &TokioClient,
    upstream: &Uri,
    path: &str,
) -> Result<Response, AioductError> {
    client
        .forward(downstream_get(path))
        .upstream(upstream.clone())
        .adaptive_h2c()
        .send()
        .await
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_adaptive_h2c_h1_fallback_releases_followers_and_fails_fast_at_capacity() {
    let (upstream, counter, release) = held_h1_server().await;
    let client = TokioClient::builder()
        .pool_max_connections_per_key(3)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut r1 = pin!(send_adaptive(&client, &upstream, "/hold"));
    let mut r2 = pin!(send_adaptive(&client, &upstream, "/hold"));
    let mut r3 = pin!(send_adaptive(&client, &upstream, "/hold"));
    assert!(poll(&mut r1).is_pending() && poll(&mut r2).is_pending() && poll(&mut r3).is_pending());

    // All three requests must reach the H1 server concurrently while r1 is held
    // (followers must NOT serialize behind r1).
    let deadline = Instant::now() + Duration::from_secs(3);
    while counter.requests() < 3 {
        assert!(
            Instant::now() < deadline,
            "AdaptiveH2c H1 followers serialized: only {} reached server",
            counter.requests()
        );
        assert!(poll(&mut r1).is_pending());
        assert!(poll(&mut r2).is_pending());
        assert!(poll(&mut r3).is_pending());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // With wait_timeout unset (!queue_h1) and all 3 H1 slots occupied, a 4th
    // AdaptiveH2c request must fail fast with MaxConnectionsPerKey instead of hanging.
    let overflow = send_adaptive(&client, &upstream, "/overflow")
        .await
        .unwrap_err();
    assert_eq!(
        (overflow.pool_limit_kind(), overflow.pool_limit_value()),
        (Some(PoolLimitKind::MaxConnectionsPerKey), Some(3))
    );

    release.send(true).unwrap();
    for resp in [r1.await.unwrap(), r2.await.unwrap(), r3.await.unwrap()] {
        assert_eq!(resp.version(), Version::HTTP_11);
        assert_eq!(resp.bytes().await.unwrap(), "h1-ok");
    }
    assert_eq!(counter.requests(), 3);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_adaptive_h2c_h1_fallback_hands_off_and_reuses_the_auto_connection() {
    let (upstream, counter, release) = held_h1_server().await;
    let client = TokioClient::builder()
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut first = pin!(send_adaptive(&client, &upstream, "/hold"));
    let mut queued = pin!(send_adaptive(&client, &upstream, "/second"));
    assert!(poll(&mut first).is_pending() && poll(&mut queued).is_pending());
    let deadline = Instant::now() + Duration::from_secs(3);
    while counter.requests() == 0 {
        assert!(Instant::now() < deadline);
        assert!(poll(&mut first).is_pending());
        assert!(poll(&mut queued).is_pending());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let conns_after_first = counter.connections();
    release.send(true).unwrap();
    assert_eq!(first.await.unwrap().bytes().await.unwrap(), "h1-ok");
    let second = queued.await.unwrap();
    assert_eq!(second.version(), Version::HTTP_11);
    assert_eq!(second.bytes().await.unwrap(), "h1-ok");
    assert_eq!(
        counter.connections(),
        conns_after_first,
        "offer_h1 must hand off the healthy Auto H1 connection to AdaptiveH2c instead of retiring it"
    );
    let third = send_adaptive(&client, &upstream, "/third").await.unwrap();
    assert_eq!(third.version(), Version::HTTP_11);
    assert_eq!(third.bytes().await.unwrap(), "h1-ok");
    assert_eq!(counter.connections(), conns_after_first);
    assert_eq!(counter.requests(), 3);
}

#[cfg(feature = "compio")]
#[test]
fn compio_adaptive_h2c_h1_fallback_reuses_h1_and_releases_followers() {
    let server = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (upstream, counter, release) = server.block_on(held_h1_server());

    CompioRuntime::block_on(async {
        let client = CompioClient::builder()
            .pool_max_connections_per_key(1)
            .pool_connection_wait_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let send = |path: &str| {
            client
                .forward(downstream_get(path))
                .upstream(upstream.clone())
                .adaptive_h2c()
                .send()
        };
        let mut first = pin!(send("/hold"));
        let mut queued = pin!(send("/second"));
        assert!(poll(&mut first).is_pending() && poll(&mut queued).is_pending());
        let deadline = Instant::now() + Duration::from_secs(3);
        while counter.requests() == 0 {
            assert!(Instant::now() < deadline);
            assert!(poll(&mut first).is_pending());
            assert!(poll(&mut queued).is_pending());
            CompioRuntime::sleep(Duration::from_millis(5)).await;
        }
        let conns_after_first = counter.connections();
        release.send(true).unwrap();
        assert_eq!(first.await.unwrap().bytes().await.unwrap(), "h1-ok");
        let second = queued.await.unwrap();
        assert_eq!(second.version(), Version::HTTP_11);
        assert_eq!(second.bytes().await.unwrap(), "h1-ok");
        assert_eq!(counter.connections(), conns_after_first);
        assert_eq!(counter.requests(), 2);
    })
    .unwrap();
}

#[cfg(feature = "tokio")]
#[derive(Clone)]
struct PausingConnector {
    pause_index: usize,
    calls: Arc<AtomicUsize>,
    paused: Arc<Notify>,
    release: Arc<Notify>,
}

#[cfg(feature = "tokio")]
impl PausingConnector {
    fn new(pause_index: usize) -> Self {
        Self {
            pause_index,
            calls: Arc::default(),
            paused: Arc::default(),
            release: Arc::default(),
        }
    }

    async fn drive_until_paused(&self, request: impl Future) {
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                _ = self.paused.notified() => (),
                _ = request => panic!("request completed before the expected dial"),
            }
        })
        .await
        .expect("connector never reached the expected dial");
    }
}

#[cfg(feature = "tokio")]
impl ConnectorSend for PausingConnector {
    type Stream = <TcpConnector as ConnectorSend>::Stream;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == self.pause_index {
            self.paused.notify_one();
            self.release.notified().await;
        }
        ConnectorSend::connect(&TcpConnector, addr, lifetime).await
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_adaptive_follower_reprobes_after_an_unconfirmed_h1_redial() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let client = TokioClient::builder()
        .pool_max_connections_per_key(2)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut leader = pin!(send_adaptive(&client, &upstream, "/first"));
    let mut follower = pin!(send_adaptive(&client, &upstream, "/second"));
    assert!(poll(&mut leader).is_pending());
    assert!(poll(&mut follower).is_pending());
    assert_eq!(client.pool_stats().waiters, 1);

    // Neither the probe nor the redial gives us a valid response. The
    // follower starts I/O only after the first attempt has failed.
    let prefix = || async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = [0; 4];
        socket.read_exact(&mut bytes).await.unwrap();
        bytes
    };
    tokio::select! {
        () = async {
            assert_eq!(&prefix().await, b"PRI ");
            assert_eq!(&prefix().await, b"GET ");
        } => (),
        r = &mut leader => panic!("redial did not send HTTP/1: {r:?}"),
    }
    assert!(leader.await.is_err());
    tokio::select! {
        bytes = prefix() => assert_eq!(&bytes, b"PRI "),
        r = follower => panic!("follower did not probe: {r:?}"),
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_adaptive_h2c_h1_redial_rejects_queued_and_new_requests_at_capacity() {
    let (upstream, counter, _release) = held_h1_server().await;
    let connector = PausingConnector::new(1);
    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(connector.clone())
        .pool_max_connections_per_key(1)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let send = |path| {
        client
            .forward(downstream_get(path))
            .upstream(upstream.clone())
            .adaptive_h2c()
            .send()
    };
    let mut leader = pin!(send("/leader"));
    let mut queued = pin!(send("/queued"));
    assert!(poll(&mut leader).is_pending());
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    assert!(
        queued
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert_eq!(client.pool_stats().waiters, 1);

    // Only drive the leader: the queued request cannot make the second dial.
    // The first socket rejected the h2c preface without seeing an HTTP request.
    connector.drive_until_paused(&mut leader).await;
    assert_eq!(connector.calls.load(Ordering::SeqCst), 2);
    assert_eq!((counter.connections(), counter.requests()), (1, 0));
    assert!(
        wakes.0.load(Ordering::SeqCst) > 0,
        "the H1 redial must wake the queued request"
    );
    for result in [queued.now_or_never(), send("/late").now_or_never()] {
        let error = result.expect("blocked behind the H1 redial").unwrap_err();
        assert_eq!(
            (error.pool_limit_kind(), error.pool_limit_value()),
            (Some(PoolLimitKind::MaxConnectionsPerKey), Some(1))
        );
    }
    assert_eq!(client.pool_stats().waiters, 0);
    connector.release.notify_one();
    assert_eq!(leader.await.unwrap().bytes().await.unwrap(), "h1-ok");
    assert_eq!((counter.connections(), counter.requests()), (2, 1));
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
fn resolve_first_then(a: SocketAddr, b: SocketAddr) -> impl crate::runtime::Resolve {
    let calls = AtomicUsize::new(0);
    move |_: crate::ResolveRequest| {
        let addr = if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            a
        } else {
            b
        };
        ready(Ok(vec![addr]))
    }
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn tokio_fresh_retry_does_not_publish_a_second_h2_connection() {
    let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
    let mut config =
        rustls::ServerConfig::builder_with_provider(aioduct_test_server::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der.clone()], cert.key_der)
            .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let h1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = h1.local_addr().unwrap();
    let (b, cert_b, counter) = aioduct_test_server::tls::tls_h2_server_with(respond).await;
    let client = TokioClient::builder()
        .resolver(resolve_first_then(a, b))
        .tls(RustlsConnector::with_extra_roots(&[
            Certificate::from_der(cert.cert_der.to_vec()),
            Certificate::from_der(cert_b.to_vec()),
        ]))
        .http2_initial_stream_window_size(1024)
        .http2_adaptive_window(false)
        .pool_http2_expand_to(1)
        .pool_max_in_flight_requests_per_connection(2)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let (seen, received) = oneshot::channel();
    let (close, release) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let (socket, _) = h1.accept().await.unwrap();
        let mut stream = BufReader::new(acceptor.accept(socket).await.unwrap());
        for index in 0..2 {
            let mut line = String::new();
            while line != "\r\n" {
                line.clear();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            }
            if index == 0 {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
            }
        }
        seen.send(()).unwrap();
        release.await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let get = || client.get("https://localhost/held").unwrap().send();
    assert_eq!(get().await.unwrap().version(), Version::HTTP_11);
    tokio::time::timeout(
        Duration::from_secs(5),
        until::<TokioRuntime>(|| client.pool_stats().reusable_connections == 1),
    )
    .await
    .unwrap();
    let mut reused = pin!(get());
    tokio::select! {
        r = received => r.unwrap(),
        r = &mut reused => panic!("request did not reuse H1: {r:?}"),
    }
    // Publish H2 while the reused H1 request is outstanding. It can retry
    // over a fresh connection, but only one sender may accept new requests.
    let other = get().await.unwrap();
    close.send(()).unwrap();
    let retried = reused.await.unwrap();
    peer.await.unwrap();
    assert_eq!(client.pool_stats().stale_reuse_retries, 1);
    assert_eq!(counter.requests(), 2);
    assert_eq!(client.pool_stats().reusable_connections, 1);
    for response in [other, retried] {
        assert_eq!(response.version(), Version::HTTP_2);
        assert_eq!(response.bytes().await.unwrap().len(), BODY_LEN);
    }
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn tokio_auto_follower_negotiates_alpn_at_a_different_endpoint() {
    let (a, cert_a, _) = aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], |_| async {
        Ok(http::Response::new(Full::new(Bytes::from_static(b"first"))))
    })
    .await;
    let (b, cert_b, counter) = aioduct_test_server::tls::tls_h2_server_with(respond).await;
    let client = TokioClient::builder()
        .pool_max_connections_per_key(2)
        .timeout(Duration::from_secs(5))
        .tls(RustlsConnector::with_extra_roots(&[
            Certificate::from_der(cert_a.to_vec()),
            Certificate::from_der(cert_b.to_vec()),
        ]))
        .resolver(resolve_first_then(a, b))
        .build()
        .unwrap();
    let mut first = pin!(client.get("https://localhost/first").unwrap().send());
    let mut second = pin!(client.get("https://localhost/second").unwrap().send());
    assert!(poll(&mut first).is_pending());
    assert!(poll(&mut second).is_pending());
    assert_eq!(client.pool_stats().waiters, 1);
    let held = first.await.unwrap();
    assert_eq!(held.version(), Version::HTTP_11);
    let response = second.await.unwrap();
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!(response.bytes().await.unwrap(), "/second");
    assert_eq!((counter.connections(), counter.requests()), (1, 1));
    assert_eq!(held.bytes().await.unwrap(), "first");
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn tokio_auto_at_h1_saturated_cap_fails_fast_while_h1_dial_is_in_flight() {
    let (addr, cert, counter) =
        aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], |_| async {
            Ok(http::Response::new(Full::new(Bytes::from_static(b"ok"))))
        })
        .await;

    // Subcase A: pure Auto at cap = 2 with wait_timeout unset (!queue_h1).
    // Req 1 negotiates H1, Req 2 starts its H1-only dial and pauses mid-connect;
    // Req 3 arriving while Req 2 is dialing must fail fast instead of hanging.
    let connector = PausingConnector::new(1);
    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(connector.clone())
        .pool_max_connections_per_key(2)
        .timeout(Duration::from_secs(5))
        .tls(RustlsConnector::new(
            aioduct_test_server::tls::make_client_config(&cert),
        ))
        .resolve_to_addrs("localhost", &[addr])
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/", addr.port());

    let mut req1 = pin!(client.get(&url).unwrap().send());
    let mut req2 = pin!(client.get(&url).unwrap().send());
    assert!(poll(&mut req1).is_pending() && poll(&mut req2).is_pending());
    let held1 = req1.await.unwrap();
    assert_eq!(held1.version(), Version::HTTP_11);

    // Advance req2 until its H1-only dial hits the connector pause.
    connector.drive_until_paused(&mut req2).await;

    // Req 3 arrives while slot 1 is established H1 and slot 2 is H1-only dialing.
    let req3_err =
        tokio::time::timeout(Duration::from_millis(500), client.get(&url).unwrap().send())
            .await
            .expect("Auto request at H1-saturated cap must not hang")
            .unwrap_err();
    assert_eq!(
        (req3_err.pool_limit_kind(), req3_err.pool_limit_value()),
        (Some(PoolLimitKind::MaxConnectionsPerKey), Some(2))
    );

    connector.release.notify_one();
    assert_eq!(held1.bytes().await.unwrap(), "ok");
    assert_eq!(req2.await.unwrap().bytes().await.unwrap(), "ok");
    assert_eq!(counter.connections(), 2);

    // Subcase B: mixed explicit Http1 dialing at cap = 1 + Auto arrival.
    let connector2 = PausingConnector::new(0);
    let client2 = HttpEngine::<TokioRuntime, _>::builder_with_connector(connector2.clone())
        .pool_max_connections_per_key(1)
        .timeout(Duration::from_secs(5))
        .tls(RustlsConnector::new(
            aioduct_test_server::tls::make_client_config(&cert),
        ))
        .resolve_to_addrs("localhost", &[addr])
        .build()
        .unwrap();
    let upstream: Uri = format!("https://localhost:{}", addr.port())
        .parse()
        .unwrap();
    let mut req_h1 = downstream_get("/");
    *req_h1.version_mut() = Version::HTTP_2;
    let mut explicit_h1 = pin!(
        client2
            .forward(req_h1)
            .upstream(upstream)
            .on_request(|parts| parts.version = Version::HTTP_11)
            .send()
    );
    connector2.drive_until_paused(&mut explicit_h1).await;
    assert!(
        client2
            .pool_stats()
            .hosts
            .iter()
            .any(|h| h.protocol_hint == "Http1" && h.connections == 1)
    );
    let auto_err = tokio::time::timeout(
        Duration::from_millis(500),
        client2.get(&url).unwrap().send(),
    )
    .await
    .expect("Auto request must not hang behind an explicit Http1 dial at cap=1")
    .unwrap_err();
    assert_eq!(
        (auto_err.pool_limit_kind(), auto_err.pool_limit_value()),
        (Some(PoolLimitKind::MaxConnectionsPerKey), Some(1))
    );
    connector2.release.notify_one();
    assert_eq!(explicit_h1.await.unwrap().bytes().await.unwrap(), "ok");
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
struct CoalescingServer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    cert: Certificate,
    lookups: Arc<Mutex<Vec<String>>>,
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
async fn coalescing_server() -> CoalescingServer {
    let cert = aioduct_test_server::tls::generate_self_signed(&[
        "a.example",
        "b.example",
        "c.example",
        "d.example",
    ]);
    let mut config =
        rustls::ServerConfig::builder_with_provider(aioduct_test_server::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der.clone()], cert.key_der)
            .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = ConnectionCounter::new();
    let counter_srv = counter.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter_srv.inc_connections();
            let acceptor = acceptor.clone();
            let counter_conn = counter_srv.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let io = aioduct_test_server::TokioIo::new(tls_stream);
                let _ = ::hyper::server::conn::http2::Builder::new(aioduct_test_server::TokioExec)
                    .serve_connection(
                        io,
                        ::hyper::service::service_fn(move |req| {
                            counter_conn.inc_requests();
                            respond(req)
                        }),
                    )
                    .await;
            });
        }
    });

    CoalescingServer {
        addr,
        counter,
        cert: Certificate::from_der(cert.cert_der.to_vec()),
        lookups: Arc::default(),
    }
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
impl CoalescingServer {
    fn builder(&self) -> crate::HttpEngineBuilder<TokioRuntime, TcpConnector> {
        let addr = self.addr;
        let lookups = self.lookups.clone();
        TokioClient::builder()
            .tls(RustlsConnector::with_extra_roots(std::slice::from_ref(
                &self.cert,
            )))
            .resolver(move |request: crate::ResolveRequest| {
                lookups.lock().unwrap().push(request.host.clone());
                let result = if request.host == "unreachable.test" {
                    Err(io::Error::from(io::ErrorKind::AddrNotAvailable).into())
                } else {
                    Ok(vec![addr])
                };
                ready(result)
            })
            .connection_coalescing(true)
            .timeout(Duration::from_secs(5))
    }

    async fn warm_origins(&self, client: &TokioClient) -> String {
        // Start both dials before either origin can offer its connection to the other.
        let url_a = format!("https://a.example:{}/warm-a", self.addr.port());
        let url_b = format!("https://b.example:{}/warm-b", self.addr.port());
        let (resp_a, resp_b) = tokio::join!(
            client.get(&url_a).unwrap().send(),
            client.get(&url_b).unwrap().send(),
        );
        assert_eq!(resp_a.unwrap().bytes().await.unwrap(), "/warm-a");
        assert_eq!(resp_b.unwrap().bytes().await.unwrap(), "/warm-b");
        assert_eq!(self.counter.connections(), 2);
        self.lookups.lock().unwrap().clear();
        url_a
    }
}

#[cfg(all(feature = "tokio", feature = "rustls", feature = "http3"))]
#[tokio::test]
async fn tokio_alt_svc_fallback_reuses_same_origin_h2_without_alias_dns() {
    let server = coalescing_server().await;
    let client = server
        .builder()
        .pool_max_connections_per_key(2)
        .alt_svc_h3(true)
        .build()
        .unwrap();
    let url = server.warm_origins(&client).await;
    let before = client.pool_stats();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::ALT_SVC,
        "h3=\"unreachable.test:443\"; ma=300".parse().unwrap(),
    );
    client
        .inner
        .core
        .cache_alt_svc(&url.parse().unwrap(), &headers, Duration::ZERO);
    let response = client.get(&url).unwrap().send().await.unwrap();
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!(response.bytes().await.unwrap(), "/warm-a");
    let after = client.pool_stats();
    assert_eq!(
        after.checkout_coalesced_hits,
        before.checkout_coalesced_hits
    );
    assert_eq!(after.checkout_hits, before.checkout_hits + 1);
    assert_eq!(server.counter.connections(), 2);
    assert_eq!(
        server.lookups.lock().unwrap().as_slice(),
        ["unreachable.test"]
    );
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn tokio_same_origin_h2_fast_lookup_beats_cross_origin_coalescing() {
    let server = coalescing_server().await;
    let addr = server.addr;
    let counter = &server.counter;
    let client = server.builder().build().unwrap();
    server.warm_origins(&client).await;

    // Explicit HTTP/2 to a.example must hit a.example's own Auto H2 connection
    // without running alias DNS or coalescing onto b.example's connection.
    let hits_before = client.pool_stats().checkout_hits;
    let coalesced_before = client.pool_stats().checkout_coalesced_hits;
    let upstream_a: Uri = format!("https://a.example:{}", addr.port())
        .parse()
        .unwrap();
    let resp = client
        .forward(downstream_get("/explicit-h2"))
        .upstream(upstream_a)
        .on_request(|parts| parts.version = Version::HTTP_2)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.bytes().await.unwrap(), "/explicit-h2");
    assert!(
        server.lookups.lock().unwrap().is_empty(),
        "same-origin Auto H2 fast lookup must not invoke alias DNS"
    );
    let stats = client.pool_stats();
    assert_eq!(
        stats.checkout_coalesced_hits, coalesced_before,
        "explicit Http2 must reuse a.example's own Auto H2 instead of coalescing onto b.example"
    );
    assert_eq!(stats.checkout_hits, hits_before + 1);
    assert_eq!(counter.connections(), 2);

    // Reverse direction: establish explicit Http2 for c.example and Auto for d.example,
    // then verify an Auto request to c.example hits c.example's own Http2 connection.
    let client2 = server.builder().build().unwrap();
    let upstream_c: Uri = format!("https://c.example:{}", addr.port())
        .parse()
        .unwrap();
    let url_d = format!("https://d.example:{}/warm-d", addr.port());
    let (resp_c, resp_d) = tokio::join!(
        client2
            .forward(downstream_get("/warm-c"))
            .upstream(upstream_c.clone())
            .on_request(|parts| parts.version = Version::HTTP_2)
            .send(),
        client2.get(&url_d).unwrap().send(),
    );
    assert_eq!(resp_c.unwrap().bytes().await.unwrap(), "/warm-c");
    assert_eq!(resp_d.unwrap().bytes().await.unwrap(), "/warm-d");
    assert_eq!(counter.connections(), 4);

    server.lookups.lock().unwrap().clear();
    let hits_before = client2.pool_stats().checkout_hits;
    let coalesced_before = client2.pool_stats().checkout_coalesced_hits;
    let resp = client2
        .get(&format!("{upstream_c}auto-hit"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.version(), Version::HTTP_2);
    assert_eq!(resp.bytes().await.unwrap(), "/auto-hit");
    assert!(server.lookups.lock().unwrap().is_empty());
    let stats = client2.pool_stats();
    assert_eq!(stats.checkout_coalesced_hits, coalesced_before);
    assert_eq!(stats.checkout_hits, hits_before + 1);
    assert_eq!(counter.connections(), 4);
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn tokio_happy_eyeballs_shares_single_h2_negotiation_across_multiple_addresses() {
    #[derive(Clone)]
    struct FailFirstAddrConnector {
        inner: TcpConnector,
        bad_addr: SocketAddr,
    }

    impl ConnectorSend for FailFirstAddrConnector {
        type Stream = <TcpConnector as ConnectorSend>::Stream;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            if addr == self.bad_addr {
                tokio::time::sleep(Duration::from_millis(20)).await;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "simulated dead first address",
                ));
            }
            ConnectorSend::connect(&self.inner, addr, lifetime).await
        }
    }

    let (good_addr, cert, counter) = aioduct_test_server::tls::tls_h2_server_with(respond).await;
    let bad_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let client = HttpEngine::<TokioRuntime, _>::builder_with_connector(FailFirstAddrConnector {
        inner: TcpConnector,
        bad_addr,
    })
    .tls(RustlsConnector::new(
        aioduct_test_server::tls::make_client_config(&cert),
    ))
    .resolve_to_addrs("localhost", &[bad_addr, good_addr])
    .timeout(Duration::from_secs(5))
    .build()
    .unwrap();

    let url = |i| format!("https://localhost:{}/he-{i}", good_addr.port());
    let (r1, r2, r3, r4) = tokio::join!(
        client.get(&url(1)).unwrap().send(),
        client.get(&url(2)).unwrap().send(),
        client.get(&url(3)).unwrap().send(),
        client.get(&url(4)).unwrap().send(),
    );
    for (i, resp) in [(1, r1), (2, r2), (3, r3), (4, r4)] {
        let resp = resp.unwrap();
        assert_eq!(resp.version(), Version::HTTP_2);
        assert_eq!(resp.bytes().await.unwrap(), format!("/he-{i}"));
    }
    assert_eq!((counter.connections(), counter.requests()), (1, 4));
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn tokio_auto_first_and_explicit_h2_share_negotiation_and_expand_to_four() {
    let (addr, cert, counter) = aioduct_test_server::tls::tls_h2_server_with(respond).await;
    let client = TokioClient::builder()
        .pool_http2_expand_to(4)
        .pool_max_in_flight_requests_per_connection(1)
        .http2_initial_stream_window_size(1024)
        .http2_adaptive_window(false)
        .tls(RustlsConnector::new(
            aioduct_test_server::tls::make_client_config(&cert),
        ))
        .resolve_to_addrs("localhost", &[addr])
        .connection_coalescing(false)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let upstream: Uri = format!("https://localhost:{}", addr.port())
        .parse()
        .unwrap();
    let explicit = |path: &str| {
        client
            .forward(downstream_get(path))
            .upstream(upstream.clone())
            .on_request(|parts| parts.version = Version::HTTP_2)
            .send()
    };

    // Start Auto first, followed concurrently by explicit Http2 requests.
    let mut auto_first = pin!(client.get(&format!("{upstream}held")).unwrap().send());
    let mut exp1 = pin!(explicit("/held"));
    let mut exp2 = pin!(explicit("/held"));
    let mut exp3 = pin!(explicit("/held"));
    let mut overflow = pin!(explicit("/overflow"));
    assert!(poll(&mut auto_first).is_pending());
    assert!(poll(&mut exp1).is_pending());
    assert!(poll(&mut exp2).is_pending());
    assert!(poll(&mut exp3).is_pending());
    assert!(poll(&mut overflow).is_pending());
    // Cold start must share a single initial negotiation before expanding.
    assert_eq!(client.pool_stats().connections, 1);
    assert_eq!(client.pool_stats().waiters, 4);

    let h0 = auto_first.await.unwrap();
    assert_eq!(h0.version(), Version::HTTP_2);
    let h1 = exp1.await.unwrap();
    let h2 = exp2.await.unwrap();
    let h3 = exp3.await.unwrap();
    assert_eq!(counter.connections(), 4);
    assert_eq!(client.pool_stats().connections, 4);
    assert_eq!(client.pool_stats().waiters, 1);

    assert_eq!(h0.bytes().await.unwrap().len(), BODY_LEN);
    let last = overflow.await.unwrap();
    assert_eq!(last.bytes().await.unwrap(), "/overflow");
    assert_eq!((counter.connections(), counter.requests()), (4, 5));
    for held in [h1, h2, h3] {
        assert_eq!(held.bytes().await.unwrap().len(), BODY_LEN);
    }
    assert_eq!(client.pool_stats().waiters, 0);
}
