use std::convert::Infallible;
use std::time::Duration;

use aioduct::RuntimeCompletion;
use aioduct_test_server::h1::H1Server;
use aioduct_test_support::LoopbackThread;
use bytes::Bytes;
use futures_util::future::join_all;
use http::Response;
use http_body_util::Full;

use super::common::{SlowFirstConnector, wait_until};

macro_rules! h1_reuse_contract {
    ($mod_name:ident, $runtime:ident, $client:ident, $rt_mod:ident, $mode:ident) => {
        mod $mod_name {
            mod core {
                use aioduct::mode::$mode;
                use aioduct::observer::NoopObserver;
                use aioduct::runtime::$rt_mod::TcpConnector;
                use aioduct::runtime::$runtime;
                use aioduct::{$client as Client, HttpEngine};

                use super::super::super::*;

                // Repeated body drops should not leak connections.
                #[test]
                fn h1_repeated_body_drop_does_not_leak_connections() {
                    let (_server, (addr, counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h1::h1_large_body_server(
                            64 * 1024,
                        ));
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(5)
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        for _ in 0..20 {
                            let resp = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(resp.status(), 200);
                            drop(resp);
                            $runtime::sleep(Duration::from_millis(10)).await;
                        }

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();
                    })
                    .unwrap();

                    let conns = counter.connections();
                    assert!(
                        conns <= 25,
                        "20 body-drop cycles + 1 clean request should not open more than ~25 connections, got {conns}"
                    );
                }

                // pool_max_idle_connections_per_key=1 with body consumption should still allow reuse.
                #[test]
                fn h1_pool_max_idle_1_with_body_consumed_reuses() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        for _ in 0..10 {
                            let resp = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(resp.status(), 200);
                            let _ = resp.text().await.unwrap();
                        }
                    })
                    .unwrap();

                    assert_eq!(
                        server.counter.connections(),
                        1,
                        "10 sequential GETs with body consumed should reuse 1 connection \
                         even with pool_max_idle=1, got {}",
                        server.counter.connections()
                    );
                }

                // After a concurrent burst, sequential requests should reuse pooled connections.
                #[test]
                fn h1_concurrent_then_sequential_reuses_pool() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let url = format!("http://{}/", server.addr);

                    let (conns_after_concurrent, conns_after_sequential) = $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(5)
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        join_all((0..5).map(|_| {
                            let client = client.clone();
                            let url = url.clone();
                            async move {
                                let resp = client.get(&url).unwrap().send().await.unwrap();
                                assert_eq!(resp.status(), 200);
                                let _ = resp.text().await.unwrap();
                            }
                        }))
                        .await;

                        assert!(
                            wait_until::<$runtime>(
                                Duration::from_secs(2),
                                Duration::from_millis(1),
                                || {
                                    let stats = client.pool_stats();
                                    stats.in_flight_requests == 0 && stats.reusable_connections >= 1
                                },
                            )
                            .await,
                            "pooled H1 connection did not finish checking in after burst"
                        );
                        let conns_after_concurrent = server.counter.connections();

                        for _ in 0..5 {
                            let resp = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(resp.status(), 200);
                            let _ = resp.text().await.unwrap();
                        }

                        (conns_after_concurrent, server.counter.connections())
                    })
                    .unwrap();

                    assert_eq!(
                        conns_after_concurrent,
                        conns_after_sequential,
                        "sequential requests after concurrent burst should reuse pooled connections, \
                         but opened {} new connections (total {} -> {})",
                        conns_after_sequential - conns_after_concurrent,
                        conns_after_concurrent,
                        conns_after_sequential
                    );
                }

                // H1 parallel downloads should need multiple connections (no multiplexing).
                #[test]
                fn h1_parallel_downloads_need_multiple_connections() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        join_all((0..6).map(|_| {
                            let client = client.clone();
                            let url = url.clone();
                            async move {
                                let resp = client.get(&url).unwrap().send().await.unwrap();
                                assert_eq!(resp.status(), 200);
                                let _ = resp.text().await.unwrap();
                            }
                        }))
                        .await;
                    })
                    .unwrap();

                    assert!(
                        server.counter.connections() > 1,
                        "H1 parallel downloads should use multiple connections (no multiplexing), \
                         but only used {}",
                        server.counter.connections()
                    );
                }

                // 100 sequential H1 requests should reuse a single connection.
                #[test]
                fn h1_sequential_100_downloads_one_connection() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(30))
                            .build()
                            .unwrap();

                        for _ in 0..100 {
                            let resp = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(resp.status(), 200);
                            let _ = resp.text().await.unwrap();
                        }
                    })
                    .unwrap();

                    assert_eq!(
                        server.counter.connections(),
                        1,
                        "100 sequential H1 requests should reuse 1 connection, got {}",
                        server.counter.connections()
                    );
                }

                // Connection reuse after 404 response.
                #[test]
                fn connection_reuse_after_404() {
                    let server = H1Server::spawn(|req| async move {
                        let path = req.uri().path().to_string();
                        if path == "/notfound" {
                            let resp = Response::builder()
                                .status(404)
                                .body(Full::new(Bytes::from_static(b"not found")))
                                .unwrap();
                            Ok::<_, Infallible>(resp)
                        } else {
                            Ok(Response::new(Full::new(Bytes::from_static(b"ok"))))
                        }
                    });
                    let notfound_url = format!("http://{}/notfound", server.addr);
                    let ok_url = format!("http://{}/ok", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client.get(&notfound_url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 404);
                        let _ = resp.text().await.unwrap();

                        let resp = client.get(&ok_url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();
                    })
                    .unwrap();

                    assert_eq!(
                        server.counter.connections(),
                        1,
                        "connection should be reused after a 404 response, got {} connections",
                        server.counter.connections()
                    );
                }

                // Pool stability under sustained concurrent load (5 waves of 10).
                #[test]
                fn h1_sustained_concurrent_load_pool_stability() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(10)
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        for _wave in 0..5 {
                            join_all((0..10).map(|_| {
                                let client = client.clone();
                                let url = url.clone();
                                async move {
                                    let resp = client.get(&url).unwrap().send().await.unwrap();
                                    assert_eq!(resp.status(), 200);
                                    let _ = resp.text().await.unwrap();
                                }
                            }))
                            .await;
                            $runtime::sleep(Duration::from_millis(20)).await;
                        }
                    })
                    .unwrap();

                    let total_conns = server.counter.connections();
                    assert!(
                        total_conns <= 20,
                        "5 waves of 10 concurrent requests should stabilize around 10 connections, \
                         but opened {total_conns} total connections (possible pool leak)"
                    );
                }

                #[test]
                fn pool_max_connections_per_key_caps_concurrent_fresh_dials() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let url = format!("http://{}/", server.addr);
                    let connector =
                        SlowFirstConnector::<$runtime, TcpConnector>::new(Duration::from_millis(150), 16);
                    let connector_ref = connector.clone();

                    $runtime::block_on(async {
                        let client = HttpEngine::<
                            $runtime,
                            SlowFirstConnector<$runtime, TcpConnector>,
                            NoopObserver,
                            $mode,
                        >::builder_with_connector(connector)
                        .pool_idle_timeout(Duration::from_secs(60))
                        .pool_max_connections_per_key(1)
                        .timeout(Duration::from_secs(5))
                        .connect_timeout(Duration::from_secs(2))
                        .build()
                        .unwrap();

                        let results = join_all((0..8).map(|_| {
                            let client = client.clone();
                            let url = url.clone();
                            async move {
                                let resp = client.get(&url).unwrap().send().await?;
                                let status = resp.status();
                                let _ = resp.text().await?;
                                Ok::<_, aioduct::AioductError>(status)
                            }
                        }))
                        .await;

                        let mut successes = 0;
                        let mut cap_errors = 0;
                        for res in results {
                            match res {
                                Ok(status) => {
                                    assert_eq!(status, 200);
                                    successes += 1;
                                }
                                Err(err) => {
                                    assert!(
                                        err.is_pool_limit(),
                                        "expected pool limit error, got: {err}"
                                    );
                                    assert_eq!(
                                        err.pool_limit_kind(),
                                        Some(aioduct::PoolLimitKind::MaxConnectionsPerKey),
                                        "unexpected pool limit kind"
                                    );
                                    assert_eq!(err.pool_limit_value(), Some(1));
                                    assert!(!err.is_connect());
                                    assert!(!err.is_timeout());
                                    cap_errors += 1;
                                }
                            }
                        }

                        assert_eq!(successes, 1, "only one fresh dial may hold the active slot");
                        assert_eq!(
                            cap_errors, 7,
                            "the remaining concurrent dials should be capped"
                        );
                    })
                    .unwrap();

                    assert_eq!(
                        connector_ref.connections(),
                        1,
                        "capped requests should fail before opening TCP connections"
                    );
                    assert_eq!(
                        server.counter.connections(),
                        1,
                        "only the reserved request should reach the server"
                    );
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    h1_reuse_contract!(tokio, TokioRuntime, TokioClient, tokio_rt, SendMode);

    #[cfg(feature = "smol")]
    h1_reuse_contract!(smol, SmolRuntime, SmolClient, smol_rt, SendMode);

    #[cfg(feature = "compio")]
    h1_reuse_contract!(compio, CompioRuntime, CompioClient, compio_rt, LocalMode);
}
