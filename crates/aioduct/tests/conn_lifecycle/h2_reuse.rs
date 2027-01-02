use std::convert::Infallible;
use std::time::Duration;

use aioduct::RuntimeCompletion;
use aioduct_test_support::LoopbackThread;
use bytes::Bytes;
use futures_util::future::join_all;
use http::{Response, StatusCode};
use http_body_util::Full;

macro_rules! h2_reuse_contract {
    ($mod_name:ident, $runtime:ident, $client:ident) => {
        mod $mod_name {
            mod core {
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                use super::super::super::*;

                #[test]
                fn h2_lifetime_at_publication_with_zero_idle_retention() {
                    let (_server, (addr, peer)) =
                        LoopbackThread::spawn(aioduct_test_server::h2::h2_server());
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_max_idle_connections_per_key(0)
                            .pool_max_lifetime(Duration::ZERO)
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();
                        for count in 1..=2 {
                            let response = client
                                .get(&url)
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                            assert_eq!((peer.connections(), peer.requests()), (count, count));
                            assert_eq!(client.pool_stats().max_lifetime_evictions, count as u64);
                        }
                    })
                    .unwrap();
                }

                // Concurrent H2 requests must multiplex over a single TCP connection
                // rather than opening a new connection for each concurrent request.
                #[test]
                fn h2_concurrent_should_multiplex_single_connection() {
                    let (_server, (addr, counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h2::h2_server());
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();
                        assert_eq!(counter.connections(), 1, "warmup should use 1 connection");

                        join_all((0..10).map(|_| {
                            let client = client.clone();
                            let url = url.clone();
                            async move {
                                let resp = client
                                    .get(&url)
                                    .unwrap()
                                    .h2c_prior_knowledge()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(resp.status(), 200);
                                let _ = resp.text().await.unwrap();
                            }
                        }))
                        .await;
                    })
                    .unwrap();

                    assert_eq!(counter.requests(), 11);
                    assert_eq!(
                        counter.connections(),
                        1,
                        "H2 concurrent requests must multiplex over 1 connection, \
                         got {} connections",
                        counter.connections()
                    );
                }

                // H2 parallel downloads should use a single connection (cold coalescing).
                #[test]
                fn h2_parallel_downloads_single_connection() {
                    let (_server, (addr, counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h2::h2_server());
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        join_all((0..10).map(|_| {
                            let client = client.clone();
                            let url = url.clone();
                            async move {
                                let resp = client
                                    .get(&url)
                                    .unwrap()
                                    .h2c_prior_knowledge()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(resp.status(), 200);
                                let _ = resp.text().await.unwrap();
                            }
                        }))
                        .await;
                    })
                    .unwrap();

                    assert_eq!(counter.requests(), 10);
                    assert_eq!(
                        counter.connections(),
                        1,
                        "H2 parallel downloads should use 1 connection (multiplexing), \
                         but opened {}",
                        counter.connections()
                    );
                }

                // H2 GOAWAY after N requests should force a new connection.
                #[test]
                fn h2_goaway_after_n_forces_new_connection() {
                    let (_server, (addr, counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h2::h2_goaway_after(1));
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();

                        $runtime::sleep(Duration::from_millis(100)).await;

                        let resp = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();
                    })
                    .unwrap();

                    assert_eq!(counter.requests(), 2);
                    assert!(
                        counter.connections() >= 2,
                        "After GOAWAY + 100ms sleep, second request should use a new connection, \
                         got only {} connection(s)",
                        counter.connections()
                    );
                }

                // 200 sequential H2 requests should reuse a single connection.
                #[test]
                fn h2_sequential_200_requests_reuse_one_connection() {
                    let (_server, (addr, counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h2::h2_server());
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(30))
                            .build()
                            .unwrap();

                        for i in 0..200 {
                            let resp = client
                                .get(&url)
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(resp.status(), 200, "request {i} failed");
                            let _ = resp.text().await.unwrap();
                        }
                    })
                    .unwrap();

                    assert_eq!(counter.requests(), 200);
                    assert_eq!(
                        counter.connections(),
                        1,
                        "200 sequential H2 requests should reuse 1 connection, got {}",
                        counter.connections()
                    );
                }

                #[test]
                fn no_connection_reuse_prevents_pool_checkin_h2() {
                    let (_server, (addr, counter)) = LoopbackThread::spawn(
                        aioduct_test_server::h2::h2_server_with(|_req| async {
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                b"h2 no reuse",
                            ))))
                        }),
                    );

                    $runtime::block_on(async {
                        let client = Client::builder().no_connection_reuse().build().unwrap();

                        for i in 0..3 {
                            let resp = client
                                .get(&format!("http://{addr}/req{i}"))
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            let _ = resp.text().await.unwrap();
                        }
                    })
                    .unwrap();

                    assert_eq!(
                        counter.connections(),
                        3,
                        "no_connection_reuse should open new connection each time, got {}",
                        counter.connections()
                    );
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    h2_reuse_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    h2_reuse_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    h2_reuse_contract!(compio, CompioRuntime, CompioClient);
}
