use std::future::poll_fn;
use std::pin::pin;
use std::time::{Duration, Instant};

use aioduct::RuntimeCompletion;
use aioduct_test_server::h1::H1Server;
use aioduct_test_support::LoopbackThread;
use bytes::Bytes;
use futures_util::future::{join, join_all, join3, try_join};
use http::Response;
use http_body::Body;
use http_body_util::Full;

use super::common::race_timeout;

macro_rules! load_behavior_contract {
    ($mod_name:ident, $runtime:ident, $client:ident) => {
        mod $mod_name {
            mod core {
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                use super::super::super::*;

                #[test]
                fn h1_concurrent_50_requests() {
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

                        join_all((0..50).map(|_| {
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
                }

                #[test]
                fn h2_concurrent_100_requests() {
                    let (_server, (addr, counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h2::h2_server());
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        join_all((0..100).map(|_| {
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

                    assert_eq!(counter.requests(), 100);
                }

                #[test]
                fn h1_pool_saturation_and_recovery() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_max_idle_connections_per_key(2)
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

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
                    })
                    .unwrap();
                }

                #[test]
                fn mixed_methods_under_load() {
                    let (_server, (addr, _counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h1::h1_echo_server());
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        let gets = join_all((0..50).map(|_| {
                            let client = client.clone();
                            let url = url.clone();
                            async move {
                                let resp = client.get(&url).unwrap().send().await.unwrap();
                                assert_eq!(resp.status(), 200);
                                let _ = resp.text().await.unwrap();
                            }
                        }));
                        let posts = join_all((0..25).map(|_| {
                            let client = client.clone();
                            let url = url.clone();
                            async move {
                                let resp = client
                                    .post(&url)
                                    .unwrap()
                                    .body("data")
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(resp.status(), 200);
                                let _ = resp.text().await.unwrap();
                            }
                        }));
                        let puts = join_all((0..25).map(|_| {
                            let client = client.clone();
                            let url = url.clone();
                            async move {
                                let resp =
                                    client.put(&url).unwrap().body("data").send().await.unwrap();
                                assert_eq!(resp.status(), 200);
                                let _ = resp.text().await.unwrap();
                            }
                        }));

                        join3(gets, posts, puts).await;
                    })
                    .unwrap();
                }

                #[test]
                fn h1_large_body_concurrent() {
                    let body_size = 64 * 1024;
                    let (_server, (addr, _counter)) = LoopbackThread::spawn(
                        aioduct_test_server::h1::h1_large_body_server(body_size),
                    );
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        join_all((0..20).map(|_| {
                            let client = client.clone();
                            let url = url.clone();
                            async move {
                                let resp = client.get(&url).unwrap().send().await.unwrap();
                                assert_eq!(resp.status(), 200);
                                let body = resp.bytes().await.unwrap();
                                assert_eq!(body.len(), body_size);
                            }
                        }))
                        .await;
                    })
                    .unwrap();
                }

                #[test]
                fn bandwidth_limiter_should_not_busy_loop() {
                    // The first full bucket covers 4 KiB. The last KiB needs a refill,
                    // even when the entire response arrives in a single frame.
                    let (_server, (addr, _counter)) = LoopbackThread::spawn(
                        aioduct_test_server::h1::h1_large_body_server(5 * 1024),
                    );
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .max_download_speed(4 * 1024)
                            .build()
                            .unwrap();
                        let response = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(response.status(), 200);

                        let read = async move {
                            let mut body = pin!(response.into_body());
                            let mut bytes = Vec::new();
                            let mut polls = 0;
                            while let Some(frame) = poll_fn(|cx| {
                                polls += 1;
                                assert!(polls <= 64, "too many frame polls while throttled");
                                body.as_mut().poll_frame(cx)
                            })
                            .await
                            {
                                bytes.extend_from_slice(&frame.unwrap().into_data().unwrap());
                            }
                            bytes
                        };
                        let started = Instant::now();
                        let bytes = race_timeout::<$runtime, _>(Duration::from_secs(2), read)
                            .await
                            .expect("limited download must finish after refill");
                        assert!(
                            started.elapsed() >= Duration::from_millis(150),
                            "download bypassed throttling"
                        );
                        assert_eq!(bytes, [b'x'; 5 * 1024]);
                    })
                    .unwrap();
                }

                #[test]
                fn concurrent_downloads_share_one_bandwidth_limit() {
                    // Each response fits by itself. Together they need another 250 ms of credit.
                    let (_server, (addr, _counter)) = LoopbackThread::spawn(
                        aioduct_test_server::h1::h1_large_body_server(5 * 1024),
                    );
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .max_download_speed(8 * 1024)
                            .build()
                            .unwrap();
                        let get = async || client.get(&url).unwrap().send().await.unwrap();
                        let (a, b) = join(get(), get()).await;
                        let started = Instant::now();
                        let (a, b) = race_timeout::<$runtime, _>(
                            Duration::from_secs(2),
                            try_join(a.bytes(), b.bytes()),
                        )
                        .await
                        .expect("both downloads must finish")
                        .unwrap();
                        assert!(started.elapsed() >= Duration::from_millis(150));
                        assert_eq!(a.as_ref(), &[b'x'; 5 * 1024]);
                        assert_eq!(b.as_ref(), &[b'x'; 5 * 1024]);
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    load_behavior_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    load_behavior_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    load_behavior_contract!(compio, CompioRuntime, CompioClient);
}
