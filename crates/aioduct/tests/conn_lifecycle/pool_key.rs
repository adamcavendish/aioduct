use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use aioduct::RuntimeCompletion;
use aioduct_test_server::h1::H1Server;
use aioduct_test_support::LoopbackThread;
use bytes::Bytes;
use futures_util::future::join3;
#[cfg(feature = "rustls")]
use futures_util::future::{join, join_all};
use http::Response;
use http_body_util::Full;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[cfg(feature = "rustls")]
use super::common::{GatedConnector, race_timeout};
use super::common::{
    KeepaliveCountingConnector, SlowFirstConnector, valid_forward_request, wait_until,
};

macro_rules! pool_key_contract {
    ($mod_name:ident, $runtime:ident, $client:ident, $rt_mod:ident, $mode:ident) => {
        mod $mod_name {
            mod core {
                use aioduct::mode::$mode;
                use aioduct::observer::NoopObserver;
                use aioduct::runtime::$rt_mod::TcpConnector;
                use aioduct::runtime::$runtime;
                use aioduct::{$client as Client, HttpEngine};

                use super::super::super::*;

                // H1 connections with in-flight bodies must not be checked back into
                // the pool until the body is fully drained.
                #[test]
                fn h1_slow_body_should_not_allow_concurrent_reuse() {
                    let (_server, (addr, counter)) = LoopbackThread::spawn(
                        aioduct_test_server::h1::h1_slow_body_server(100, Duration::from_millis(10)),
                    );
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        let resp1 = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp1.status(), 200);

                        let resp2 = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp2.status(), 200);

                        let body1 = resp1.bytes().await.unwrap();
                        let body2 = resp2.bytes().await.unwrap();

                        assert!(
                            !body1.is_empty(),
                            "first response body should not be empty or corrupted"
                        );
                        assert!(
                            !body2.is_empty(),
                            "second response body should not be empty or corrupted"
                        );
                    })
                    .unwrap();

                    assert!(
                        counter.connections() >= 2,
                        "H1 connection must not be checked into pool before body drain; opened only {} connection(s)",
                        counter.connections()
                    );
                }

                #[test]
                fn tcp_keepalive_is_disabled_by_default() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let url = format!("http://{}/", server.addr);

                    let connector = KeepaliveCountingConnector::<TcpConnector>::new();
                    let connector_ref = connector.clone();

                    $runtime::block_on(async {
                        let client = HttpEngine::<
                            $runtime,
                            KeepaliveCountingConnector<TcpConnector>,
                            NoopObserver,
                            $mode,
                        >::builder_with_connector(connector)
                        .pool_idle_timeout(Duration::from_secs(60))
                        .build()
                        .unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();
                    })
                    .unwrap();

                    assert_eq!(
                        connector_ref.keepalive_calls(),
                        0,
                        "tcp_keepalive should be disabled unless configured"
                    );
                }

                /// AdaptiveH2c fallback connection must receive socket configuration.
                #[test]
                fn adaptive_h2c_fallback_applies_socket_config() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let url = format!("http://{}/", server.addr);

                    let connector = KeepaliveCountingConnector::<TcpConnector>::new();
                    let connector_ref = connector.clone();

                    $runtime::block_on(async {
                        let client = HttpEngine::<
                            $runtime,
                            KeepaliveCountingConnector<TcpConnector>,
                            NoopObserver,
                            $mode,
                        >::builder_with_connector(connector)
                        .tcp_keepalive(Duration::from_secs(30))
                        .pool_idle_timeout(Duration::from_secs(60))
                        .build()
                        .unwrap();

                        let req = http::Request::get(&url)
                            .body(http_body_util::Empty::<bytes::Bytes>::new())
                            .unwrap();
                        let resp = client
                            .forward(valid_forward_request(req))
                            .upstream(&url)
                            .adaptive_h2c()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();
                    })
                    .unwrap();

                    let calls = connector_ref.keepalive_calls();
                    assert_eq!(
                        calls, 2,
                        "expected set_keepalive on both probe and fallback streams, got {calls} calls"
                    );
                }

                /// AdaptiveH2c fallback must report the correct remote_addr.
                #[test]
                fn adaptive_h2c_fallback_reports_correct_remote_addr() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let addr = server.addr;
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .build()
                            .unwrap();

                        let req = http::Request::get(&url)
                            .body(http_body_util::Empty::<bytes::Bytes>::new())
                            .unwrap();
                        let resp = client
                            .forward(valid_forward_request(req))
                            .upstream(&url)
                            .adaptive_h2c()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), 200);

                        let remote = resp.remote_addr();
                        assert_eq!(
                            remote,
                            Some(addr),
                            "fallback connection should report the actual server address, got {remote:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn h1_lifetime_includes_the_first_dial() {
                    let spawn_h1 = || {
                        H1Server::spawn(|_req| async {
                            Ok(Response::new(Full::new(Bytes::from_static(
                                b"hello aioduct",
                            ))))
                        })
                    };
                    let s1 = spawn_h1();
                    let s2 = spawn_h1();
                    let s3 = spawn_h1();

                    $runtime::block_on(async {
                        let run = async |server: &H1Server, cap: usize, idle: usize| {
                            let connector = SlowFirstConnector::<$runtime, TcpConnector>::new(
                                Duration::from_millis(120),
                                1,
                            );
                            let client = HttpEngine::<
                                $runtime,
                                SlowFirstConnector<$runtime, TcpConnector>,
                                NoopObserver,
                                $mode,
                            >::builder_with_connector(connector)
                            .pool_max_connections_per_key(cap)
                            .pool_max_idle_connections_per_key(idle)
                            .pool_connection_wait_timeout(Duration::from_secs(3))
                            .pool_max_lifetime(Duration::from_millis(80))
                            .build()
                            .unwrap();
                            let url = format!("http://{}/", server.addr);
                            let get = async || {
                                client
                                    .get(&url)
                                    .unwrap()
                                    .send()
                                    .await
                                    .unwrap()
                                    .text()
                                    .await
                                    .unwrap()
                            };
                            assert_eq!(get().await, "hello aioduct");
                            // Wait for the first sender's asynchronous return before attempting reuse.
                            assert!(
                                wait_until::<$runtime>(
                                    Duration::from_secs(3),
                                    Duration::from_millis(1),
                                    || client.pool_stats().in_flight_requests == 0,
                                )
                                .await,
                                "first request stayed in flight"
                            );
                            assert_eq!(get().await, "hello aioduct");
                            assert_eq!(
                                (
                                    server.counter.connections(),
                                    server.counter.requests(),
                                    client.pool_stats().max_lifetime_evictions
                                ),
                                (2, 2, 1),
                                "physical limit {cap}, idle limit {idle}"
                            );
                        };
                        join3(run(&s1, 0, 10), run(&s2, 1, 10), run(&s3, 1, 0)).await;
                    })
                    .unwrap();
                }

                /// Deferred check-in timeout: when a response body is dropped without being
                /// consumed, the background `checkin_when_ready` task should time out (using
                /// pool idle timeout) and drop the connection rather than leaking it forever.
                #[test]
                fn deferred_checkin_times_out_on_dropped_body() {
                    let accept_count = Arc::new(AtomicU32::new(0));
                    let accept_count_srv = Arc::clone(&accept_count);
                    let (_server, addr) = LoopbackThread::spawn(async move {
                        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let addr = listener.local_addr().unwrap();
                        tokio::spawn(async move {
                            loop {
                                let Ok((mut stream, _)) = listener.accept().await else {
                                    break;
                                };
                                accept_count_srv.fetch_add(1, Ordering::SeqCst);

                                tokio::spawn(async move {
                                    let mut buf = [0u8; 4096];
                                    loop {
                                        let n = match stream.read(&mut buf).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => n,
                                        };
                                        if !buf[..n].starts_with(b"GET") {
                                            break;
                                        }

                                        let headers = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: keep-alive\r\n\r\n";
                                        if stream.write_all(headers).await.is_err() {
                                            break;
                                        }
                                        let _ = stream.flush().await;
                                        if stream.write_all(b"partial").await.is_err() {
                                            break;
                                        }
                                        let _ = stream.flush().await;
                                        std::future::pending::<()>().await;
                                    }
                                });
                            }
                        });
                        addr
                    });
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_millis(60))
                            .build()
                            .unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        drop(resp);

                        assert!(
                            wait_until::<$runtime>(
                                Duration::from_secs(2),
                                Duration::from_millis(5),
                                || client.pool_stats().connections == 0,
                            )
                            .await,
                            "deferred check-in did not time out and drop the connection"
                        );

                        let resp2 = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp2.status(), 200);
                        drop(resp2);
                    })
                    .unwrap();

                    assert_eq!(
                        accept_count.load(Ordering::SeqCst),
                        2,
                        "dropping body without consumption should cause deferred check-in to \
                         time out and drop the connection, requiring a new one for the next request"
                    );
                }
            }

            #[cfg(feature = "rustls")]
            mod tls {
                use aioduct::HttpEngine;
                use aioduct::mode::$mode;
                use aioduct::observer::NoopObserver;
                use aioduct::runtime::$rt_mod::TcpConnector;
                use aioduct::runtime::$runtime;

                use super::super::super::*;

                #[test]
                fn automatic_h1_negotiation_releases_followers_to_dial_concurrently() {
                    let (respond, gate) = tokio::sync::watch::channel(false);
                    let (_server, (addr, cert, counter)) = LoopbackThread::spawn(
                        aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], move |req| {
                            let mut gate = gate.clone();
                            async move {
                                assert_eq!(req.version(), http::Version::HTTP_11);
                                gate.wait_for(|open| *open).await.unwrap();
                                Ok(Response::new(Full::new(Bytes::new())))
                            }
                        }),
                    );

                    $runtime::block_on(async {
                        let (open, gate) = tokio::sync::watch::channel(false);
                        let calls = Arc::new(AtomicU32::new(0));
                        let client = HttpEngine::<
                            $runtime,
                            GatedConnector<TcpConnector>,
                            NoopObserver,
                            $mode,
                        >::builder_with_connector(
                            GatedConnector::new(calls.clone(), gate),
                        )
                        .tls(aioduct::tls::RustlsConnector::new(
                            aioduct_test_server::tls::make_client_config(&cert),
                        ))
                        .resolve_to_addrs("localhost", &[addr])
                        .build()
                        .unwrap();

                        let futs = (0..100).map(|i| {
                            let client = client.clone();
                            async move {
                                let request = client
                                    .get(&format!("https://localhost:{}/{i}", addr.port()))
                                    .unwrap();
                                request.send().await.unwrap().bytes().await.unwrap()
                            }
                        });
                        let controller = async {
                            assert!(
                                wait_until::<$runtime>(
                                    Duration::from_secs(5),
                                    Duration::from_millis(1),
                                    || client.pool_stats().waiters == 99
                                        && calls.load(Ordering::SeqCst) == 1,
                                )
                                .await,
                                "followers did not queue behind leader"
                            );
                            assert_eq!(calls.load(Ordering::SeqCst), 1);
                            open.send(true).unwrap();
                            assert!(
                                wait_until::<$runtime>(
                                    Duration::from_secs(10),
                                    Duration::from_millis(1),
                                    || counter.requests() == 100,
                                )
                                .await,
                                "H1 followers did not reach the response barrier concurrently"
                            );
                            assert_eq!(calls.load(Ordering::SeqCst), 100);
                            assert_eq!(client.pool_stats().waiters, 0);
                            respond.send(true).unwrap();
                        };

                        race_timeout::<$runtime, _>(
                            Duration::from_secs(15),
                            join(join_all(futs), controller),
                        )
                        .await
                        .expect("H1 followers did not finish after barrier release");
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    pool_key_contract!(tokio, TokioRuntime, TokioClient, tokio_rt, SendMode);

    #[cfg(feature = "smol")]
    pool_key_contract!(smol, SmolRuntime, SmolClient, smol_rt, SendMode);

    #[cfg(feature = "compio")]
    pool_key_contract!(compio, CompioRuntime, CompioClient, compio_rt, LocalMode);
}
