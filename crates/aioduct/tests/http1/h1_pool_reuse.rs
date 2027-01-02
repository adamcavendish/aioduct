//! Tests for HTTP/1.1 connection pool reuse under concurrent load and
//! delayed response bodies across native runtimes.
//!
//! Bodyless `HEAD` / `204` / `304` reuse is covered by
//! `http1::multi_runtime::contract::*::core::bodyless_204_304_head_responses_reuse_http11_connection`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aioduct::RuntimeCompletion;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::multi_runtime::LoopbackThread;

fn spawn_delayed_body_server(delay: Duration) -> (LoopbackThread, SocketAddr, Arc<AtomicUsize>) {
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);
    let (thread, addr) = LoopbackThread::spawn(async move {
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
                        let headers =
                            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\n";
                        if stream.write_all(headers).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                        tokio::time::sleep(delay).await;
                        if stream.write_all(b"done").await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                });
            }
        });
        addr
    });
    (thread, addr, accept_count)
}

fn spawn_options_keepalive_server() -> (LoopbackThread, SocketAddr, Arc<AtomicUsize>) {
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);
    let (thread, addr) = LoopbackThread::spawn(async move {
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
                        if !buf[..n].starts_with(b"OPTIONS") {
                            break;
                        }
                        let headers = b"HTTP/1.1 200 OK\r\n\
                            Allow: GET, HEAD, OPTIONS\r\n\
                            Content-Length: 0\r\n\
                            Connection: keep-alive\r\n\r\n";
                        if stream.write_all(headers).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                });
            }
        });
        addr
    });
    (thread, addr, accept_count)
}

macro_rules! h1_pool_reuse_contract {
    ($runtime_mod:ident, $runtime:ident, $client:ident) => {
        mod $runtime_mod {
            mod core {
                use super::super::super::{
                    Duration, Ordering, RuntimeCompletion, spawn_delayed_body_server,
                    spawn_options_keepalive_server,
                };
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                /// Two back-to-back requests with delayed response bodies must
                /// settle back into the pool via deferred check-in instead of
                /// churning connections on every iteration.
                #[test]
                fn h1_delayed_body_causes_connection_churn() {
                    let (_thread, addr, accept_count) =
                        spawn_delayed_body_server(Duration::from_millis(20));
                    let url = format!("http://{addr}/");
                    let iterations = 6;

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(10)
                            .build()
                            .unwrap();

                        for _ in 0..iterations {
                            let resp1 = client.get(&url).unwrap().send().await.unwrap();
                            let resp2 = client.get(&url).unwrap().send().await.unwrap();
                            assert_eq!(resp1.status(), 200);
                            assert_eq!(resp2.status(), 200);
                            let _ = resp1.bytes().await.unwrap();
                            let _ = resp2.bytes().await.unwrap();
                            for _ in 0..50 {
                                if client.pool_stats().reusable_connections >= 2 {
                                    break;
                                }
                                $runtime::sleep(Duration::from_millis(2)).await;
                            }
                        }
                    })
                    .unwrap();

                    let connections = accept_count.load(Ordering::SeqCst);
                    assert!(
                        connections <= 4,
                        "expected at most 4 TCP connections for {iterations} iterations of 2 \
                         back-to-back requests with delayed bodies, but server accepted \
                         {connections} — connections are being destroyed by checkout instead of \
                         being reused"
                    );
                }

                /// Concurrent waves with delayed response bodies must reuse
                /// settled connections across waves.
                #[test]
                fn h1_concurrent_waves_with_delayed_body() {
                    let (_thread, addr, accept_count) =
                        spawn_delayed_body_server(Duration::from_millis(15));
                    let url = format!("http://{addr}/");
                    let concurrency = 4usize;
                    let waves = 4usize;

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(10)
                            .build()
                            .unwrap();

                        for _ in 0..waves {
                            let futs = (0..concurrency).map(|_| {
                                let client = client.clone();
                                let url = url.clone();
                                async move {
                                    let resp = client.get(&url).unwrap().send().await.unwrap();
                                    assert_eq!(resp.status(), 200);
                                    let _ = resp.bytes().await.unwrap();
                                }
                            });
                            futures_util::future::join_all(futs).await;
                            for _ in 0..50 {
                                if client.pool_stats().reusable_connections >= concurrency {
                                    break;
                                }
                                $runtime::sleep(Duration::from_millis(2)).await;
                            }
                        }
                    })
                    .unwrap();

                    let connections = accept_count.load(Ordering::SeqCst);
                    assert!(
                        connections <= concurrency + 2,
                        "expected at most {} connections (concurrency + margin) for {waves} waves, \
                         but server accepted {connections} — connections are not being reused \
                         across waves",
                        concurrency + 2
                    );
                }

                /// Sequential OPTIONS responses reuse a single HTTP/1.1 connection.
                #[test]
                fn h1_options_reuses_connection() {
                    let (_thread, addr, accept_count) = spawn_options_keepalive_server();
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        for _ in 0..5 {
                            let resp = client
                                .request(http::Method::OPTIONS, &url)
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(resp.status(), 200);
                        }

                        $runtime::sleep(Duration::from_millis(50)).await;
                    })
                    .unwrap();

                    let connections = accept_count.load(Ordering::SeqCst);
                    assert_eq!(
                        connections, 1,
                        "sequential OPTIONS responses should reuse a single connection, \
                         but server accepted {connections}"
                    );
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    h1_pool_reuse_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    h1_pool_reuse_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    h1_pool_reuse_contract!(compio, CompioRuntime, CompioClient);
}
