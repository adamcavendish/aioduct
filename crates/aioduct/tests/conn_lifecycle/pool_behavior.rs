use std::convert::Infallible;
use std::time::Duration;

use aioduct::RuntimeCompletion;
use aioduct_test_server::h1::H1Server;
use aioduct_test_support::LoopbackThread;
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

macro_rules! pool_behavior_contract {
    ($mod_name:ident, $runtime:ident, $client:ident) => {
        mod $mod_name {
            mod core {
                use aioduct::$client as Client;
                use aioduct::runtime::$runtime;

                use super::super::super::*;

                #[test]
                fn h1_large_body_then_reuse() {
                    let body_size = 1024 * 1024;
                    let (_server, (addr, counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h1::h1_large_body_server(
                            body_size,
                        ));
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let body = resp.bytes().await.unwrap();
                        assert_eq!(body.len(), body_size);

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.bytes().await.unwrap();
                    })
                    .unwrap();

                    assert_eq!(
                        counter.connections(),
                        1,
                        "should reuse after large body fully consumed"
                    );
                }

                #[test]
                fn h2_large_body_then_reuse() {
                    let body_size = 1024 * 1024;
                    let (_server, (addr, counter)) = LoopbackThread::spawn(
                        aioduct_test_server::h2::h2_server_with(move |_req| {
                            let body = vec![b'x'; body_size];
                            async move {
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                            }
                        }),
                    );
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
                        let body = resp.bytes().await.unwrap();
                        assert_eq!(body.len(), body_size);

                        let resp = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.bytes().await.unwrap();
                    })
                    .unwrap();

                    assert_eq!(
                        counter.connections(),
                        1,
                        "H2 should reuse after large body consumed"
                    );
                }

                #[test]
                fn idle_timeout_evicts_connection() {
                    let server = H1Server::spawn(|_req| async {
                        Ok(Response::new(Full::new(Bytes::from_static(
                            b"hello aioduct",
                        ))))
                    });
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_millis(100))
                            .build()
                            .unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();

                        $runtime::sleep(Duration::from_millis(200)).await;

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();
                    })
                    .unwrap();

                    assert_eq!(
                        server.counter.connections(),
                        2,
                        "idle timeout should evict connection, requiring new one"
                    );
                }

                #[test]
                fn h1_slow_chunked_body_no_pool_corruption() {
                    let (_server, (addr, _counter)) = LoopbackThread::spawn(
                        aioduct_test_server::h1::h1_slow_body_server(100, Duration::from_millis(20)),
                    );
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(10))
                            .build()
                            .unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let body = resp.bytes().await.unwrap();
                        assert_eq!(body.len(), 1000);

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let body2 = resp.bytes().await.unwrap();
                        assert_eq!(body2.len(), 1000);
                    })
                    .unwrap();
                }

                #[test]
                fn h1_upgrade_101_not_pooled() {
                    let (_server, addr) = LoopbackThread::spawn(async {
                        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let addr = listener.local_addr().unwrap();
                        tokio::spawn(async move {
                            let Ok((mut stream, _)) = listener.accept().await else {
                                return;
                            };
                            let mut buf = Vec::with_capacity(512);
                            let mut chunk = [0_u8; 512];
                            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                match stream.read(&mut chunk).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                }
                            }
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                                )
                                .await;
                            let _ = stream.flush().await;
                            std::future::pending::<()>().await;
                        });
                        addr
                    });

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&format!("http://{addr}/ws"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
                        drop(resp);
                        assert_eq!(
                            client.pool_stats().reusable_connections,
                            0,
                            "101 Switching Protocols connection must not be returned to the idle pool"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn h1_post_body_consumed_then_reuse() {
                    let (_server, (addr, counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h1::h1_echo_server());
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .build()
                            .unwrap();

                        let resp = client
                            .post(&url)
                            .unwrap()
                            .body("hello")
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), 200);
                        let body = resp.text().await.unwrap();
                        assert!(body.contains("hello"));

                        let resp = client
                            .post(&url)
                            .unwrap()
                            .body("world")
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), 200);
                        let body = resp.text().await.unwrap();
                        assert!(body.contains("world"));
                    })
                    .unwrap();

                    assert_eq!(
                        counter.connections(),
                        1,
                        "POST with body should still reuse connection"
                    );
                }

                #[test]
                fn h1_mixed_methods_reuse_connection() {
                    let (_server, (addr, counter)) =
                        LoopbackThread::spawn(aioduct_test_server::h1::h1_echo_server());
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .build()
                            .unwrap();

                        let resp = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();

                        let resp = client
                            .post(&url)
                            .unwrap()
                            .body("data")
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();

                        let resp = client.put(&url).unwrap().body("data").send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();

                        let resp = client.delete(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp.status(), 200);
                        let _ = resp.text().await.unwrap();
                    })
                    .unwrap();

                    assert_eq!(
                        counter.connections(),
                        1,
                        "mixed methods should reuse same connection"
                    );
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    pool_behavior_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    pool_behavior_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    pool_behavior_contract!(compio, CompioRuntime, CompioClient);
}
