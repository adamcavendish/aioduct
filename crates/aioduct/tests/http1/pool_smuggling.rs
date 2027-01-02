//! Pool contamination via response smuggling tests: adversarial raw TCP servers
//! that abuse chunked transfer-encoding trailers and `Connection: close` semantics
//! to inject unsolicited responses. These verify that aioduct's pool management
//! does not allow a smuggled response to poison the next request on the same
//! connection across native runtimes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aioduct::RuntimeCompletion;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::multi_runtime::LoopbackThread;

fn spawn_chunked_trailers_smuggling_server() -> (LoopbackThread, SocketAddr) {
    LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut conn_index = 0usize;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let is_first_conn = conn_index == 0;
                conn_index += 1;

                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    if is_first_conn {
                        for req_num in 0..2 {
                            let n = match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            let _ = n;

                            if req_num == 0 {
                                let response = concat!(
                                    "HTTP/1.1 200 OK\r\n",
                                    "Transfer-Encoding: chunked\r\n",
                                    "Connection: keep-alive\r\n",
                                    "\r\n",
                                    "5\r\nhello\r\n0\r\n\r\nX-Trailer: val\r\n\r\n",
                                    "HTTP/1.1 200 OK\r\n",
                                    "Content-Length: 4\r\n",
                                    "\r\n",
                                    "SAFE",
                                );
                                let _ = stream.write_all(response.as_bytes()).await;
                            } else {
                                let response = concat!(
                                    "HTTP/1.1 200 OK\r\n",
                                    "Content-Length: 4\r\n",
                                    "Connection: keep-alive\r\n",
                                    "\r\n",
                                    "OKOK",
                                );
                                let _ = stream.write_all(response.as_bytes()).await;
                            }
                        }
                    } else {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        let response = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Length: 4\r\n",
                            "Connection: keep-alive\r\n",
                            "\r\n",
                            "OKOK",
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.flush().await;
                    }
                });
            }
        });
        addr
    })
}

fn spawn_connection_close_smuggling_server() -> (LoopbackThread, SocketAddr, Arc<AtomicUsize>) {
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
                    let mut buf = vec![0u8; 4096];
                    let n = match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    if !buf[..n].starts_with(b"GET") {
                        return;
                    }

                    let response = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Length: 5\r\n",
                        "Connection: close\r\n",
                        "\r\n",
                        "hello",
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Length: 4\r\n",
                        "\r\n",
                        "EVIL",
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        addr
    });
    (thread, addr, accept_count)
}

macro_rules! pool_smuggling_contract {
    ($runtime_mod:ident, $runtime:ident, $client:ident) => {
        mod $runtime_mod {
            mod core {
                use super::super::super::{
                    Duration, Ordering, RuntimeCompletion, spawn_chunked_trailers_smuggling_server,
                    spawn_connection_close_smuggling_server,
                };
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                /// Unsolicited pipelined response bytes following chunked
                /// trailers must not contaminate the subsequent GET.
                #[test]
                fn chunked_body_trailers_then_pipelined_response_clean() {
                    let (_thread, addr) = spawn_chunked_trailers_smuggling_server();
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .build()
                            .unwrap();

                        let resp1 = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp1.status(), 200);
                        let body1 = resp1.text().await.unwrap();
                        assert_eq!(
                            body1, "hello",
                            "first response body should be exactly 'hello' (5 bytes from the chunk)"
                        );

                        $runtime::sleep(Duration::from_millis(100)).await;

                        let result = client.get(&url).unwrap().send().await;
                        match result {
                            Ok(resp2) => {
                                assert_eq!(resp2.status(), 200);
                                let body2 = resp2.text().await.unwrap();
                                assert_eq!(
                                    body2, "OKOK",
                                    "second response must come from fresh connection ('OKOK'), \
                                     not smuggled bytes ('SAFE' = pool contamination)"
                                );
                            }
                            Err(_) => {
                                // Failing the second request is also acceptable when evicted.
                            }
                        }
                    })
                    .unwrap();
                }

                /// `Connection: close` prevents reuse so trailing smuggled
                /// response bytes are never read by the second request.
                //= references/rfc/rfc9112.txt#section-9.6
                //# A client that receives a "close" connection option MUST cease sending
                //# requests on that connection and close the connection after reading
                //# the response message containing the "close" connection option; if
                //# additional pipelined requests had been sent on the connection, the
                //# client SHOULD NOT assume that they will be processed by the server.
                #[test]
                fn connection_close_header_respected_not_reused() {
                    let (_thread, addr, accept_count) = spawn_connection_close_smuggling_server();
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .build()
                            .unwrap();

                        let resp1 = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp1.status(), 200);
                        let body1 = resp1.text().await.unwrap();
                        assert_eq!(
                            body1, "hello",
                            "first response body should be exactly 'hello' (5 bytes)"
                        );

                        $runtime::sleep(Duration::from_millis(100)).await;

                        let result = client.get(&url).unwrap().send().await;
                        match result {
                            Ok(resp2) => {
                                assert_eq!(resp2.status(), 200);
                                let body2 = resp2.text().await.unwrap();
                                assert_ne!(
                                    body2, "EVIL",
                                    "second GET must not return the smuggled 'EVIL' response \
                                     — Connection: close should have prevented reuse"
                                );
                            }
                            Err(_) => {
                                // Acceptable when the closed connection is evicted.
                            }
                        }
                    })
                    .unwrap();

                    let conns = accept_count.load(Ordering::SeqCst);
                    assert!(
                        conns >= 2,
                        "Connection: close should prevent reuse; expected >= 2 connections, got {conns}"
                    );
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    pool_smuggling_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    pool_smuggling_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    pool_smuggling_contract!(compio, CompioRuntime, CompioClient);
}
