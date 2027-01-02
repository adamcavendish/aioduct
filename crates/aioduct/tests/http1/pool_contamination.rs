//! Pool contamination tests: adversarial raw H1 keep-alive servers that inject
//! extra bytes after a HEAD response. These verify that aioduct's pool
//! management does not allow one response to poison the next request on the
//! same connection.

use std::net::SocketAddr;
use std::time::Duration;

use aioduct::RuntimeCompletion;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::multi_runtime::LoopbackThread;

const EXTRA_PADDING: usize = 100;
const EXTRA_BYTE: u8 = b'X';

fn spawn_head_extra_bytes_server() -> (LoopbackThread, SocketAddr) {
    LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // Connection 1: handles HEAD and injects stray body bytes.
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let Ok(n) = stream.read(&mut buf).await else {
                return;
            };
            assert!(n > 0);

            let mut response1 = b"HTTP/1.1 200 OK\r\n\
                Content-Length: 100\r\n\
                Connection: keep-alive\r\n\
                \r\n"
                .to_vec();
            response1.extend(std::iter::repeat_n(EXTRA_BYTE, EXTRA_PADDING));
            let _ = stream.write_all(&response1).await;
            drop(stream);

            // Connection 2: handles GET on a fresh connection.
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(n) = stream.read(&mut buf).await else {
                return;
            };
            if n == 0 {
                return;
            }
            let response2 = b"HTTP/1.1 200 OK\r\n\
                Content-Length: 4\r\n\
                Connection: keep-alive\r\n\
                \r\n\
                safe";
            let _ = stream.write_all(response2).await;
            let _ = stream.flush().await;
        });
        addr
    })
}

macro_rules! pool_contamination_contract {
    ($runtime_mod:ident, $runtime:ident, $client:ident) => {
        mod $runtime_mod {
            mod core {
                use super::super::super::{
                    Duration, EXTRA_PADDING, RuntimeCompletion, spawn_head_extra_bytes_server,
                };
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                /// HEAD responses have no body per HTTP semantics. A broken
                /// server injecting body bytes after HEAD must not contaminate
                /// the subsequent GET.
                #[test]
                fn head_request_extra_bytes_not_consumed_as_body() {
                    let (_thread, addr) = spawn_head_extra_bytes_server();
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .pool_max_idle_connections_per_key(1)
                            .build()
                            .unwrap();

                        let resp1 = client.head(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp1.status(), 200);

                        $runtime::sleep(Duration::from_millis(100)).await;

                        let resp2 = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(resp2.status(), 200);
                        let body2 = resp2.text().await.unwrap();
                        assert_eq!(
                            body2, "safe",
                            "second GET body must be 'safe', not the {EXTRA_PADDING} leftover \
                             'X' bytes from the HEAD response",
                        );
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    pool_contamination_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    pool_contamination_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    pool_contamination_contract!(compio, CompioRuntime, CompioClient);
}
