//! Tests verifying graceful handling of oversized `Content-Length` with early
//! stall/close across native runtimes (RFC 9112 Section 6.3).
//!
//! Cross-runtime `Transfer-Encoding` + `Content-Length` precedence and pool
//! isolation are covered by `http1::multi_runtime`.

use std::net::SocketAddr;
use std::time::Duration;

use aioduct::RuntimeCompletion;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::multi_runtime::LoopbackThread;

fn spawn_stalling_oversized_cl_server() -> (LoopbackThread, SocketAddr) {
    LoopbackThread::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let headers = b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n";
            let _ = stream.write_all(headers).await;
            let body_bytes = vec![b'X'; 100];
            let _ = stream.write_all(&body_bytes).await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        addr
    })
}

macro_rules! te_cl_ambiguity_contract {
    ($runtime_mod:ident, $runtime:ident, $client:ident) => {
        mod $runtime_mod {
            mod core {
                use super::super::super::{
                    Duration, RuntimeCompletion, spawn_stalling_oversized_cl_server,
                };
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                /// Server declares Content-Length: 1048576 (1 MB) but sends only
                /// 100 bytes then stalls. The client MUST NOT return Ok with the
                /// truncated 100 bytes — it must produce a timeout, connect, or
                /// closed error.
                //= references/rfc/rfc9112.txt#section-6.3
                //# 6.  If a valid Content-Length header field is present without
                //#     Transfer-Encoding, its decimal value defines the expected message
                //#     body length in octets.  If the sender closes the connection or
                //#     the recipient times out before the indicated number of octets are
                //#     received, the recipient MUST consider the message to be
                //#     incomplete and close the connection.
                #[test]
                fn oversized_content_length_early_close_errors() {
                    let (_thread, addr) = spawn_stalling_oversized_cl_server();
                    let url = format!("http://{addr}/");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_millis(500))
                            .read_timeout(Duration::from_millis(150))
                            .build()
                            .unwrap();

                        let result = client
                            .get(&url)
                            .unwrap()
                            .timeout(Duration::from_millis(200))
                            .send()
                            .await;

                        match result {
                            Err(res_err) => {
                                assert!(
                                    res_err.is_timeout()
                                        || res_err.is_connect()
                                        || res_err.is_closed(),
                                    "oversized CL with early close must produce timeout, connect, \
                                     or closed error, got: {res_err:?}"
                                );
                            }
                            Ok(resp) => {
                                let body_result = resp.text().await;
                                assert!(
                                    body_result.is_err(),
                                    "oversized CL with early close must fail on body read, \
                                     must not return Ok with truncated 100 bytes"
                                );
                                let body_err = body_result.unwrap_err();
                                assert!(
                                    body_err.is_timeout()
                                        || body_err.is_connect()
                                        || body_err.is_closed(),
                                    "body read error from oversized CL early close must be \
                                     timeout, connect, or closed, got: {body_err:?}"
                                );
                            }
                        }
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    te_cl_ambiguity_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    te_cl_ambiguity_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    te_cl_ambiguity_contract!(compio, CompioRuntime, CompioClient);
}
