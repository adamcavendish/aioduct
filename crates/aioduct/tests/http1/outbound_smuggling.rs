use std::convert::Infallible;

use aioduct::RuntimeCompletion;
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;

macro_rules! outbound_smuggling_contract {
    ($runtime_mod:ident, $runtime:ident, $client:ident) => {
        mod $runtime_mod {
            mod core {
                use super::super::super::{
                    Bytes, Full, H1Server, Infallible, Response, RuntimeCompletion,
                };
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                /// Oversized header value (~100KB) via `header_str` must either
                /// be rejected at build time or delivered intact without silent
                /// truncation.
                #[test]
                fn oversized_header_value_rejected() {
                    let large_value = "X".repeat(100 * 1024);
                    let large_value_srv = large_value.clone();
                    let server = H1Server::spawn(move |req| {
                        let large_value = large_value_srv.clone();
                        async move {
                            let received = req
                                .headers()
                                .get("x-large-header")
                                .map(|v| v.as_bytes().to_vec());

                            match received {
                                Some(received_bytes) => {
                                    let received_len = received_bytes.len();
                                    let matches = received_bytes == large_value.as_bytes();
                                    let body =
                                        format!("received=true len={received_len} matches={matches}");
                                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                                }
                                None => Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                    "received=false",
                                )))),
                            }
                        }
                    });
                    let url = format!("http://{}/", server.addr);

                    $runtime::block_on(async {
                        let client = Client::new();
                        let result = client
                            .get(&url)
                            .unwrap()
                            .header_str("x-large-header", &large_value);

                        match result {
                            Ok(builder) => {
                                let resp = builder.send().await.unwrap();
                                let body = resp.text().await.unwrap();
                                assert!(
                                    body.contains("received=true") && body.contains("matches=true"),
                                    "oversized header was silently dropped or truncated.\n\
                                     response body: {body}\n\
                                     expected header len: {}",
                                    large_value.len(),
                                );
                            }
                            Err(e) => {
                                let err_str = format!("{e:?}");
                                assert!(
                                    err_str.contains("Http")
                                        || err_str.contains("header")
                                        || err_str.contains("InvalidHeader")
                                        || err_str.contains("invalid"),
                                    "oversized header was rejected but with unexpected error: {err_str}"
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
    outbound_smuggling_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    outbound_smuggling_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    outbound_smuggling_contract!(compio, CompioRuntime, CompioClient);
}
