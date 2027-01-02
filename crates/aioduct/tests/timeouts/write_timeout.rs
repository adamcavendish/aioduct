use std::convert::Infallible;

use aioduct_test_server::h1::H1Server;
use http_body_util::{BodyExt, Full};
use hyper::Response;

fn spawn_echo_body_server() -> H1Server {
    H1Server::spawn(|request| async move {
        let bytes = request.into_body().collect().await.unwrap().to_bytes();
        Ok::<_, Infallible>(Response::new(Full::new(bytes)))
    })
}

macro_rules! write_timeout_contract {
    ($name:ident, $runtime:ty, $client:ident) => {
        pub mod $name {
            pub mod core {
                use std::time::Duration;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct_test_support::LoopbackThread;
                use bytes::Bytes;
                use http_body_util::{Full, StreamBody};
                use hyper::Response;
                use hyper::body::Frame;

                use super::super::super::spawn_echo_body_server;

                /// Write timeout does not fire when the server consumes the body quickly.
                #[test]
                fn write_timeout_not_triggered_when_server_consumes_quickly() {
                    let server = spawn_echo_body_server();
                    let addr = server.addr;
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let payload = Bytes::from(vec![7; 256 * 1024]);
                        let resp = client
                            .post(&format!("http://{addr}/"))
                            .unwrap()
                            .body(payload.clone())
                            .write_timeout(Duration::from_secs(1))
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), http::StatusCode::OK);
                        assert_eq!(resp.bytes().await.unwrap(), payload);
                    })
                    .unwrap();
                }

                /// Per-request write_timeout overrides the client's default.
                #[test]
                fn write_timeout_per_request_overrides_client_default() {
                    let server = spawn_echo_body_server();
                    let addr = server.addr;
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .write_timeout(Duration::from_millis(15))
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        // Every gap exceeds the client default. Total upload time exceeds even
                        // the override, so a single timer for the entire upload would also fail.
                        let chunks = futures_util::stream::unfold(0, |index| async move {
                            if index == 5 {
                                return None;
                            }
                            <$runtime as RuntimeCompletion>::sleep(Duration::from_millis(35)).await;
                            Some((
                                Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(
                                    b"x",
                                ))),
                                index + 1,
                            ))
                        });
                        let resp = client
                            .post(&format!("http://{addr}/"))
                            .unwrap()
                            .body_stream(aioduct::body::StreamingBody::new(StreamBody::new(chunks)))
                            .write_timeout(Duration::from_millis(140))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.text().await.unwrap(), "xxxxx");
                    })
                    .unwrap();
                }

                #[test]
                fn write_timeout_not_retried_on_replayable_pooled_put() {
                    let (_server, (addr, counter)) = LoopbackThread::spawn(
                        aioduct_test_server::h2::h2_server_with(|request| async move {
                            if request.method() == http::Method::GET {
                                return Ok(Response::new(Full::new(Bytes::from_static(b"ready"))));
                            }
                            let _hold = request;
                            std::future::pending().await
                        }),
                    );
                    <$runtime as RuntimeCompletion>::block_on(async {
                        let url = format!("http://{addr}/");
                        let client = Client::builder()
                            .write_timeout(Duration::from_millis(100))
                            .timeout(Duration::from_secs(1))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.text().await.unwrap(), "ready");

                        // The peer can keep accepting requests. Both method and body permit
                        // replay, so the write timeout itself must prevent a second attempt.
                        let error = client
                            .put(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .body(vec![7; 4 * 1024 * 1024])
                            .retry(
                                aioduct::RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::from_millis(1)),
                            )
                            .send()
                            .await
                            .unwrap_err();
                        assert!(error.is_write_timeout(), "{error:?}");
                        assert_eq!(counter.requests(), 2);
                        assert_eq!(counter.connections(), 1);
                    })
                    .unwrap();
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    write_timeout_contract!(tokio, aioduct::runtime::TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    write_timeout_contract!(smol, aioduct::runtime::SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    write_timeout_contract!(compio, aioduct::runtime::CompioRuntime, CompioClient);
}
