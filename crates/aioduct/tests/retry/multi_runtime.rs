use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::{ResponseExt, RetryConfig, RetryDecision, RetryOutcome, RuntimeCompletion};
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http::header::RETRY_AFTER;
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full};

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedAttempt {
    method: Method,
    body: Bytes,
}

struct RetryRecorder {
    server: H1Server,
    attempts: Arc<Mutex<Vec<RecordedAttempt>>>,
}

impl RetryRecorder {
    fn spawn(
        responder: impl Fn(usize) -> (StatusCode, Option<&'static str>, &'static [u8])
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let recorded = attempts.clone();
        let responder = Arc::new(responder);
        let server = H1Server::spawn(move |req| {
            let recorded = recorded.clone();
            let responder = responder.clone();
            async move {
                let (parts, body) = req.into_parts();
                let bytes = body.collect().await.unwrap().to_bytes();
                let attempt_index = {
                    let mut guard = recorded.lock().unwrap();
                    let index = guard.len();
                    guard.push(RecordedAttempt {
                        method: parts.method,
                        body: bytes,
                    });
                    index
                };
                let (status, retry_after, resp_body) = responder(attempt_index);
                let mut builder = Response::builder().status(status);
                if let Some(value) = retry_after {
                    builder = builder.header(RETRY_AFTER, value);
                }
                Ok(builder
                    .body(Full::new(Bytes::from_static(resp_body)))
                    .unwrap())
            }
        });
        Self { server, attempts }
    }

    fn spawn_fail_then_succeed(
        failures: usize,
        status: StatusCode,
        ok_body: &'static [u8],
    ) -> Self {
        Self::spawn(move |attempt| {
            if attempt < failures {
                (status, None, b"transient failure")
            } else {
                (StatusCode::OK, None, ok_body)
            }
        })
    }

    fn spawn_always_status(status: StatusCode, body: &'static [u8]) -> Self {
        Self::spawn(move |_| (status, None, body))
    }

    fn spawn_retry_after_then_ok(retry_after: &'static str, ok_body: &'static [u8]) -> Self {
        Self::spawn(move |attempt| {
            if attempt == 0 {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Some(retry_after),
                    b"rate limited",
                )
            } else {
                (StatusCode::OK, None, ok_body)
            }
        })
    }

    fn url(&self) -> String {
        format!("http://{}/", self.server.addr)
    }

    fn attempts(&self) -> Vec<RecordedAttempt> {
        self.attempts.lock().unwrap().clone()
    }

    async fn assert_ok_after_get_attempts(
        &self,
        response: impl ResponseExt,
        expected_body: &str,
        count: usize,
    ) {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), expected_body);
        assert_eq!(
            self.attempts(),
            vec![
                RecordedAttempt {
                    method: Method::GET,
                    body: Bytes::new(),
                };
                count
            ]
        );
    }

    fn assert_single_post_attempt(&self, status: StatusCode, expected_body: &'static [u8]) {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            self.attempts(),
            vec![RecordedAttempt {
                method: Method::POST,
                body: Bytes::from_static(expected_body),
            }]
        );
    }

    async fn assert_retried_post_attempts(
        &self,
        response: impl ResponseExt,
        expected_resp_body: &str,
        expected_req_body: &'static [u8],
        count: usize,
    ) {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), expected_resp_body);
        assert_eq!(
            self.attempts(),
            vec![
                RecordedAttempt {
                    method: Method::POST,
                    body: Bytes::from_static(expected_req_body),
                };
                count
            ]
        );
    }
}

fn fast_retry(max_retries: u32) -> RetryConfig {
    RetryConfig::default()
        .max_retries(max_retries)
        .initial_backoff(Duration::from_millis(10))
}

fn retry_503_classifier() -> RetryConfig {
    fast_retry(2).classify(|ctx| match ctx.outcome() {
        RetryOutcome::Status(StatusCode::SERVICE_UNAVAILABLE) => RetryDecision::Retry,
        _ => RetryDecision::UseDefault,
    })
}

fn suppress_503_classifier() -> RetryConfig {
    fast_retry(3).classify(|ctx| match ctx.outcome() {
        RetryOutcome::Status(StatusCode::SERVICE_UNAVAILABLE) => RetryDecision::DoNotRetry,
        _ => RetryDecision::UseDefault,
    })
}

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_retry_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::time::{Duration, Instant};

                use aioduct::RetryConfig;
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use http::StatusCode;

                use super::super::super::{
                    RetryRecorder, RuntimeCompletion, fast_retry, retry_503_classifier,
                    suppress_503_classifier,
                };

                #[test]
                fn retries_idempotent_get_on_transient_503_and_succeeds() {
                    $runtime::block_on(async {
                        let recorder = RetryRecorder::spawn_fail_then_succeed(
                            2,
                            StatusCode::SERVICE_UNAVAILABLE,
                            b"recovered",
                        );
                        let response = Client::new()
                            .get(&recorder.url())
                            .unwrap()
                            .retry(fast_retry(3))
                            .send()
                            .await
                            .unwrap();
                        recorder
                            .assert_ok_after_get_attempts(response, "recovered", 3)
                            .await;
                    })
                    .unwrap();
                }

                #[test]
                fn does_not_retry_non_idempotent_post_by_default() {
                    $runtime::block_on(async {
                        let recorder = RetryRecorder::spawn_always_status(
                            StatusCode::SERVICE_UNAVAILABLE,
                            b"unavailable",
                        );
                        let response = Client::new()
                            .post(&recorder.url())
                            .unwrap()
                            .body("payload")
                            .retry(fast_retry(2))
                            .send()
                            .await
                            .unwrap();
                        recorder.assert_single_post_attempt(response.status(), b"payload");
                    })
                    .unwrap();
                }

                #[test]
                fn respects_max_retries_cap() {
                    $runtime::block_on(async {
                        let recorder = RetryRecorder::spawn_always_status(
                            StatusCode::SERVICE_UNAVAILABLE,
                            b"unavailable",
                        );
                        let response = Client::new()
                            .get(&recorder.url())
                            .unwrap()
                            .retry(fast_retry(2))
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                        assert_eq!(recorder.attempts().len(), 3);
                    })
                    .unwrap();
                }

                #[test]
                fn honors_retry_after_header_over_backoff() {
                    $runtime::block_on(async {
                        let recorder = RetryRecorder::spawn_retry_after_then_ok("0", b"after-zero");
                        let started = Instant::now();
                        let response = Client::new()
                            .get(&recorder.url())
                            .unwrap()
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::from_secs(30))
                                    .max_backoff(Duration::from_secs(30)),
                            )
                            .send()
                            .await
                            .unwrap();
                        assert!(
                            started.elapsed() < Duration::from_secs(2),
                            "Retry-After: 0 should override 30s initial_backoff"
                        );
                        recorder
                            .assert_ok_after_get_attempts(response, "after-zero", 2)
                            .await;
                    })
                    .unwrap();
                }

                #[test]
                fn custom_classifier_retries_non_idempotent_post_with_buffered_body() {
                    $runtime::block_on(async {
                        let recorder = RetryRecorder::spawn_fail_then_succeed(
                            1,
                            StatusCode::SERVICE_UNAVAILABLE,
                            b"post-ok",
                        );
                        let response = Client::new()
                            .post(&recorder.url())
                            .unwrap()
                            .body("replay-me")
                            .retry(retry_503_classifier())
                            .send()
                            .await
                            .unwrap();
                        recorder
                            .assert_retried_post_attempts(response, "post-ok", b"replay-me", 2)
                            .await;
                    })
                    .unwrap();
                }

                #[test]
                fn custom_classifier_suppresses_default_retry() {
                    $runtime::block_on(async {
                        let recorder = RetryRecorder::spawn_always_status(
                            StatusCode::SERVICE_UNAVAILABLE,
                            b"unavailable",
                        );
                        let response = Client::new()
                            .get(&recorder.url())
                            .unwrap()
                            .retry(suppress_503_classifier())
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                        assert_eq!(recorder.attempts().len(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn client_default_retry_recovers_transient_503() {
                    $runtime::block_on(async {
                        let recorder = RetryRecorder::spawn_fail_then_succeed(
                            1,
                            StatusCode::SERVICE_UNAVAILABLE,
                            b"client-default",
                        );
                        let client = Client::builder().retry(fast_retry(2)).build().unwrap();
                        let response = client.get(&recorder.url()).unwrap().send().await.unwrap();
                        recorder
                            .assert_ok_after_get_attempts(response, "client-default", 2)
                            .await;
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    send_retry_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    send_retry_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use std::time::{Duration, Instant};

            use aioduct::CompioClient as Client;
            use aioduct::RetryConfig;
            use aioduct::runtime::CompioRuntime;
            use http::StatusCode;

            use super::super::super::{
                RetryRecorder, RuntimeCompletion, fast_retry, retry_503_classifier,
                suppress_503_classifier,
            };

            #[test]
            fn retries_idempotent_get_on_transient_503_and_succeeds() {
                CompioRuntime::block_on(async {
                    let recorder = RetryRecorder::spawn_fail_then_succeed(
                        2,
                        StatusCode::SERVICE_UNAVAILABLE,
                        b"recovered",
                    );
                    let response = Client::new()
                        .get_local(&recorder.url())
                        .unwrap()
                        .retry(fast_retry(3))
                        .send()
                        .await
                        .unwrap();
                    recorder
                        .assert_ok_after_get_attempts(response, "recovered", 3)
                        .await;
                })
                .unwrap();
            }

            #[test]
            fn does_not_retry_non_idempotent_post_by_default() {
                CompioRuntime::block_on(async {
                    let recorder = RetryRecorder::spawn_always_status(
                        StatusCode::SERVICE_UNAVAILABLE,
                        b"unavailable",
                    );
                    let response = Client::new()
                        .post_local(&recorder.url())
                        .unwrap()
                        .body("payload")
                        .retry(fast_retry(2))
                        .send()
                        .await
                        .unwrap();
                    recorder.assert_single_post_attempt(response.status(), b"payload");
                })
                .unwrap();
            }

            #[test]
            fn respects_max_retries_cap() {
                CompioRuntime::block_on(async {
                    let recorder = RetryRecorder::spawn_always_status(
                        StatusCode::SERVICE_UNAVAILABLE,
                        b"unavailable",
                    );
                    let response = Client::new()
                        .get_local(&recorder.url())
                        .unwrap()
                        .retry(fast_retry(2))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                    assert_eq!(recorder.attempts().len(), 3);
                })
                .unwrap();
            }

            #[test]
            fn honors_retry_after_header_over_backoff() {
                CompioRuntime::block_on(async {
                    let recorder = RetryRecorder::spawn_retry_after_then_ok("0", b"after-zero");
                    let started = Instant::now();
                    let response = Client::new()
                        .get_local(&recorder.url())
                        .unwrap()
                        .retry(
                            RetryConfig::default()
                                .max_retries(2)
                                .initial_backoff(Duration::from_secs(30))
                                .max_backoff(Duration::from_secs(30)),
                        )
                        .send()
                        .await
                        .unwrap();
                    assert!(
                        started.elapsed() < Duration::from_secs(2),
                        "Retry-After: 0 should override 30s initial_backoff"
                    );
                    recorder
                        .assert_ok_after_get_attempts(response, "after-zero", 2)
                        .await;
                })
                .unwrap();
            }

            #[test]
            fn custom_classifier_retries_non_idempotent_post_with_buffered_body() {
                CompioRuntime::block_on(async {
                    let recorder = RetryRecorder::spawn_fail_then_succeed(
                        1,
                        StatusCode::SERVICE_UNAVAILABLE,
                        b"post-ok",
                    );
                    let response = Client::new()
                        .post_local(&recorder.url())
                        .unwrap()
                        .body("replay-me")
                        .retry(retry_503_classifier())
                        .send()
                        .await
                        .unwrap();
                    recorder
                        .assert_retried_post_attempts(response, "post-ok", b"replay-me", 2)
                        .await;
                })
                .unwrap();
            }

            #[test]
            fn custom_classifier_suppresses_default_retry() {
                CompioRuntime::block_on(async {
                    let recorder = RetryRecorder::spawn_always_status(
                        StatusCode::SERVICE_UNAVAILABLE,
                        b"unavailable",
                    );
                    let response = Client::new()
                        .get_local(&recorder.url())
                        .unwrap()
                        .retry(suppress_503_classifier())
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                    assert_eq!(recorder.attempts().len(), 1);
                })
                .unwrap();
            }

            #[test]
            fn client_default_retry_recovers_transient_503() {
                CompioRuntime::block_on(async {
                    let recorder = RetryRecorder::spawn_fail_then_succeed(
                        1,
                        StatusCode::SERVICE_UNAVAILABLE,
                        b"client-default",
                    );
                    let client = Client::builder()
                        .retry(fast_retry(2))
                        .build_local()
                        .unwrap();
                    let response = client
                        .get_local(&recorder.url())
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    recorder
                        .assert_ok_after_get_attempts(response, "client-default", 2)
                        .await;
                })
                .unwrap();
            }
        }
    }
}
