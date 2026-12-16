use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use aioduct::{
    AttemptEvent, Interest, NoopConnectionObservation, Observer, RequestInfo, RequestObservation,
    ResponseDisposition, ResponseExt, RetryConfig, RetryDecision, RetryOutcome, RuntimeCompletion,
};
use aioduct_test_server::h1::{H1Server, hello};
use bytes::Bytes;
use http::header::{AUTHORIZATION, COOKIE, RETRY_AFTER, SET_COOKIE, WWW_AUTHENTICATE};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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

#[derive(Clone, Default)]
struct RetryAttemptObserver {
    attempts: Arc<Mutex<Vec<u64>>>,
}

impl RetryAttemptObserver {
    fn recorded_attempts(&self) -> Vec<u64> {
        self.attempts.lock().unwrap().clone()
    }
}

impl Observer for RetryAttemptObserver {
    type Context = ();
    type Observation = Self;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
        (Interest::ATTEMPT, self.clone())
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

impl RequestObservation for RetryAttemptObserver {
    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        match event {
            AttemptEvent::ResponseDisposition {
                attempt,
                disposition: ResponseDisposition::AuthenticationReplay,
                ..
            }
            | AttemptEvent::RetryScheduled { attempt, .. } => {
                self.attempts.lock().unwrap().push(*attempt);
            }
            _ => {}
        }
    }
}

struct TruncatedDigestPeer {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl TruncatedDigestPeer {
    fn spawn() -> Self {
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();
                    tokio::spawn(async move {
                        let Ok((mut stream, _)) = listener.accept().await else {
                            return;
                        };
                        let _ = stream.set_nodelay(true);
                        let mut request = Vec::new();
                        let mut buf = [0_u8; 1024];
                        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                            let Ok(read) = stream.read(&mut buf).await else {
                                return;
                            };
                            if read == 0 {
                                break;
                            }
                            request.extend_from_slice(&buf[..read]);
                        }
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 401 Unauthorized\r\n\
                                  WWW-Authenticate: Digest realm=\"test\", nonce=\"nonce\", qop=\"auth\"\r\n\
                                  Content-Length: 4\r\n\
                                  Connection: close\r\n\r\n\
                                  x",
                            )
                            .await;
                        let _ = stream.shutdown().await;
                    });
                    let _ = stopped.await;
                });
        });
        let addr = started.recv().unwrap();
        Self {
            addr,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for TruncatedDigestPeer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn spawn_cookie_refresh_retry_server() -> (H1Server, Arc<AtomicU32>) {
    let attempts = Arc::new(AtomicU32::new(0));
    let server_attempts = attempts.clone();
    let server = H1Server::spawn(move |request| {
        let attempts = server_attempts.clone();
        async move {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                assert!(request.headers().get(COOKIE).is_none());
                Ok(Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header(SET_COOKIE, "session=fresh; Path=/")
                    .body(Full::new(Bytes::new()))
                    .unwrap())
            } else {
                assert_eq!(request.headers().get(COOKIE).unwrap(), "session=fresh");
                Ok(Response::new(Full::new(Bytes::from_static(b"ok"))))
            }
        }
    });
    (server, attempts)
}

fn spawn_header_and_body_retry_server(
    expected_method: Method,
    expected_header_name: &'static str,
    expected_header_val: &'static str,
    expected_body: &'static [u8],
) -> (H1Server, Arc<AtomicU32>) {
    let attempts = Arc::new(AtomicU32::new(0));
    let server_attempts = attempts.clone();
    let server = H1Server::spawn(move |request| {
        let attempts = server_attempts.clone();
        let expected_method = expected_method.clone();
        async move {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            assert_eq!(request.method(), &expected_method);
            assert_eq!(request.headers()[expected_header_name], expected_header_val);
            assert_eq!(
                request.into_body().collect().await.unwrap().to_bytes(),
                expected_body
            );
            Ok(Response::builder()
                .status(if attempt == 0 {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::OK
                })
                .body(Full::new(Bytes::from_static(b"ok")))
                .unwrap())
        }
    });
    (server, attempts)
}

fn spawn_static_www_authenticate_server(challenge: &'static str) -> (H1Server, Arc<AtomicU32>) {
    let attempts = Arc::new(AtomicU32::new(0));
    let server_attempts = attempts.clone();
    let server = H1Server::spawn(move |_req| {
        let attempts = server_attempts.clone();
        async move {
            attempts.fetch_add(1, Ordering::SeqCst);
            Ok(Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(WWW_AUTHENTICATE, challenge)
                .body(Full::new(Bytes::new()))
                .unwrap())
        }
    });
    (server, attempts)
}

fn spawn_digest_and_503_sequence_server() -> (H1Server, Arc<AtomicU32>, Arc<Mutex<Vec<String>>>) {
    let attempts = Arc::new(AtomicU32::new(0));
    let server_attempts = attempts.clone();
    let authorizations = Arc::new(Mutex::new(Vec::new()));
    let server_authorizations = authorizations.clone();
    let server = H1Server::spawn(move |request| {
        let attempts = server_attempts.clone();
        let authorizations = server_authorizations.clone();
        async move {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            if let Some(value) = request.headers().get(AUTHORIZATION) {
                authorizations
                    .lock()
                    .unwrap()
                    .push(value.to_str().unwrap().to_owned());
            }
            Ok(match attempt {
                0 => Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(
                        WWW_AUTHENTICATE,
                        r#"Digest realm="contract-events", nonce="contract-nonce", qop="auth""#,
                    )
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
                1 | 2 => {
                    assert!(request.headers().contains_key(AUTHORIZATION));
                    Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                }
                _ => {
                    assert!(request.headers().contains_key(AUTHORIZATION));
                    Response::new(Full::new(Bytes::from_static(b"ok")))
                }
            })
        }
    });
    (server, attempts, authorizations)
}

fn closed_loopback_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! retry_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::sync::atomic::{AtomicU32, Ordering};
                use std::sync::{Arc, Mutex};
                use std::time::{Duration, Instant};

                use aioduct::retry::is_retryable_status;
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use aioduct::{
                    CookieJar, ResolveRequest, RetryBudget, RetryConfig, RetryDecision,
                    RetryOutcome,
                };
                use http::header::{HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};
                use http::{Method, StatusCode};

                use super::super::super::{
                    H1Server, RetryAttemptObserver, RetryRecorder, RuntimeCompletion,
                    TruncatedDigestPeer, closed_loopback_addr, fast_retry, hello,
                    retry_503_classifier, spawn_cookie_refresh_retry_server,
                    spawn_digest_and_503_sequence_server, spawn_header_and_body_retry_server,
                    spawn_static_www_authenticate_server, suppress_503_classifier,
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

                #[test]
                fn digest_response_drain_failure_does_not_commit_retry_state() {
                    let peer = TruncatedDigestPeer::spawn();
                    let url = peer.url("/digest");
                    let budget = RetryBudget::new(1, 0);
                    let observer = RetryAttemptObserver::default();
                    let password = aioduct_test_support::random_password();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .digest_auth("user", &password)
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(2))
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .budget(budget.clone())
                                    .classify(|_| RetryDecision::DoNotRetry),
                            )
                            .build()
                            .unwrap();
                        let error = client.get(&url).unwrap().send().await.unwrap_err();
                        assert!(error.to_string().contains("body"), "{error}");
                    })
                    .unwrap();

                    assert_eq!(budget.available(), 1);
                    assert_eq!(observer.recorded_attempts(), vec![1]);
                }

                #[test]
                fn status_retry_refreshes_cookie_jar_headers() {
                    let (server, attempts) = spawn_cookie_refresh_retry_server();
                    let url = format!("http://{}/cookie", server.addr);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .cookie_jar(CookieJar::new())
                            .retry(
                                RetryConfig::default()
                                    .max_retries(1)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .build()
                            .unwrap();
                        let response = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(response.text().await.unwrap(), "ok");
                    })
                    .unwrap();

                    assert_eq!(attempts.load(Ordering::SeqCst), 2);
                }

                #[test]
                fn configured_retry_recovers_from_connection_error() {
                    let live = H1Server::spawn(hello);
                    let dead_addr = closed_loopback_addr();
                    let live_addr = live.addr;
                    let resolutions = Arc::new(AtomicU32::new(0));
                    let resolver_calls = resolutions.clone();
                    let observer = RetryAttemptObserver::default();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .resolver(move |_request: ResolveRequest| {
                                let attempt = resolver_calls.fetch_add(1, Ordering::SeqCst);
                                let addr = if attempt == 0 { dead_addr } else { live_addr };
                                async move { Ok(vec![addr]) }
                            })
                            .observer(observer.clone())
                            .retry(
                                RetryConfig::default()
                                    .max_retries(1)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://retry-contract.test:{}/", live_addr.port()))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();

                    assert_eq!(resolutions.load(Ordering::SeqCst), 2);
                    assert_eq!(observer.recorded_attempts(), vec![1]);
                }

                #[test]
                fn retry_preserves_default_headers_on_put_and_post_replay() {
                    let (put_server, put_attempts) = spawn_header_and_body_retry_server(
                        Method::PUT,
                        "x-finalized-request",
                        "first",
                        b"",
                    );
                    let (post_server, post_attempts) = spawn_header_and_body_retry_server(
                        Method::POST,
                        "x-finalized-request",
                        "first",
                        b"buffered payload",
                    );

                    $runtime::block_on(async {
                        let default_headers = HeaderMap::from_iter([(
                            HeaderName::from_static("x-finalized-request"),
                            HeaderValue::from_static("first"),
                        )]);

                        let put_client = Client::builder()
                            .default_headers(default_headers.clone())
                            .retry(
                                RetryConfig::default()
                                    .max_retries(1)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .build()
                            .unwrap();
                        let put_resp = put_client
                            .request(Method::PUT, &format!("http://{}/", put_server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(put_resp.status(), StatusCode::OK);

                        let post_client = Client::builder()
                            .default_headers(default_headers)
                            .retry(
                                RetryConfig::default()
                                    .max_retries(1)
                                    .initial_backoff(Duration::ZERO)
                                    .classify(|_| RetryDecision::Retry),
                            )
                            .build()
                            .unwrap();
                        let post_resp = post_client
                            .post(&format!("http://{}/", post_server.addr))
                            .unwrap()
                            .body("buffered payload")
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(post_resp.status(), StatusCode::OK);
                    })
                    .unwrap();

                    assert_eq!(put_attempts.load(Ordering::SeqCst), 2);
                    assert_eq!(post_attempts.load(Ordering::SeqCst), 2);
                }

                #[test]
                fn unsupported_digest_challenge_falls_through_to_retry_classifier() {
                    let (server, attempts) =
                        spawn_static_www_authenticate_server(r#"Basic realm="fallback""#);
                    let classified_method = Arc::new(Mutex::new(None));
                    let observed_method = classified_method.clone();
                    let password = aioduct_test_support::random_password();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .digest_auth("user", &password)
                            .retry(
                                RetryConfig::default()
                                    .max_retries(1)
                                    .initial_backoff(Duration::ZERO)
                                    .classify(move |context| {
                                        *observed_method.lock().unwrap() =
                                            Some(context.method().clone());
                                        RetryDecision::DoNotRetry
                                    }),
                            )
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                    })
                    .unwrap();

                    assert_eq!(attempts.load(Ordering::SeqCst), 1);
                    assert_eq!(*classified_method.lock().unwrap(), Some(Method::GET));
                }

                #[test]
                fn digest_retry_respects_max_retries_zero() {
                    let (server, attempts) = spawn_static_www_authenticate_server(
                        r#"Digest realm="count", nonce="nonce", qop="auth""#,
                    );
                    let password = aioduct_test_support::random_password();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .digest_auth("user", &password)
                            .retry(RetryConfig::default().max_retries(0))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                    })
                    .unwrap();

                    assert_eq!(attempts.load(Ordering::SeqCst), 1);
                }

                #[test]
                fn digest_retry_respects_retry_budget() {
                    let (server, attempts) = spawn_static_www_authenticate_server(
                        r#"Digest realm="budget", nonce="nonce", qop="auth""#,
                    );
                    let budget = RetryBudget::new(0, 0);
                    let password = aioduct_test_support::random_password();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .digest_auth("user", &password)
                            .retry(RetryConfig::default().max_retries(3).budget(budget.clone()))
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                    })
                    .unwrap();

                    assert_eq!(attempts.load(Ordering::SeqCst), 1);
                    assert_eq!(budget.available(), 0);
                }

                #[test]
                fn digest_and_configured_retries_share_attempts_and_callbacks() {
                    let (server, attempts, authorizations) = spawn_digest_and_503_sequence_server();
                    let observer = RetryAttemptObserver::default();
                    let password = aioduct_test_support::random_password();

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .digest_auth("user", &password)
                            .observer(observer.clone())
                            .retry(
                                RetryConfig::default()
                                    .max_retries(3)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .build()
                            .unwrap();
                        let response = client
                            .get(&format!("http://{}/digest-events", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                    })
                    .unwrap();

                    assert_eq!(attempts.load(Ordering::SeqCst), 4);
                    assert_eq!(observer.recorded_attempts(), vec![1, 2, 3]);
                    let authorizations = authorizations.lock().unwrap();
                    assert_eq!(authorizations.len(), 3);
                    assert!(authorizations[0].contains("nc=00000001"));
                    assert!(authorizations[1].contains("nc=00000002"));
                    assert!(authorizations[2].contains("nc=00000003"));
                    assert_ne!(authorizations[0], authorizations[1]);
                }

                #[test]
                fn public_status_predicate_matches_retry_loop_and_preserves_final_response() {
                    $runtime::block_on(async {
                        let client = Client::new();
                        let cases = [
                            (StatusCode::NOT_FOUND, 1usize, false),
                            (StatusCode::MISDIRECTED_REQUEST, 1, false),
                            (StatusCode::REQUEST_TIMEOUT, 3, true),
                            (StatusCode::TOO_EARLY, 3, true),
                            (StatusCode::TOO_MANY_REQUESTS, 3, true),
                            (StatusCode::SERVICE_UNAVAILABLE, 3, true),
                        ];

                        for (status, expected_attempts, expected_retryable) in cases {
                            let recorder = RetryRecorder::spawn(move |attempt| {
                                if attempt + 1 == expected_attempts {
                                    (status, Some("120"), b"final-body")
                                } else {
                                    (status, Some("0"), b"transient-body")
                                }
                            });

                            let response = client
                                .get(&recorder.url())
                                .unwrap()
                                .retry(
                                    RetryConfig::default()
                                        .max_retries(2)
                                        .initial_backoff(Duration::ZERO),
                                )
                                .send()
                                .await
                                .unwrap();

                            assert_eq!(response.status(), status);
                            assert_eq!(
                                is_retryable_status(response.status()),
                                expected_retryable,
                                "predicate mismatch for {status}"
                            );
                            assert_eq!(
                                recorder.attempts().len(),
                                expected_attempts,
                                "attempt count mismatch for {status}"
                            );
                            assert_eq!(
                                response
                                    .headers()
                                    .get(RETRY_AFTER)
                                    .and_then(|value| value.to_str().ok()),
                                Some("120"),
                                "Retry-After header must be preserved on final {status} response"
                            );
                            assert_eq!(response.text().await.unwrap(), "final-body");
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn public_status_predicate_is_status_only_for_non_idempotent_and_classifier_paths()
                {
                    $runtime::block_on(async {
                        let client = Client::new();

                        // Non-idempotent POST is not retried by default even when the
                        // status code itself satisfies is_retryable_status().
                        let non_idempotent = RetryRecorder::spawn(|_| {
                            (StatusCode::TOO_MANY_REQUESTS, Some("60"), b"slow down")
                        });
                        let response = client
                            .post(&non_idempotent.url())
                            .unwrap()
                            .body("payload")
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
                        assert!(is_retryable_status(response.status()));
                        assert_eq!(non_idempotent.attempts().len(), 1);
                        assert_eq!(
                            response
                                .headers()
                                .get(RETRY_AFTER)
                                .and_then(|value| value.to_str().ok()),
                            Some("60")
                        );
                        assert_eq!(response.text().await.unwrap(), "slow down");

                        // A custom classifier can inspect is_retryable_status() directly
                        // to opt a replayable POST into the default retryable status set.
                        let policy = RetryConfig::default()
                            .max_retries(2)
                            .initial_backoff(Duration::ZERO)
                            .classify(|ctx| match ctx.outcome() {
                                RetryOutcome::Status(status) if is_retryable_status(*status) => {
                                    RetryDecision::Retry
                                }
                                _ => RetryDecision::DoNotRetry,
                            });

                        let transient_post = RetryRecorder::spawn_fail_then_succeed(
                            1,
                            StatusCode::TOO_MANY_REQUESTS,
                            b"post-recovered",
                        );
                        let recovered = client
                            .post(&transient_post.url())
                            .unwrap()
                            .body("payload")
                            .retry(policy.clone())
                            .send()
                            .await
                            .unwrap();
                        transient_post
                            .assert_retried_post_attempts(
                                recovered,
                                "post-recovered",
                                b"payload",
                                2,
                            )
                            .await;

                        let permanent_post =
                            RetryRecorder::spawn_always_status(StatusCode::NOT_FOUND, b"missing");
                        let not_found = client
                            .post(&permanent_post.url())
                            .unwrap()
                            .body("payload")
                            .retry(policy)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
                        assert!(!is_retryable_status(not_found.status()));
                        assert_eq!(permanent_post.attempts().len(), 1);
                        assert_eq!(not_found.text().await.unwrap(), "missing");
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    retry_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    retry_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    retry_contract!(compio, CompioRuntime, CompioClient);
}
