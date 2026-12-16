use std::convert::Infallible;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

use aioduct_test_server::h1::{h1_server, h1_server_with};
use aioduct_test_support::random_password;

#[derive(Clone, Default)]
struct DigestRetryObserver {
    dispositions: Arc<Mutex<Vec<u64>>>,
    scheduled: Arc<Mutex<Vec<u64>>>,
}

impl aioduct::Observer for DigestRetryObserver {
    type Context = ();
    type Observation = Self;
    type ConnectionObservation = aioduct::NoopConnectionObservation;
    fn begin(&self, _: aioduct::RequestInfo<'_>, _: Option<()>) -> (aioduct::Interest, Self) {
        (aioduct::Interest::ATTEMPT, self.clone())
    }

    fn begin_connection(&self) -> (aioduct::Interest, Self::ConnectionObservation) {
        (aioduct::Interest::EMPTY, aioduct::NoopConnectionObservation)
    }
}

impl aioduct::RequestObservation for DigestRetryObserver {
    fn on_attempt(&self, event: &aioduct::AttemptEvent<'_>) {
        match event {
            aioduct::AttemptEvent::ResponseDisposition {
                attempt,
                disposition: aioduct::ResponseDisposition::AuthenticationReplay,
                ..
            } => {
                self.dispositions.lock().unwrap().push(*attempt);
            }
            aioduct::AttemptEvent::RetryScheduled { attempt, .. } => {
                self.scheduled.lock().unwrap().push(*attempt);
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn test_bearer_auth() {
    let (addr, _counter) = h1_server_with(|req| async move {
        let auth = req
            .headers()
            .get("authorization")
            .map(|v| v.to_str().unwrap_or("").to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(auth))))
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .bearer_auth("my-secret-token")
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();
    assert_eq!(body, "Bearer my-secret-token");
}
#[tokio::test]
async fn digest_response_drain_failure_does_not_commit_retry_state() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        stream
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\n\
                  WWW-Authenticate: Digest realm=\"test\", nonce=\"nonce\", qop=\"auth\"\r\n\
                  Content-Length: 4\r\n\
                  Connection: close\r\n\r\n\
                  x",
            )
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });

    let budget = aioduct::RetryBudget::new(1, 0);
    let observer = DigestRetryObserver::default();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("user", "password")
        .observer(observer.clone())
        .retry(
            aioduct::RetryConfig::default()
                .max_retries(2)
                .budget(budget.clone())
                .classify(|_| aioduct::RetryDecision::DoNotRetry),
        )
        .build()
        .unwrap();
    let error = tokio::time::timeout(
        Duration::from_secs(2),
        client.get(&format!("http://{addr}/digest")).unwrap().send(),
    )
    .await
    .expect("Digest response drain stalled")
    .unwrap_err();

    assert!(error.to_string().contains("body"), "{error}");
    assert_eq!(budget.available(), 1);
    assert_eq!(*observer.dispositions.lock().unwrap(), vec![1]);
    assert!(observer.scheduled.lock().unwrap().is_empty());
    server.await.unwrap();
}
#[tokio::test]
async fn test_digest_auth_post_replays_buffered_body() {
    use http_body_util::BodyExt;

    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            let method = req.method().clone();
            let auth = req
                .headers()
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_else(|| "none".to_owned());
            let body = req.into_body().collect().await.unwrap().to_bytes();

            if n == 0 {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(401)
                        .header(
                            "www-authenticate",
                            r#"Digest realm="post@example.com", nonce="abcdef123456", qop="auth""#,
                        )
                        .body(Full::new(Bytes::from("unauthorized")))
                        .unwrap(),
                )
            } else {
                let body = format!(
                    "method={method}\nauth={auth}\nbody={}",
                    String::from_utf8_lossy(&body)
                );
                Ok(Response::new(Full::new(Bytes::from(body))))
            }
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("testuser", "testpass")
        .build()
        .unwrap();

    let resp = client
        .post(&format!("http://{addr}/submit"))
        .unwrap()
        .body("payload=aioduct")
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();
    assert!(
        body.contains("method=POST"),
        "POST method must be replayed: {body}"
    );
    assert!(
        body.contains("auth=Digest "),
        "digest retry must include Authorization: {body}"
    );
    assert!(
        body.contains("body=payload=aioduct"),
        "digest retry must replay the original buffered request body: {body}"
    );
    assert_eq!(attempt.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn digest_auth_does_not_retry_a_one_shot_body_as_empty() {
    use http_body_util::BodyExt;

    let attempts = Arc::new(AtomicU32::new(0));
    let attempts_for_server = attempts.clone();
    let (addr, _counter) = h1_server_with(move |req| {
        let attempts = attempts_for_server.clone();
        async move {
            attempts.fetch_add(1, Ordering::SeqCst);
            let body = req.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, Bytes::from_static(b"one-shot digest body"));
            Ok::<_, Infallible>(
                Response::builder()
                    .status(401)
                    .header(
                        "www-authenticate",
                        r#"Digest realm="stream@example.com", nonce="streamnonce", qop="auth""#,
                    )
                    .body(Full::new(Bytes::from_static(b"unauthorized")))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("testuser", "testpass")
        .build()
        .unwrap();
    let body: aioduct::body::StreamingBody = Full::new(Bytes::from_static(b"one-shot digest body"))
        .map_err(|never| match never {})
        .boxed_unsync();
    let response = client
        .post(&format!("http://{addr}/upload"))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn test_digest_auth_no_challenge() {
    let (addr, _counter) = h1_server().await;

    let password = random_password();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("user", &password)
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
}

// ── Bug-Finding Tests ─────────────────────────────────────────────────

// BUG: digest_auth.rs:53-55 always uses md5_hex regardless of the algorithm parameter.
// When the server requests algorithm=SHA-256, the client still computes MD5 hashes,
// causing authentication to fail.
#[tokio::test]
async fn digest_auth_sha256_should_not_use_md5() {
    use std::time::Duration;

    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // Challenge with SHA-256 algorithm
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(401)
                        .header(
                            "www-authenticate",
                            r#"Digest realm="sha256@example.com", nonce="sha256nonce123", qop="auth", algorithm=SHA-256"#,
                        )
                        .body(Full::new(Bytes::from("unauthorized")))
                        .unwrap(),
                )
            } else {
                let auth = req
                    .headers()
                    .get("authorization")
                    .map(|v| v.to_str().unwrap().to_owned())
                    .unwrap_or_default();

                // Check if the response hash length indicates SHA-256 (64 hex chars)
                // vs MD5 (32 hex chars)
                let has_sha256_response = if let Some(start) = auth.find("response=\"") {
                    let hash_start = start + 10;
                    if let Some(end) = auth[hash_start..].find('"') {
                        let hash = &auth[hash_start..hash_start + end];
                        hash.len() == 64 // SHA-256 produces 64 hex chars
                    } else {
                        false
                    }
                } else {
                    false
                };

                let has_algorithm = auth.contains("algorithm=SHA-256");

                let body = format!(
                    "sha256_hash={has_sha256_response}\nalgorithm_present={has_algorithm}\nauth={auth}"
                );
                Ok(Response::new(Full::new(Bytes::from(body))))
            }
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("testuser", "testpass")
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();

    assert!(
        body.contains("sha256_hash=true"),
        "BUG: digest_auth.rs:53-55 always uses md5_hex() regardless of algorithm. \
         When server requests algorithm=SHA-256, response hash should be 64 hex chars (SHA-256), \
         not 32 (MD5). Response: {body}"
    );
}

// BUG: digest_auth.rs:57 uses `q.contains("auth")` which matches "auth-int" too.
// When the server sends qop="auth-int", the client incorrectly treats it as qop="auth".
#[tokio::test]
async fn digest_auth_qop_auth_int_not_confused_with_auth() {
    use std::time::Duration;

    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // Challenge with qop="auth-int" ONLY (not "auth")
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(401)
                        .header(
                            "www-authenticate",
                            r#"Digest realm="qop@example.com", nonce="qopnonce123", qop="auth-int""#,
                        )
                        .body(Full::new(Bytes::from("unauthorized")))
                        .unwrap(),
                )
            } else {
                let auth = req
                    .headers()
                    .get("authorization")
                    .map(|v| v.to_str().unwrap().to_owned())
                    .unwrap_or_default();

                // Check if the client claims qop=auth or qop=auth-int
                let claims_auth = auth.contains("qop=auth,") || auth.contains("qop=auth\n") || auth.ends_with("qop=auth");
                let claims_auth_int = auth.contains("qop=auth-int");

                let body = format!(
                    "claims_auth={claims_auth}\nclaims_auth_int={claims_auth_int}\nauth={auth}"
                );
                Ok(Response::new(Full::new(Bytes::from(body))))
            }
        }
    })
    .await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("testuser", "testpass")
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();

    // The client should NOT claim qop=auth when the server only offered auth-int.
    // auth-int requires HA2 = MD5(method:uri:body_hash), which is different from
    // auth's HA2 = MD5(method:uri).
    assert!(
        !body.contains("claims_auth=true") || body.contains("claims_auth_int=true"),
        "BUG: digest_auth.rs:57 uses contains(\"auth\") which matches \"auth-int\". \
         Client claims qop=auth when server only offered qop=auth-int. \
         Response: {body}"
    );
}

#[tokio::test]
async fn digest_auth_retry_with_http_version() {
    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(401)
                        .header(
                            "www-authenticate",
                            r#"Digest realm="version-test", nonce="version123", qop="auth""#,
                        )
                        .body(Full::new(Bytes::from("unauthorized")))
                        .unwrap(),
                )
            } else {
                let auth = req
                    .headers()
                    .get("authorization")
                    .map(|v| v.to_str().unwrap().to_owned())
                    .unwrap_or_default();
                let version = format!("{:?}", req.version());
                Ok(Response::new(Full::new(Bytes::from(format!(
                    "version={version} auth_present={}",
                    !auth.is_empty()
                )))))
            }
        }
    })
    .await;

    let password = random_password();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("user", &password)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .version(http::Version::HTTP_11)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("auth_present=true"),
        "digest auth retry should include authorization, got: {body}"
    );
    assert!(
        body.contains("version=HTTP/1.1"),
        "digest auth retry should preserve HTTP version, got: {body}"
    );
    assert_eq!(attempt.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn digest_auth_preserves_configured_request() {
    let attempt = Arc::new(AtomicU32::new(0));
    let attempt_clone = attempt.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let attempt = attempt_clone.clone();
        async move {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            assert_eq!(req.method(), http::Method::POST);
            assert_eq!(req.headers()["x-request"], "applied");
            if n == 0 {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(401)
                        .header(
                            "www-authenticate",
                            r#"Digest realm="mw-test", nonce="mwnonce1""#,
                        )
                        .body(Full::new(Bytes::from("unauthorized")))
                        .unwrap(),
                )
            } else {
                assert!(req.headers().contains_key(http::header::AUTHORIZATION));
                Ok(Response::new(Full::new(Bytes::from("authenticated"))))
            }
        }
    })
    .await;

    let password = random_password();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("user", &password)
        .default_headers(http::HeaderMap::from_iter([(
            http::header::HeaderName::from_static("x-request"),
            http::HeaderValue::from_static("applied"),
        )]))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "authenticated");
    assert_eq!(attempt.load(Ordering::SeqCst), 2);
}

#[derive(Clone)]
struct DigestRetryRecorder {
    observer_attempts: Arc<Mutex<Vec<u64>>>,
}

impl aioduct::Observer for DigestRetryRecorder {
    type Context = ();
    type Observation = Self;
    type ConnectionObservation = aioduct::NoopConnectionObservation;

    fn begin(&self, _: aioduct::RequestInfo<'_>, _: Option<()>) -> (aioduct::Interest, Self) {
        (aioduct::Interest::ATTEMPT, self.clone())
    }

    fn begin_connection(&self) -> (aioduct::Interest, Self::ConnectionObservation) {
        (aioduct::Interest::EMPTY, aioduct::NoopConnectionObservation)
    }
}

impl aioduct::RequestObservation for DigestRetryRecorder {
    fn on_attempt(&self, event: &aioduct::AttemptEvent<'_>) {
        match event {
            aioduct::AttemptEvent::ResponseDisposition {
                attempt,
                disposition: aioduct::ResponseDisposition::AuthenticationReplay,
                ..
            }
            | aioduct::AttemptEvent::RetryScheduled { attempt, .. } => {
                self.observer_attempts.lock().unwrap().push(*attempt);
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn digest_and_configured_retries_share_attempts_and_callbacks() {
    let attempts = Arc::new(AtomicU32::new(0));
    let server_attempts = attempts.clone();
    let authorizations = Arc::new(Mutex::new(Vec::new()));
    let server_authorizations = authorizations.clone();
    let (addr, _counter) = h1_server_with(move |request| {
        let attempts = server_attempts.clone();
        let authorizations = server_authorizations.clone();
        async move {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            if let Some(value) = request.headers().get(http::header::AUTHORIZATION) {
                authorizations
                    .lock()
                    .unwrap()
                    .push(value.to_str().unwrap().to_owned());
            }
            Ok::<_, Infallible>(match attempt {
                0 => Response::builder()
                    .status(401)
                    .header(
                        http::header::WWW_AUTHENTICATE,
                        r#"Digest realm="events", nonce="events-nonce", qop="auth""#,
                    )
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
                1 => {
                    assert!(request.headers().contains_key(http::header::AUTHORIZATION));
                    Response::builder()
                        .status(503)
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                }
                2 => {
                    let authorization = request
                        .headers()
                        .get(http::header::AUTHORIZATION)
                        .expect("configured retry must preserve Digest state")
                        .to_str()
                        .unwrap();
                    assert!(authorization.contains("nc=00000002"), "{authorization}");
                    Response::new(Full::new(Bytes::from_static(b"ok")))
                }
                attempt => panic!("unexpected Digest retry attempt {attempt}"),
            })
        }
    })
    .await;

    let recorder = DigestRetryRecorder {
        observer_attempts: Arc::new(Mutex::new(Vec::new())),
    };
    let password = random_password();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("user", &password)
        .observer(recorder.clone())
        .build()
        .unwrap();
    let response = client
        .get(&format!("http://{addr}/digest-events"))
        .unwrap()
        .retry(
            aioduct::RetryConfig::default()
                .max_retries(2)
                .initial_backoff(Duration::ZERO),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    assert_eq!(*recorder.observer_attempts.lock().unwrap(), vec![1, 2]);
    let authorizations = authorizations.lock().unwrap();
    assert_eq!(authorizations.len(), 2);
    assert!(authorizations[0].contains("nc=00000001"));
    assert!(authorizations[1].contains("nc=00000002"));
    assert_ne!(authorizations[0], authorizations[1]);
}

async fn assert_denied_digest_retry_does_not_advance_nonce(denied_retry: aioduct::RetryConfig) {
    let attempts = Arc::new(AtomicU32::new(0));
    let server_attempts = attempts.clone();
    let (addr, _counter) = h1_server_with(move |request| {
        let attempts = server_attempts.clone();
        async move {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            if let Some(authorization) = request.headers().get(http::header::AUTHORIZATION) {
                return Ok::<_, Infallible>(Response::new(Full::new(Bytes::copy_from_slice(
                    authorization.as_bytes(),
                ))));
            }
            assert!(attempt < 2, "the third request must be authenticated");
            Ok(Response::builder()
                .status(401)
                .header(
                    http::header::WWW_AUTHENTICATE,
                    r#"Digest realm="denied", nonce="shared-nonce", qop="auth""#,
                )
                .body(Full::new(Bytes::new()))
                .unwrap())
        }
    })
    .await;

    let password = random_password();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("user", &password)
        .build()
        .unwrap();
    let denied = client
        .get(&format!("http://{addr}/digest-denied"))
        .unwrap()
        .retry(denied_retry)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), http::StatusCode::UNAUTHORIZED);

    let authenticated = client
        .get(&format!("http://{addr}/digest-denied"))
        .unwrap()
        .retry(aioduct::RetryConfig::default().max_retries(1))
        .send()
        .await
        .unwrap();
    let authorization = authenticated.text().await.unwrap();
    assert!(
        authorization.contains("nc=00000001"),
        "a denied retry must not reserve a digest nonce count: {authorization}"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn digest_retry_denied_by_count_does_not_advance_nonce() {
    assert_denied_digest_retry_does_not_advance_nonce(
        aioduct::RetryConfig::default().max_retries(0),
    )
    .await;
}

#[tokio::test]
async fn digest_retry_denied_by_budget_does_not_advance_nonce() {
    assert_denied_digest_retry_does_not_advance_nonce(
        aioduct::RetryConfig::default()
            .max_retries(1)
            .budget(aioduct::RetryBudget::new(0, 0)),
    )
    .await;
}

#[tokio::test]
async fn digest_header_failure_refunds_the_undispatched_retry_budget() {
    let (addr, counter) = h1_server_with(|_request| async {
        Ok::<_, Infallible>(
            Response::builder()
                .status(http::StatusCode::UNAUTHORIZED)
                .header(
                    http::header::WWW_AUTHENTICATE,
                    r#"Digest realm="refund", nonce="nonce", qop="auth""#,
                )
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    })
    .await;
    let budget = aioduct::RetryBudget::new(1, 0);
    let password = random_password();
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .digest_auth("invalid\nusername", &password)
        .build()
        .unwrap();

    let response = client
        .get(&format!("http://{addr}/digest-refund"))
        .unwrap()
        .retry(
            aioduct::RetryConfig::default()
                .max_retries(1)
                .budget(budget.clone()),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(counter.requests(), 1);
    assert_eq!(budget.available(), 1);
}
