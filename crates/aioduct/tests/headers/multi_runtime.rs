use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::hsts::HstsStore;
use aioduct::{
    AioductError, CookieJar, MessageSignatureComponent, MessageSignatureConfig, Netrc, ResponseExt,
    RetryConfig, RuntimeCompletion,
};
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http::header::{
    AUTHORIZATION, COOKIE, HOST, HeaderMap, HeaderName, HeaderValue, LOCATION, SET_COOKIE,
    STRICT_TRANSPORT_SECURITY, USER_AGENT, WWW_AUTHENTICATE,
};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full};

const X_DEFAULT: HeaderName = HeaderName::from_static("x-default");
const X_OVERRIDE: HeaderName = HeaderName::from_static("x-override");
const X_TRACE: HeaderName = HeaderName::from_static("x-trace");

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedHeaders {
    path: String,
    authorization: Option<String>,
    cookie: Option<String>,
    user_agent: Option<String>,
    x_default: Option<String>,
    x_override: Option<String>,
    x_trace: Option<String>,
}

fn header_str(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    headers.get(name).map(|v| v.to_str().unwrap().to_owned())
}

struct HeaderOrigin {
    server: H1Server,
    requests: Arc<Mutex<Vec<RecordedHeaders>>>,
}

impl HeaderOrigin {
    fn spawn(
        responder: impl Fn(usize, &RecordedHeaders) -> Response<Full<Bytes>> + Send + Sync + 'static,
    ) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let responder = Arc::new(responder);
        let server = H1Server::spawn(move |req| {
            let recorded = recorded.clone();
            let responder = responder.clone();
            async move {
                let entry = RecordedHeaders {
                    path: req.uri().path().to_owned(),
                    authorization: header_str(req.headers(), &AUTHORIZATION),
                    cookie: header_str(req.headers(), &COOKIE),
                    user_agent: header_str(req.headers(), &USER_AGENT),
                    x_default: header_str(req.headers(), &X_DEFAULT),
                    x_override: header_str(req.headers(), &X_OVERRIDE),
                    x_trace: header_str(req.headers(), &X_TRACE),
                };
                let index = {
                    let mut guard = recorded.lock().unwrap();
                    let idx = guard.len();
                    guard.push(entry.clone());
                    idx
                };
                Ok(responder(index, &entry))
            }
        });
        Self { server, requests }
    }

    fn spawn_cookie_flow() -> Self {
        Self::spawn(|_index, req| {
            if req.path == "/set" {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(SET_COOKIE, "session=abc123; Path=/")
                    .body(Full::new(Bytes::from_static(b"cookie-set")))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"checked")))
                    .unwrap()
            }
        })
    }

    fn spawn_echo_ok(body: &'static [u8]) -> Self {
        Self::spawn(move |_index, _req| {
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(body)))
                .unwrap()
        })
    }

    fn spawn_redirect_to(location: String) -> Self {
        Self::spawn(move |_index, _req| {
            Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, location.as_str())
                .body(Full::new(Bytes::new()))
                .unwrap()
        })
    }

    fn spawn_digest_challenge() -> Self {
        Self::spawn(|index, _req| {
            if index == 0 {
                Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(
                        WWW_AUTHENTICATE,
                        r#"Digest realm="contract@example.com", nonce="dcd98b7102dd2f0e", qop="auth""#,
                    )
                    .body(Full::new(Bytes::from_static(b"unauthorized")))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"authenticated")))
                    .unwrap()
            }
        })
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.server.addr)
    }

    fn requests(&self) -> Vec<RecordedHeaders> {
        self.requests.lock().unwrap().clone()
    }

    fn assert_cookie_roundtrip(&self) {
        let recorded = self.requests();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].path, "/set");
        assert_eq!(recorded[0].cookie, None);
        assert_eq!(recorded[1].path, "/check");
        assert_eq!(recorded[1].cookie.as_deref(), Some("session=abc123"));
    }

    fn assert_default_and_override_headers(&self) {
        let recorded = self.requests();
        assert_eq!(recorded.len(), 2);

        assert_eq!(recorded[0].path, "/defaults");
        assert_eq!(
            recorded[0].user_agent.as_deref(),
            Some("aioduct-contract/1.0")
        );
        assert_eq!(recorded[0].x_default.as_deref(), Some("from-client"));
        assert_eq!(recorded[0].x_override.as_deref(), Some("default-val"));

        assert_eq!(recorded[1].path, "/override");
        assert_eq!(
            recorded[1].user_agent.as_deref(),
            Some("override-agent/2.0")
        );
        assert_eq!(recorded[1].x_default.as_deref(), Some("from-client"));
        assert_eq!(recorded[1].x_override.as_deref(), Some("per-request"));
    }

    fn assert_basic_auth_header(&self, expected: &str) {
        let recorded = self.requests();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].authorization.as_deref(), Some(expected));
    }

    fn assert_digest_retry_succeeded(&self) {
        let recorded = self.requests();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].authorization, None);
        let auth = recorded[1]
            .authorization
            .as_deref()
            .expect("second request must carry Digest Authorization header");
        assert!(
            auth.starts_with("Digest "),
            "expected Digest auth header, got: {auth}"
        );
        assert!(auth.contains(r#"username="alice""#), "{auth}");
        assert!(auth.contains(r#"realm="contract@example.com""#), "{auth}");
        assert!(auth.contains(r#"nonce="dcd98b7102dd2f0e""#), "{auth}");
        assert!(auth.contains(r#"uri="/protected""#), "{auth}");
        assert!(auth.contains("qop=auth"), "{auth}");
    }
}

struct CrossOriginRedirectFixture {
    origin: HeaderOrigin,
    target: HeaderOrigin,
}

impl CrossOriginRedirectFixture {
    fn spawn() -> Self {
        let target = HeaderOrigin::spawn_echo_ok(b"final");
        let origin = HeaderOrigin::spawn_redirect_to(target.url("/final"));
        Self { origin, target }
    }

    fn start_url(&self) -> String {
        self.origin.url("/start")
    }

    async fn assert_sensitive_headers_stripped(&self, response: impl ResponseExt) {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "final");

        let origin_reqs = self.origin.requests();
        assert_eq!(origin_reqs.len(), 1);
        assert_eq!(
            origin_reqs[0].authorization.as_deref(),
            Some("Bearer top-secret-token")
        );
        assert_eq!(
            origin_reqs[0].cookie.as_deref(),
            Some("session=secret-cookie")
        );
        assert_eq!(
            origin_reqs[0].x_trace.as_deref(),
            Some("preserve-cross-origin")
        );

        let target_reqs = self.target.requests();
        assert_eq!(target_reqs.len(), 1);
        assert_eq!(target_reqs[0].path, "/final");
        assert_eq!(
            target_reqs[0].authorization, None,
            "cross-origin redirect must strip Authorization"
        );
        assert_eq!(
            target_reqs[0].cookie, None,
            "cross-origin redirect must strip Cookie"
        );
        assert_eq!(
            target_reqs[0].x_trace.as_deref(),
            Some("preserve-cross-origin"),
            "non-sensitive headers should survive cross-origin redirect"
        );
    }
}

fn default_contract_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(X_DEFAULT, HeaderValue::from_static("from-client"));
    headers.insert(X_OVERRIDE, HeaderValue::from_static("default-val"));
    headers
}

fn static_contract_signature(_: &[u8]) -> Result<Vec<u8>, AioductError> {
    Ok(b"contract".to_vec())
}

fn spawn_digest_post_echo_server() -> H1Server {
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let server_attempts = attempts.clone();
    H1Server::spawn(move |req| {
        let attempts = server_attempts.clone();
        async move {
            let attempt = attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let method = req.method().clone();
            let header = req
                .headers()
                .get("x-finalized-request")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let auth = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let body = req.into_body().collect().await.unwrap().to_bytes();

            assert_eq!(method, Method::POST);
            assert_eq!(header, "first");
            if attempt == 0 || !auth.starts_with("Digest ") {
                Ok(Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(
                        WWW_AUTHENTICATE,
                        r#"Digest realm="api", nonce="xyz789", qop="auth""#,
                    )
                    .body(Full::new(Bytes::from_static(b"need auth")))
                    .unwrap())
            } else {
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(format!(
                        "ok:{}",
                        String::from_utf8_lossy(&body)
                    ))))
                    .unwrap())
            }
        }
    })
}

fn spawn_signature_echo_server() -> H1Server {
    H1Server::spawn(|req| async move {
        let signature_input = req
            .headers()
            .get("signature-input")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let signature = req
            .headers()
            .get("signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let content_digest = req
            .headers()
            .get("content-digest")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Ok(Response::new(Full::new(Bytes::from(format!(
            "signature-input={signature_input}\nsignature={signature}\ncontent-digest={content_digest}\nbody={}",
            String::from_utf8_lossy(&body)
        )))))
    })
}

fn spawn_hsts_http_server() -> H1Server {
    H1Server::spawn(|_req| async {
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(
                STRICT_TRANSPORT_SECURITY,
                "max-age=31536000; includeSubDomains",
            )
            .body(Full::new(Bytes::from_static(b"hsts-http")))
            .unwrap())
    })
}

fn spawn_cookie_isolation_server() -> H1Server {
    H1Server::spawn(|req| async move {
        let host = req
            .headers()
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let (host_only, port) = host.split_once(':').unwrap_or((host.as_str(), "80"));
        let path = req.uri().path().to_owned();
        let cookie = req
            .headers()
            .get(COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();

        match (host_only, path.as_str()) {
            ("evil.com", "/set") => Ok(Response::builder()
                .status(StatusCode::OK)
                .header(SET_COOKIE, "tld=bad; Domain=com; Path=/")
                .body(Full::new(Bytes::from_static(b"set")))
                .unwrap()),
            ("evil.co.uk", "/set") => Ok(Response::builder()
                .status(StatusCode::OK)
                .header(SET_COOKIE, "icann=bad; Domain=CO.UK; Path=/")
                .header(SET_COOKIE, "dot=bad; Domain=.co.uk; Path=/")
                .body(Full::new(Bytes::from_static(b"set")))
                .unwrap()),
            ("evil.github.io", "/set") => Ok(Response::builder()
                .status(StatusCode::OK)
                .header(SET_COOKIE, "priv=bad; Domain=github.io; Path=/")
                .body(Full::new(Bytes::from_static(b"set")))
                .unwrap()),
            ("victim.github.io", "/set") => Ok(Response::builder()
                .status(StatusCode::OK)
                .header(SET_COOKIE, "victim_strict=secret; SameSite=Strict; Path=/")
                .body(Full::new(Bytes::from_static(b"set")))
                .unwrap()),
            ("evil.github.io", "/redirect-to-victim") => Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, format!("http://victim.github.io:{port}/check"))
                .body(Full::new(Bytes::new()))
                .unwrap()),
            ("127.0.0.1", "/set") => Ok(Response::builder()
                .status(StatusCode::OK)
                .header(SET_COOKIE, "ip=local; Domain=127.0.0.1; Path=/")
                .body(Full::new(Bytes::from_static(b"set")))
                .unwrap()),
            (_, "/check") => Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(format!("cookie={cookie}"))))
                .unwrap()),
            _ => Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"not-found")))
                .unwrap()),
        }
    })
}

async fn assert_ok_body(response: impl ResponseExt, expected_body: &str) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), expected_body);
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! headers_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::sync::{Arc, OnceLock};

                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use bytes::Bytes;
                use http::header::{
                    AUTHORIZATION, COOKIE, HeaderMap, HeaderName, HeaderValue, USER_AGENT,
                };
                use http_body_util::Full;

                use super::super::super::{
                    CookieJar, CrossOriginRedirectFixture, Duration, HeaderOrigin, HstsStore,
                    LOCATION, MessageSignatureComponent, MessageSignatureConfig, Netrc, Response,
                    RetryConfig, RuntimeCompletion, StatusCode, WWW_AUTHENTICATE, X_OVERRIDE,
                    X_TRACE, assert_ok_body, default_contract_headers,
                    spawn_cookie_isolation_server, spawn_digest_post_echo_server,
                    spawn_hsts_http_server, spawn_signature_echo_server, static_contract_signature,
                };

                #[test]
                fn cookie_jar_stores_and_sends_matching_cookie() {
                    $runtime::block_on(async {
                        let origin = HeaderOrigin::spawn_cookie_flow();
                        let client = Client::builder()
                            .cookie_jar(CookieJar::new())
                            .build()
                            .unwrap();

                        let first = client
                            .get(&origin.url("/set"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(first, "cookie-set").await;

                        let second = client
                            .get(&origin.url("/check"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(second, "checked").await;

                        origin.assert_cookie_roundtrip();
                    })
                    .unwrap();
                }

                #[test]
                fn cookie_jar_isolates_public_suffixes_samesite_siblings_and_ip_literals() {
                    $runtime::block_on(async {
                        let server = spawn_cookie_isolation_server();
                        let port = server.addr.port();
                        let jar = CookieJar::new();
                        let client = Client::builder()
                            .cookie_jar(jar)
                            .resolve("evil.com", server.addr)
                            .resolve("bank.com", server.addr)
                            .resolve("evil.co.uk", server.addr)
                            .resolve("bank.co.uk", server.addr)
                            .resolve("evil.github.io", server.addr)
                            .resolve("victim.github.io", server.addr)
                            .resolve("evil.127.0.0.1", server.addr)
                            .build()
                            .unwrap();

                        // Single-label TLD, mixed-case ICANN PSL, and private PSL supercookies
                        // must all be rejected and never leak to sibling origins.
                        for (setter, victim) in [
                            ("evil.com", "bank.com"),
                            ("evil.co.uk", "bank.co.uk"),
                            ("evil.github.io", "victim.github.io"),
                        ] {
                            let set_resp = client
                                .get(&format!("http://{setter}:{port}/set"))
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_ok_body(set_resp, "set").await;

                            let check_resp = client
                                .get(&format!("http://{victim}:{port}/check"))
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_ok_body(check_resp, "cookie=").await;
                        }

                        // Exact IP-literal Domain= stays host-only and never leaks to
                        // `evil.127.0.0.1`.
                        let ip_set = client
                            .get(&format!("http://127.0.0.1:{port}/set"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(ip_set, "set").await;

                        let ip_own = client
                            .get(&format!("http://127.0.0.1:{port}/check"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(ip_own, "cookie=ip=local").await;

                        let ip_spoof = client
                            .get(&format!("http://evil.127.0.0.1:{port}/check"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(ip_spoof, "cookie=").await;

                        // Private-PSL sibling redirect is cross-site: `victim.github.io`'s
                        // SameSite=Strict cookie is sent on direct requests, but excluded on
                        // a redirect initiated by `evil.github.io`.
                        let victim_set = client
                            .get(&format!("http://victim.github.io:{port}/set"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(victim_set, "set").await;

                        let victim_direct = client
                            .get(&format!("http://victim.github.io:{port}/check"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(victim_direct, "cookie=victim_strict=secret").await;

                        let cross_site_redirect = client
                            .get(&format!("http://evil.github.io:{port}/redirect-to-victim"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(cross_site_redirect, "cookie=").await;
                    })
                    .unwrap();
                }

                #[test]
                fn cross_origin_redirect_strips_authorization_and_cookie() {
                    $runtime::block_on(async {
                        let fixture = CrossOriginRedirectFixture::spawn();
                        let client = Client::new();

                        let response = client
                            .get(&fixture.start_url())
                            .unwrap()
                            .header(
                                AUTHORIZATION,
                                HeaderValue::from_static("Bearer top-secret-token"),
                            )
                            .header(COOKIE, HeaderValue::from_static("session=secret-cookie"))
                            .header(X_TRACE, HeaderValue::from_static("preserve-cross-origin"))
                            .send()
                            .await
                            .unwrap();

                        fixture.assert_sensitive_headers_stripped(response).await;
                    })
                    .unwrap();
                }

                #[test]
                fn user_agent_and_default_headers_with_per_request_override() {
                    $runtime::block_on(async {
                        let origin = HeaderOrigin::spawn_echo_ok(b"ok");
                        let client = Client::builder()
                            .user_agent("aioduct-contract/1.0")
                            .default_headers(default_contract_headers())
                            .build()
                            .unwrap();

                        let defaults_resp = client
                            .get(&origin.url("/defaults"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(defaults_resp, "ok").await;

                        let override_resp = client
                            .get(&origin.url("/override"))
                            .unwrap()
                            .header(USER_AGENT, HeaderValue::from_static("override-agent/2.0"))
                            .header(X_OVERRIDE, HeaderValue::from_static("per-request"))
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(override_resp, "ok").await;

                        origin.assert_default_and_override_headers();
                    })
                    .unwrap();
                }

                #[test]
                fn basic_auth_emits_authorization_header() {
                    $runtime::block_on(async {
                        let origin = HeaderOrigin::spawn_echo_ok(b"ok");
                        let response = Client::new()
                            .get(&origin.url("/basic"))
                            .unwrap()
                            .basic_auth("user", Some("pass"))
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(response, "ok").await;

                        origin.assert_basic_auth_header("Basic dXNlcjpwYXNz");
                    })
                    .unwrap();
                }

                #[test]
                fn digest_auth_retries_401_challenge() {
                    $runtime::block_on(async {
                        let origin = HeaderOrigin::spawn_digest_challenge();
                        let client = Client::builder()
                            .digest_auth("alice", "s3cr3t")
                            .build()
                            .unwrap();

                        let response = client
                            .get(&origin.url("/protected"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(response, "authenticated").await;

                        origin.assert_digest_retry_succeeded();
                    })
                    .unwrap();
                }

                #[test]
                fn bearer_auth_emits_authorization_header() {
                    $runtime::block_on(async {
                        let origin = HeaderOrigin::spawn_echo_ok(b"ok");
                        let token = aioduct_test_support::random_password();
                        let response = Client::new()
                            .get(&origin.url("/bearer"))
                            .unwrap()
                            .bearer_auth(&token)
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(response, "ok").await;

                        origin.assert_basic_auth_header(&format!("Bearer {token}"));
                    })
                    .unwrap();
                }

                #[test]
                fn digest_auth_retry_preserves_method_headers_and_body() {
                    $runtime::block_on(async {
                        let server = spawn_digest_post_echo_server();
                        let password = aioduct_test_support::random_password();
                        let client = Client::builder()
                            .digest_auth("user", &password)
                            .default_headers(HeaderMap::from_iter([(
                                HeaderName::from_static("x-finalized-request"),
                                HeaderValue::from_static("first"),
                            )]))
                            .build()
                            .unwrap();

                        let response = client
                            .post(&format!("http://{}/submit", server.addr))
                            .unwrap()
                            .body("replayed digest payload")
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(response, "ok:replayed digest payload").await;
                        assert_eq!(server.counter.requests(), 2);
                    })
                    .unwrap();
                }

                #[test]
                fn automatic_message_signature_signs_request() {
                    $runtime::block_on(async {
                        let server = spawn_signature_echo_server();
                        let config = MessageSignatureConfig::new("sig1")
                            .unwrap()
                            .component(MessageSignatureComponent::method())
                            .component(MessageSignatureComponent::request_target());
                        let client = Client::builder()
                            .message_signature(config, static_contract_signature)
                            .build()
                            .unwrap();

                        let response = client
                            .get(&format!("http://{}/signed", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        let body = response.text().await.unwrap();
                        assert!(body.contains("signature-input=sig1="), "{body}");
                        assert!(body.contains("signature=sig1=:Y29udHJhY3Q=:"), "{body}");
                    })
                    .unwrap();
                }

                #[test]
                fn automatic_content_digest_computed_before_message_signature() {
                    $runtime::block_on(async {
                        let server = spawn_signature_echo_server();
                        let config = MessageSignatureConfig::new("sig1")
                            .unwrap()
                            .component(MessageSignatureComponent::method())
                            .component(MessageSignatureComponent::header(HeaderName::from_static(
                                "content-digest",
                            )));
                        let client = Client::builder()
                            .automatic_content_digest(true)
                            .message_signature(config, static_contract_signature)
                            .build()
                            .unwrap();

                        let response = client
                            .post(&format!("http://{}/digest", server.addr))
                            .unwrap()
                            .body("hello")
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        let body = response.text().await.unwrap();
                        let expected = "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:";
                        assert!(
                            body.contains(&format!("content-digest={expected}")),
                            "{body}"
                        );
                        assert!(body.contains("signature=sig1=:Y29udHJhY3Q=:"), "{body}");
                        assert!(body.contains("body=hello"), "{body}");
                    })
                    .unwrap();
                }

                #[test]
                fn hsts_ignores_strict_transport_security_on_plain_http() {
                    $runtime::block_on(async {
                        let server = spawn_hsts_http_server();
                        let hsts = HstsStore::for_runtime();
                        let client = Client::builder().hsts(hsts.clone()).build().unwrap();

                        let response = client
                            .get(&format!("http://{}/", server.addr))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(response, "hsts-http").await;
                        assert!(
                            !hsts.should_upgrade("127.0.0.1"),
                            "HSTS must not be recorded from plain HTTP responses"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn digest_auth_refuses_cross_origin_redirect_challenges_and_allows_same_origin() {
                    let password = aioduct_test_support::random_password();

                    // 1. Same-origin redirect still completes Digest auth on the target path.
                    let same_origin = HeaderOrigin::spawn(|_index, req| {
                        if req.path == "/start" {
                            Response::builder()
                                .status(StatusCode::FOUND)
                                .header(LOCATION, "/protected")
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        } else if req.authorization.is_none() {
                            Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header(
                                    WWW_AUTHENTICATE,
                                    r#"Digest realm="same@example.com", nonce="same-n1", qop="auth", algorithm=SHA-256"#,
                                )
                                .body(Full::new(Bytes::from_static(b"challenge")))
                                .unwrap()
                        } else {
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"same-origin-ok")))
                                .unwrap()
                        }
                    });

                    // 2. Cross-origin redirect returns 401 directly without answering Digest.
                    let evil_target = HeaderOrigin::spawn_digest_challenge();
                    let origin = HeaderOrigin::spawn_redirect_to(evil_target.url("/trap"));

                    // 3. True A -> B -> A bounce-back (origin -> middle -> origin) keeps Digest auth refused.
                    let middle_url = Arc::new(OnceLock::<String>::new());
                    let bounce_middle_url = Arc::clone(&middle_url);
                    let bounce_origin = HeaderOrigin::spawn(move |_index, req| {
                        if req.path == "/start" {
                            Response::builder()
                                .status(StatusCode::FOUND)
                                .header(LOCATION, bounce_middle_url.get().unwrap().as_str())
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        } else if req.path == "/protected" {
                            Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header(
                                    WWW_AUTHENTICATE,
                                    r#"Digest realm="bounce@example.com", nonce="bounce-n1", qop="auth", algorithm=SHA-256"#,
                                )
                                .body(Full::new(Bytes::from_static(b"bounce-401")))
                                .unwrap()
                        } else {
                            Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        }
                    });
                    let middle =
                        HeaderOrigin::spawn_redirect_to(bounce_origin.url("/protected"));
                    middle_url.set(middle.url("/hop")).unwrap();

                    // 4. Cross-origin redirect followed by retryable 503 and then 401 Digest
                    //    keeps Digest auth refused on the replayed hop.
                    let flaky_target = HeaderOrigin::spawn(|index, _req| {
                        if index == 0 {
                            Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .body(Full::new(Bytes::from_static(b"try-again")))
                                .unwrap()
                        } else {
                            Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header(
                                    WWW_AUTHENTICATE,
                                    r#"Digest realm="flaky@example.com", nonce="flaky-n1", qop="auth", algorithm=SHA-256"#,
                                )
                                .body(Full::new(Bytes::from_static(b"flaky-401")))
                                .unwrap()
                        }
                    });
                    let flaky_origin =
                        HeaderOrigin::spawn_redirect_to(flaky_target.url("/target"));

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .digest_auth("alice", &password)
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&same_origin.url("/start"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(resp, "same-origin-ok").await;

                        let resp = client
                            .get(&origin.url("/start"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                        assert_eq!(resp.text().await.unwrap(), "unauthorized");

                        let resp = client
                            .get(&bounce_origin.url("/start"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                        assert_eq!(resp.text().await.unwrap(), "bounce-401");

                        let retry_client = Client::builder()
                            .digest_auth("alice", &password)
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .build()
                            .unwrap();
                        let resp = retry_client
                            .get(&flaky_origin.url("/start"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                        assert_eq!(resp.text().await.unwrap(), "flaky-401");
                    })
                    .unwrap();

                    let same_reqs = same_origin.requests();
                    assert_eq!(same_reqs.len(), 3);
                    assert_eq!(same_reqs[1].authorization, None);
                    assert!(
                        same_reqs[2]
                            .authorization
                            .as_deref()
                            .is_some_and(|h| h.starts_with("Digest "))
                    );

                    let evil_reqs = evil_target.requests();
                    assert_eq!(evil_reqs.len(), 1);
                    assert_eq!(evil_reqs[0].authorization, None);

                    let bounce_reqs = bounce_origin.requests();
                    assert_eq!(bounce_reqs.len(), 2);
                    assert_eq!(bounce_reqs[0].path, "/start");
                    assert_eq!(bounce_reqs[0].authorization, None);
                    assert_eq!(bounce_reqs[1].path, "/protected");
                    assert_eq!(bounce_reqs[1].authorization, None);
                    assert_eq!(middle.requests().len(), 1);

                    let flaky_reqs = flaky_target.requests();
                    assert_eq!(flaky_reqs.len(), 2);
                    assert_eq!(flaky_reqs[0].authorization, None);
                    assert_eq!(flaky_reqs[1].authorization, None);
                }

                #[test]
                fn netrc_suppresses_default_cross_origin_and_strips_bearer_before_destination_lookup()
                {
                    let token = aioduct_test_support::random_password();
                    let default_only = Netrc::parse("default login def password dpass\n");
                    let with_machine = Netrc::parse(
                        "machine localhost login dest password dpass\n\
                         machine 127.0.0.1 login local password lpass\n\
                         default login def password dpass\n",
                    );

                    // 1. Default credentials apply on the initial hop, but are suppressed
                    //    across a cross-origin redirect and its configured 503 replay.
                    let target = HeaderOrigin::spawn(|index, _req| {
                        if index == 0 {
                            Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .body(Full::new(Bytes::from_static(b"retry")))
                                .unwrap()
                        } else {
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"target-ok")))
                                .unwrap()
                        }
                    });
                    let origin = HeaderOrigin::spawn_redirect_to(target.url("/target"));

                    // 2. Explicit Bearer + .netrc: cross-origin loopback redirect strips
                    //    Bearer and injects an explicit destination machine when present.
                    let dest_with_machine = HeaderOrigin::spawn_echo_ok(b"dest-machine-ok");
                    let dest_url = format!(
                        "http://localhost:{}/dest",
                        dest_with_machine.server.addr.port()
                    );
                    let bearer_origin = HeaderOrigin::spawn_redirect_to(dest_url);

                    // 3. Explicit Bearer + default-only .netrc: cross-origin redirect strips
                    //    Bearer and does NOT fall back to default credentials.
                    let dest_default_only = HeaderOrigin::spawn_echo_ok(b"dest-no-auth");
                    let dest_default_url = format!(
                        "http://localhost:{}/dest",
                        dest_default_only.server.addr.port()
                    );
                    let bearer_origin_2 = HeaderOrigin::spawn_redirect_to(dest_default_url);

                    // 4. Remote plaintext HTTP -> loopback HTTP blocks even explicit
                    //    loopback machine credentials.
                    let loopback_admin = HeaderOrigin::spawn_echo_ok(b"admin-no-auth");
                    let remote_origin =
                        HeaderOrigin::spawn_redirect_to(loopback_admin.url("/admin"));
                    let remote_url = format!(
                        "http://evil.example:{}/start",
                        remote_origin.server.addr.port()
                    );

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .netrc(default_only.clone())
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .build()
                            .unwrap();
                        let resp = client
                            .get(&origin.url("/start"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(resp, "target-ok").await;

                        let machine_client = Client::builder()
                            .netrc(with_machine.clone())
                            .resolve("localhost", dest_with_machine.server.addr)
                            .build()
                            .unwrap();
                        let resp = machine_client
                            .get(&bearer_origin.url("/start"))
                            .unwrap()
                            .bearer_auth(&token)
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(resp, "dest-machine-ok").await;

                        let default_client = Client::builder()
                            .netrc(default_only)
                            .resolve("localhost", dest_default_only.server.addr)
                            .build()
                            .unwrap();
                        let resp = default_client
                            .get(&bearer_origin_2.url("/start"))
                            .unwrap()
                            .bearer_auth(&token)
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(resp, "dest-no-auth").await;

                        let remote_client = Client::builder()
                            .netrc(with_machine)
                            .resolve("evil.example", remote_origin.server.addr)
                            .build()
                            .unwrap();
                        let resp = remote_client
                            .get(&remote_url)
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_ok_body(resp, "admin-no-auth").await;
                    })
                    .unwrap();

                    let origin_reqs = origin.requests();
                    assert_eq!(origin_reqs.len(), 1);
                    assert_eq!(
                        origin_reqs[0].authorization.as_deref(),
                        Some("Basic ZGVmOmRwYXNz")
                    );
                    let target_reqs = target.requests();
                    assert_eq!(target_reqs.len(), 2);
                    assert_eq!(target_reqs[0].authorization, None);
                    assert_eq!(target_reqs[1].authorization, None);

                    assert_eq!(
                        bearer_origin.requests()[0].authorization.as_deref(),
                        Some(format!("Bearer {token}").as_str())
                    );
                    assert_eq!(
                        dest_with_machine.requests()[0].authorization.as_deref(),
                        Some("Basic ZGVzdDpkcGFzcw==")
                    );

                    assert_eq!(
                        bearer_origin_2.requests()[0].authorization.as_deref(),
                        Some(format!("Bearer {token}").as_str())
                    );
                    assert_eq!(dest_default_only.requests()[0].authorization, None);

                    assert_eq!(remote_origin.requests()[0].authorization, None);
                    assert_eq!(loopback_admin.requests()[0].authorization, None);
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    headers_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    headers_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    headers_contract!(compio, CompioRuntime, CompioClient);
}
