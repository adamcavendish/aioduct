use std::sync::{Arc, Mutex};

use aioduct::{CookieJar, ResponseExt, RuntimeCompletion};
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http::header::{
    AUTHORIZATION, COOKIE, HeaderMap, HeaderName, HeaderValue, LOCATION, SET_COOKIE, USER_AGENT,
    WWW_AUTHENTICATE,
};
use http::{Response, StatusCode};
use http_body_util::Full;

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

async fn assert_ok_body(response: impl ResponseExt, expected_body: &str) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), expected_body);
}

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_headers_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;
                use http::header::{AUTHORIZATION, COOKIE, HeaderValue, USER_AGENT};

                use super::super::super::{
                    CookieJar, CrossOriginRedirectFixture, HeaderOrigin, RuntimeCompletion,
                    X_OVERRIDE, X_TRACE, assert_ok_body, default_contract_headers,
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
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    send_headers_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    send_headers_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use aioduct::CompioClient as Client;
            use aioduct::runtime::CompioRuntime;
            use http::header::{AUTHORIZATION, COOKIE, HeaderValue, USER_AGENT};

            use super::super::super::{
                CookieJar, CrossOriginRedirectFixture, HeaderOrigin, RuntimeCompletion, X_OVERRIDE,
                X_TRACE, assert_ok_body, default_contract_headers,
            };

            #[test]
            fn cookie_jar_stores_and_sends_matching_cookie() {
                CompioRuntime::block_on(async {
                    let origin = HeaderOrigin::spawn_cookie_flow();
                    let client = Client::builder()
                        .cookie_jar(CookieJar::new())
                        .build_local()
                        .unwrap();

                    let first = client
                        .get_local(&origin.url("/set"))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_ok_body(first, "cookie-set").await;

                    let second = client
                        .get_local(&origin.url("/check"))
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
            fn cross_origin_redirect_strips_authorization_and_cookie() {
                CompioRuntime::block_on(async {
                    let fixture = CrossOriginRedirectFixture::spawn();
                    let client = Client::new();

                    let response = client
                        .get_local(&fixture.start_url())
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
                CompioRuntime::block_on(async {
                    let origin = HeaderOrigin::spawn_echo_ok(b"ok");
                    let client = Client::builder()
                        .user_agent("aioduct-contract/1.0")
                        .default_headers(default_contract_headers())
                        .build_local()
                        .unwrap();

                    let defaults_resp = client
                        .get_local(&origin.url("/defaults"))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_ok_body(defaults_resp, "ok").await;

                    let override_resp = client
                        .get_local(&origin.url("/override"))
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
                CompioRuntime::block_on(async {
                    let origin = HeaderOrigin::spawn_echo_ok(b"ok");
                    let response = Client::new()
                        .get_local(&origin.url("/basic"))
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
                CompioRuntime::block_on(async {
                    let origin = HeaderOrigin::spawn_digest_challenge();
                    let client = Client::builder()
                        .digest_auth("alice", "s3cr3t")
                        .build_local()
                        .unwrap();

                    let response = client
                        .get_local(&origin.url("/protected"))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_ok_body(response, "authenticated").await;

                    origin.assert_digest_retry_succeeded();
                })
                .unwrap();
            }
        }
    }
}
