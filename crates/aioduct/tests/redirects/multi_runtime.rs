use std::sync::{Arc, Mutex};

use aioduct::{AioductError, HttpClient, RequestBuilderExt, ResponseExt};
use aioduct_test_server::h1::{H1Server, hello};
use bytes::Bytes;
use http::header::{
    CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_LOCATION, CONTENT_TYPE, ETAG,
    HeaderMap, HeaderName, HeaderValue, IF_NONE_MATCH, LAST_MODIFIED, LOCATION,
};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full};

const DIGEST: HeaderName = HeaderName::from_static("digest");
const CONTENT_DISPOSITION: HeaderName = HeaderName::from_static("content-disposition");
const X_CUSTOM: HeaderName = HeaderName::from_static("x-custom");

const RFC9110_CONTENT_HEADERS: [HeaderName; 7] = [
    CONTENT_ENCODING,
    CONTENT_LANGUAGE,
    CONTENT_LOCATION,
    CONTENT_TYPE,
    CONTENT_LENGTH,
    DIGEST,
    LAST_MODIFIED,
];

fn content_header_pairs() -> [(HeaderName, HeaderValue); 8] {
    [
        (CONTENT_TYPE, HeaderValue::from_static("text/plain")),
        (CONTENT_ENCODING, HeaderValue::from_static("identity")),
        (CONTENT_LANGUAGE, HeaderValue::from_static("en")),
        (CONTENT_LOCATION, HeaderValue::from_static("/original")),
        (DIGEST, HeaderValue::from_static("sha-256=abc123")),
        (
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        ),
        (CONTENT_DISPOSITION, HeaderValue::from_static("inline")),
        (X_CUSTOM, HeaderValue::from_static("keep-me")),
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedHop {
    method: Method,
    path: String,
    body: Bytes,
}

struct HopRecorder {
    server: H1Server,
    hops: Arc<Mutex<Vec<RecordedHop>>>,
    headers: Arc<Mutex<Vec<HeaderMap>>>,
}

impl HopRecorder {
    fn spawn(
        responder: impl Fn(&str) -> (StatusCode, Option<&'static str>, &'static [u8])
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let hops = Arc::new(Mutex::new(Vec::new()));
        let headers = Arc::new(Mutex::new(Vec::new()));
        let recorded = hops.clone();
        let recorded_headers = headers.clone();
        let responder = Arc::new(responder);
        let server = H1Server::spawn(move |req| {
            let recorded = recorded.clone();
            let recorded_headers = recorded_headers.clone();
            let responder = responder.clone();
            async move {
                let (parts, body) = req.into_parts();
                // Always drain the full request body before sending any redirect response.
                let bytes = body.collect().await.unwrap().to_bytes();
                let path = parts.uri.path().to_owned();
                recorded.lock().unwrap().push(RecordedHop {
                    method: parts.method,
                    path: path.clone(),
                    body: bytes,
                });
                recorded_headers.lock().unwrap().push(parts.headers);
                let (status, location, resp_body) = responder(&path);
                let mut builder = Response::builder().status(status);
                if let Some(loc) = location {
                    builder = builder.header(LOCATION, loc);
                }
                Ok(builder
                    .body(Full::new(Bytes::from_static(resp_body)))
                    .unwrap())
            }
        });
        Self {
            server,
            hops,
            headers,
        }
    }

    fn spawn_non_replayable(status: StatusCode) -> Self {
        Self::spawn(move |path| match path {
            "/start" => (status, Some("/dst"), b""),
            other => panic!("unexpected redirect target hop {other}"),
        })
    }

    fn spawn_303_then_307() -> Self {
        Self::spawn(|path| match path {
            "/start" => (StatusCode::SEE_OTHER, Some("/mid"), b""),
            "/mid" => (StatusCode::TEMPORARY_REDIRECT, Some("/final"), b""),
            "/final" => (StatusCode::OK, None, b"done"),
            other => panic!("unexpected redirect path {other}"),
        })
    }

    fn start_url(&self) -> String {
        format!("http://{}/start", self.server.addr)
    }

    fn requests(&self) -> usize {
        self.server.counter.requests()
    }

    fn hops(&self) -> Vec<RecordedHop> {
        self.hops.lock().unwrap().clone()
    }

    fn hop_headers(&self) -> Vec<HeaderMap> {
        self.headers.lock().unwrap().clone()
    }

    fn assert_non_replayable_redirect_error(&self, expected_method: Method, error: &AioductError) {
        assert!(
            matches!(error.inner().unwrap_or(error), AioductError::Redirect(_)),
            "expected inner AioductError::Redirect, got {error:?}"
        );
        assert_eq!(
            self.requests(),
            1,
            "target must not receive a second request for non-replayable body"
        );
        assert_eq!(
            self.hops(),
            vec![RecordedHop {
                method: expected_method,
                path: "/start".into(),
                body: Bytes::from_static(b"hello"),
            }]
        );
    }

    async fn assert_303_then_307_response(&self, response: impl ResponseExt) {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "done");
        assert_eq!(self.requests(), 3);
        assert_eq!(
            self.hops(),
            vec![
                RecordedHop {
                    method: Method::POST,
                    path: "/start".into(),
                    body: Bytes::from_static(b"hello"),
                },
                RecordedHop {
                    method: Method::GET,
                    path: "/mid".into(),
                    body: Bytes::new(),
                },
                RecordedHop {
                    method: Method::GET,
                    path: "/final".into(),
                    body: Bytes::new(),
                },
            ]
        );
    }
}

async fn assert_buffered_post_preserves_method_and_body(
    client: impl HttpClient,
    status: StatusCode,
) {
    let recorder = HopRecorder::spawn(move |path| match path {
        "/start" => (status, Some("/dst"), b""),
        "/dst" => (StatusCode::OK, None, b"arrived"),
        other => panic!("unexpected redirect path {other}"),
    });

    let response = client
        .post(&recorder.start_url())
        .unwrap()
        .body("hello")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "arrived");
    assert_eq!(recorder.requests(), 2);
    assert_eq!(
        recorder.hops(),
        vec![
            RecordedHop {
                method: Method::POST,
                path: "/start".into(),
                body: Bytes::from_static(b"hello"),
            },
            RecordedHop {
                method: Method::POST,
                path: "/dst".into(),
                body: Bytes::from_static(b"hello"),
            },
        ]
    );
}

//= references/rfc/rfc9110.txt#section-15.4.8
//# The 307 (Temporary Redirect) status code indicates that the target
//# resource resides temporarily under a different URI and the user agent
//# MUST NOT change the request method if it performs an automatic
//# redirection to that URI.
async fn buffered_post_307_preserves_method_and_body(client: impl HttpClient) {
    assert_buffered_post_preserves_method_and_body(client, StatusCode::TEMPORARY_REDIRECT).await;
}

//= references/rfc/rfc9110.txt#section-15.4
//# 307
//# |  (Temporary Redirect) and 308 (Permanent Redirect) [RFC7538]
//# |  were later added to unambiguously indicate method-preserving
//# |  redirects
async fn buffered_post_308_preserves_method_and_body(client: impl HttpClient) {
    assert_buffered_post_preserves_method_and_body(client, StatusCode::PERMANENT_REDIRECT).await;
}

async fn assert_buffered_put_preserves_method_body_and_content_headers(
    client: impl HttpClient,
    status: StatusCode,
) {
    let recorder = HopRecorder::spawn(move |path| match path {
        "/start" => (status, Some("/dst"), b""),
        "/dst" => (StatusCode::OK, None, b"updated"),
        other => panic!("unexpected redirect path {other}"),
    });

    let mut req = client.put(&recorder.start_url()).unwrap().body("hello");
    for (name, value) in content_header_pairs() {
        req = req.header(name, value);
    }

    let response = req.send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "updated");
    assert_eq!(recorder.requests(), 2);
    assert_eq!(
        recorder.hops(),
        vec![
            RecordedHop {
                method: Method::PUT,
                path: "/start".into(),
                body: Bytes::from_static(b"hello"),
            },
            RecordedHop {
                method: Method::PUT,
                path: "/dst".into(),
                body: Bytes::from_static(b"hello"),
            },
        ]
    );
    let hop_headers = recorder.hop_headers();
    assert_eq!(hop_headers.len(), 2);
    for (index, headers) in hop_headers.iter().enumerate() {
        assert_eq!(
            headers.get(&CONTENT_LENGTH).map(HeaderValue::as_bytes),
            Some(b"5".as_slice()),
            "{status} hop {index}: expected Content-Length"
        );
        for (name, expected) in content_header_pairs() {
            assert_eq!(
                headers.get(&name).map(HeaderValue::as_bytes),
                Some(expected.as_bytes()),
                "{status} hop {index}: expected {name}"
            );
        }
    }
}

//= references/rfc/rfc9110.txt#section-15.4.2
//= reason=Contrast case: 301 only permits POST->GET; non-POST methods preserve method, body, and content headers.
//# For historical reasons, a user agent MAY change the
//# |  request method from POST to GET for the subsequent request.
async fn buffered_put_301_preserves_method_body_and_content_headers(client: impl HttpClient) {
    assert_buffered_put_preserves_method_body_and_content_headers(
        client,
        StatusCode::MOVED_PERMANENTLY,
    )
    .await;
}

//= references/rfc/rfc9110.txt#section-15.4.3
//= reason=Contrast case: 302 only permits POST->GET; non-POST methods preserve method, body, and content headers.
//# For historical reasons, a user agent MAY change the
//# |  request method from POST to GET for the subsequent request.
async fn buffered_put_302_preserves_method_body_and_content_headers(client: impl HttpClient) {
    assert_buffered_put_preserves_method_body_and_content_headers(client, StatusCode::FOUND).await;
}

async fn bodyless_delete_301_302_307_308_preserves_method(client: impl HttpClient) {
    for status in [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let recorder = HopRecorder::spawn(move |path| match path {
            "/start" => (status, Some("/dst"), b""),
            "/dst" => (StatusCode::OK, None, b"deleted"),
            other => panic!("unexpected redirect path {other}"),
        });

        let response = client
            .delete(&recorder.start_url())
            .unwrap()
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK, "{status}");
        assert_eq!(response.text().await.unwrap(), "deleted", "{status}");
        assert_eq!(recorder.requests(), 2, "{status}");
        assert_eq!(
            recorder.hops(),
            vec![
                RecordedHop {
                    method: Method::DELETE,
                    path: "/start".into(),
                    body: Bytes::new(),
                },
                RecordedHop {
                    method: Method::DELETE,
                    path: "/dst".into(),
                    body: Bytes::new(),
                },
            ],
            "{status}"
        );
    }
}

//= references/rfc/rfc9110.txt#section-15.4.4
//# A user agent can perform
//# a retrieval request targeting that URI (a GET or HEAD request if
//# using HTTP), which might also be redirected, and present the eventual
//# result as an answer to the original request.
async fn put_303_changes_to_get_and_strips_content_headers(client: impl HttpClient) {
    let recorder = HopRecorder::spawn(|path| match path {
        "/start" => (StatusCode::SEE_OTHER, Some("/dst"), b""),
        "/dst" => (StatusCode::OK, None, b"fetched"),
        other => panic!("unexpected redirect path {other}"),
    });

    let mut req = client.put(&recorder.start_url()).unwrap().body("hello");
    for (name, value) in content_header_pairs() {
        req = req.header(name, value);
    }

    let response = req.send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "fetched");
    assert_eq!(recorder.requests(), 2);
    assert_eq!(
        recorder.hops(),
        vec![
            RecordedHop {
                method: Method::PUT,
                path: "/start".into(),
                body: Bytes::from_static(b"hello"),
            },
            RecordedHop {
                method: Method::GET,
                path: "/dst".into(),
                body: Bytes::new(),
            },
        ]
    );
    let hop_headers = recorder.hop_headers();
    assert_eq!(hop_headers.len(), 2);
    for name in &RFC9110_CONTENT_HEADERS {
        assert!(
            !hop_headers[1].contains_key(name),
            "303 PUT->GET hop 2: expected {name} to be stripped, got {:?}",
            hop_headers[1].get(name)
        );
    }
    assert_eq!(
        hop_headers[1]
            .get(&CONTENT_DISPOSITION)
            .map(HeaderValue::as_bytes),
        Some(b"inline".as_slice())
    );
    assert_eq!(
        hop_headers[1].get(&X_CUSTOM).map(HeaderValue::as_bytes),
        Some(b"keep-me".as_slice())
    );
}

fn one_shot_body(payload: &'static [u8]) -> aioduct::body::StreamingBody {
    aioduct::body::StreamingBody::new(Full::new(Bytes::from_static(payload)))
}

pub(super) fn redirect(status: StatusCode, location: String) -> H1Server {
    H1Server::spawn(move |_| {
        let response = Response::builder()
            .status(status)
            .header(LOCATION, location.as_str())
            .body(Full::new(Bytes::new()))
            .unwrap();
        async move { Ok(response) }
    })
}

async fn follows_absolute_302(client: impl HttpClient) {
    let target = H1Server::spawn(hello);
    let origin = redirect(StatusCode::FOUND, format!("http://{}/", target.addr));
    let response = client
        .get(&format!("http://{}/start", origin.addr))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "hello aioduct");
}

async fn follows_relative_302(client: impl HttpClient) {
    let server = H1Server::spawn(|req| async move {
        match req.uri().path() {
            "/redirect" => Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, "/final")
                .body(Full::new(Bytes::new()))
                .unwrap()),
            "/final" => Ok(Response::new(Full::new(Bytes::from("final destination")))),
            path => panic!("unexpected redirect path {path}"),
        }
    });
    let response = client
        .get(&format!("http://{}/redirect", server.addr))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "final destination");
}

async fn cross_origin_303_changes_post_to_get(client: impl HttpClient) {
    let target = H1Server::spawn(|req| async move {
        Ok(Response::new(Full::new(Bytes::from(
            req.method().to_string(),
        ))))
    });
    let origin = redirect(StatusCode::SEE_OTHER, format!("http://{}/", target.addr));
    let response = client
        .post(&format!("http://{}/", origin.addr))
        .unwrap()
        .body("some body")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "GET");
}

async fn not_modified_is_not_a_redirect(client: impl HttpClient) {
    let server = H1Server::spawn(|req| async move {
        assert_eq!(req.headers()[IF_NONE_MATCH], "W/\"abc\"");
        Ok(Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(ETAG, "W/\"abc\"")
            .body(Full::new(Bytes::new()))
            .unwrap())
    });
    let response = client
        .get(&format!("http://{}/resource", server.addr))
        .unwrap()
        .header(IF_NONE_MATCH, "W/\"abc\"".parse().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(response.headers()[ETAG], "W/\"abc\"");
    assert_eq!(server.counter.requests(), 1);
}

async fn rejects_loop(client: impl HttpClient) {
    let server = redirect(StatusCode::FOUND, "/loop".into());
    let result = client
        .get(&format!("http://{}/", server.addr))
        .unwrap()
        .send()
        .await;
    let Err(error) = result else {
        panic!("expected redirect limit error")
    };
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            AioductError::TooManyRedirects(3)
        ),
        "{error:?}"
    );
}

#[cfg(feature = "rustls")]
struct HttpsDowngradeFixture {
    origin: H1Server,
    target: H1Server,
    tls: aioduct::tls::RustlsConnector,
}

#[cfg(feature = "rustls")]
impl HttpsDowngradeFixture {
    fn spawn() -> Self {
        let target = H1Server::spawn(hello);
        let location = format!("http://{}/landing", target.addr);
        let (origin, cert) = H1Server::spawn_tls(move |_| {
            let location = location.clone();
            async move {
                Ok(Response::builder()
                    .status(StatusCode::FOUND)
                    .header(LOCATION, location)
                    .body(Full::new(Bytes::new()))
                    .unwrap())
            }
        });
        let tls =
            aioduct::tls::RustlsConnector::new(aioduct_test_server::tls::make_client_config(&cert));
        Self {
            origin,
            target,
            tls,
        }
    }

    fn tls_connector(&self) -> aioduct::tls::RustlsConnector {
        self.tls.clone()
    }

    async fn assert_rejected(&self, client: impl HttpClient) {
        let url = format!("https://localhost:{}/start", self.origin.addr.port());
        let Err(error) = client.get(&url).unwrap().send().await else {
            panic!("expected HttpsOnly error for downgrade redirect");
        };
        assert!(
            matches!(error.inner().unwrap_or(&error), AioductError::HttpsOnly(_)),
            "{error:?}"
        );
        assert_eq!(self.origin.counter.requests(), 1);
        assert_eq!(self.target.counter.connections(), 0);
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! redirect_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::pin::pin;
                use std::time::Duration;

                use aioduct::runtime::$runtime;
                use aioduct::{$client, AioductError, RetryConfig, RuntimeCompletion as _};
                use aioduct_test_server::h1::H1Server;
                use aioduct_test_server::h2::preface::delayed_settings_peer;
                use bytes::Bytes;
                use futures_util::future::join;
                use futures_util::{StreamExt, poll, stream::FuturesUnordered};
                use http::{Method, Response, StatusCode};
                use http_body_util::Full;

                use super::super::super::{HopRecorder, one_shot_body, redirect};

                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    follows_absolute_302,
                    follows_relative_302,
                    cross_origin_303_changes_post_to_get,
                    not_modified_is_not_a_redirect,
                    buffered_post_307_preserves_method_and_body,
                    buffered_post_308_preserves_method_and_body,
                    buffered_put_301_preserves_method_body_and_content_headers,
                    buffered_put_302_preserves_method_body_and_content_headers,
                    bodyless_delete_301_302_307_308_preserves_method,
                    put_303_changes_to_get_and_strips_content_headers,
                );

                #[test]
                fn adaptive_h2c_preference_survives_cross_origin_redirect_and_retry() {
                    let cached = Duration::from_secs(300);
                    for (default, preference, ttl, expected_connections) in [
                        (false, None, cached, (1, 2)),
                        (true, None, cached, (2, 3)),
                        (true, Some(false), cached, (1, 2)),
                        (false, Some(true), cached, (2, 3)),
                        // Without cached results the retry must probe B again.
                        (false, Some(true), Duration::ZERO, (2, 4)),
                    ] {
                        let target = H1Server::spawn(|_| async {
                            Ok(Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .body(Full::new(Bytes::new()))
                                .unwrap())
                        });
                        let origin = redirect(StatusCode::FOUND, format!("http://{}/", target.addr));
                        $runtime::block_on(async {
                            let client = $client::builder()
                                .adaptive_h2c(default)
                                .h2c_probe_ttl(ttl)
                                .no_connection_reuse()
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();
                            let mut request = client.get(&format!("http://{}/", origin.addr)).unwrap();
                            if let Some(enabled) = preference {
                                request = request.adaptive_h2c(enabled);
                            }
                            let retry = RetryConfig::default()
                                .max_retries(1)
                                .initial_backoff(Duration::ZERO);
                            let response = request.retry(retry).send().await.unwrap();
                            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                        })
                        .unwrap();
                        // One request to A, then two to B. Each rejected probe costs one dial.
                        assert_eq!((origin.counter.requests(), target.counter.requests()), (1, 2));
                        assert_eq!(
                            (origin.counter.connections(), target.counter.connections()),
                            expected_connections,
                            "default={default}, override={preference:?}, ttl={ttl:?}",
                        );
                    }
                }

                #[test]
                fn adaptive_h2c_redirect_waits_for_settings_on_a_prior_knowledge_sender() {
                    let (addr, gate, peer) = delayed_settings_peer(Some(b"once"));
                    let url = format!("http://{addr}/");
                    let origin = redirect(StatusCode::TEMPORARY_REDIRECT, url.clone());
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .pool_max_connections_per_key(1)
                            .pool_max_in_flight_requests_per_connection(2)
                            .connect_timeout(Duration::from_secs(2))
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();
                        let prior = client.get(&url).unwrap().h2c_prior_knowledge().send();
                        let posts = async {
                            gate.ready.await.unwrap();
                            let result = client.post(&format!("http://{}/", origin.addr)).unwrap()
                                .connect_timeout(Duration::from_millis(150))
                                .adaptive_h2c(true).body("redirected").send().await;
                            assert_eq!(client.pool_stats().checkout_hits, 1);
                            let error = result.unwrap_err();
                            assert!(matches!(error.inner(), Some(AioductError::ConnectTimeout)), "{error:?}");

                            // Fill the second slot, queue a one-shot POST and then
                            // cancel the holder. Neither waiter may open stream 3
                            // until the last SETTINGS byte arrives.
                            let post = || client.post(&url).unwrap().adaptive_h2c(true);
                            // Poll the queued future again only when its own waker fires.
                            let mut queued = FuturesUnordered::new();
                            {
                                let mut holder = pin!(post().body("cancelled").send());
                                assert!(poll!(&mut holder).is_pending());
                                assert_eq!(client.pool_stats().checkout_hits, 2);
                                queued.push(post().body_stream(one_shot_body(b"once")).send());
                                assert!(poll!(queued.next()).is_pending());
                                assert_eq!(client.pool_stats().waiters, 1);
                            }
                            gate.release.send(()).unwrap();
                            assert_eq!(queued.next().await.unwrap().unwrap().status(), StatusCode::OK);
                            assert_eq!(client.pool_stats().checkout_hits, 3);
                            assert_eq!(client.pool_stats().waiters, 0);
                        };
                        let (response, ()) = join(prior, posts).await;
                        assert_eq!(response.unwrap().status(), StatusCode::OK);
                    }).unwrap();
                    peer.join().unwrap();
                    assert_eq!(origin.counter.requests(), 1);
                }

                #[test]
                fn redirect_limit() {
                    aioduct::runtime::$runtime::block_on(async {
                        let client = aioduct::$client::builder().max_redirects(3).build().unwrap();
                        super::super::super::rejects_loop(client).await;
                    })
                    .unwrap();
                }

                async fn assert_streaming_post_rejects_non_replayable(status: StatusCode) {
                    let recorder = HopRecorder::spawn_non_replayable(status);
                    let error = aioduct::$client::new()
                        .post(&recorder.start_url())
                        .unwrap()
                        .body_stream(one_shot_body(b"hello"))
                        .send()
                        .await
                        .unwrap_err();
                    recorder.assert_non_replayable_redirect_error(Method::POST, &error);
                }

                async fn assert_streaming_put_rejects_non_replayable(status: StatusCode) {
                    let recorder = HopRecorder::spawn_non_replayable(status);
                    let error = aioduct::$client::new()
                        .put(&recorder.start_url())
                        .unwrap()
                        .body_stream(one_shot_body(b"hello"))
                        .send()
                        .await
                        .unwrap_err();
                    recorder.assert_non_replayable_redirect_error(Method::PUT, &error);
                }

                #[test]
                fn streaming_put_301_rejects_non_replayable_body_without_contacting_target() {
                    aioduct::runtime::$runtime::block_on(
                        assert_streaming_put_rejects_non_replayable(StatusCode::MOVED_PERMANENTLY),
                    )
                    .unwrap();
                }

                #[test]
                fn streaming_put_302_rejects_non_replayable_body_without_contacting_target() {
                    aioduct::runtime::$runtime::block_on(
                        assert_streaming_put_rejects_non_replayable(StatusCode::FOUND),
                    )
                    .unwrap();
                }

                #[test]
                fn streaming_post_307_rejects_non_replayable_body_without_contacting_target() {
                    aioduct::runtime::$runtime::block_on(
                        assert_streaming_post_rejects_non_replayable(
                            StatusCode::TEMPORARY_REDIRECT,
                        ),
                    )
                    .unwrap();
                }

                #[test]
                fn streaming_post_308_rejects_non_replayable_body_without_contacting_target() {
                    aioduct::runtime::$runtime::block_on(
                        assert_streaming_post_rejects_non_replayable(
                            StatusCode::PERMANENT_REDIRECT,
                        ),
                    )
                    .unwrap();
                }

                #[test]
                fn streaming_post_303_then_307_follows_as_empty_get() {
                    aioduct::runtime::$runtime::block_on(async {
                        let recorder = HopRecorder::spawn_303_then_307();
                        let response = aioduct::$client::new()
                            .post(&recorder.start_url())
                            .unwrap()
                            .body_stream(one_shot_body(b"hello"))
                            .send()
                            .await
                            .unwrap();
                        recorder.assert_303_then_307_response(response).await;
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "rustls")]
            mod tls {
                use aioduct::RuntimeCompletion as _;

                #[test]
                fn https_only_rejects_downgrade_before_contacting_http_target() {
                    aioduct::runtime::$runtime::block_on(async {
                        let fixture = super::super::super::HttpsDowngradeFixture::spawn();
                        let client = aioduct::$client::builder()
                            .tls(fixture.tls_connector())
                            .https_only(true)
                            .address_family(aioduct::AddressFamily::Ipv4Only)
                            .build()
                            .unwrap();
                        fixture.assert_rejected(client).await;
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    redirect_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    redirect_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    redirect_contract!(compio, CompioRuntime, CompioClient);
}
