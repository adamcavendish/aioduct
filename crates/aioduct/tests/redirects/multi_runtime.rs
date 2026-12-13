use std::sync::{Arc, Mutex};

use aioduct::{AioductError, HttpClient, RequestBuilderExt, ResponseExt};
use aioduct_test_server::h1::{H1Server, hello};
use bytes::Bytes;
use http::header::{ETAG, IF_NONE_MATCH, LOCATION};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full};

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedHop {
    method: Method,
    path: String,
    body: Bytes,
}

struct HopRecorder {
    server: H1Server,
    hops: Arc<Mutex<Vec<RecordedHop>>>,
}

impl HopRecorder {
    fn spawn(
        responder: impl Fn(&str) -> (StatusCode, Option<&'static str>, &'static [u8])
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let hops = Arc::new(Mutex::new(Vec::new()));
        let recorded = hops.clone();
        let responder = Arc::new(responder);
        let server = H1Server::spawn(move |req| {
            let recorded = recorded.clone();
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
        Self { server, hops }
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

    fn assert_non_replayable_redirect_error(&self, error: &AioductError) {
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
                method: Method::POST,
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

fn one_shot_body(payload: &'static [u8]) -> aioduct::body::RequestBodySend {
    Full::new(Bytes::from_static(payload))
        .map_err(|never| match never {})
        .boxed_unsync()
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

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_redirect_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use aioduct::RuntimeCompletion as _;
                use http::StatusCode;

                use super::super::super::{HopRecorder, one_shot_body};

                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    follows_absolute_302,
                    follows_relative_302,
                    cross_origin_303_changes_post_to_get,
                    not_modified_is_not_a_redirect,
                    buffered_post_307_preserves_method_and_body,
                    buffered_post_308_preserves_method_and_body,
                );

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
                    recorder.assert_non_replayable_redirect_error(&error);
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
    send_redirect_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    send_redirect_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use aioduct::RuntimeCompletion as _;
            use http::StatusCode;

            use super::super::super::{HopRecorder, one_shot_body};

            aioduct_test_support::native_client_cases!(
                CompioRuntime,
                CompioClient;
                follows_absolute_302,
                follows_relative_302,
                cross_origin_303_changes_post_to_get,
                not_modified_is_not_a_redirect,
                buffered_post_307_preserves_method_and_body,
                buffered_post_308_preserves_method_and_body,
            );

            #[test]
            fn redirect_limit() {
                aioduct::runtime::CompioRuntime::block_on(async {
                    let client = aioduct::CompioClient::builder()
                        .max_redirects(3)
                        .build_local()
                        .unwrap();
                    super::super::super::rejects_loop(client).await;
                })
                .unwrap();
            }

            async fn assert_streaming_post_rejects_non_replayable(status: StatusCode) {
                let recorder = HopRecorder::spawn_non_replayable(status);
                let error = aioduct::CompioClient::new()
                    .post_local(&recorder.start_url())
                    .unwrap()
                    .body_stream(one_shot_body(b"hello"))
                    .send()
                    .await
                    .unwrap_err();
                recorder.assert_non_replayable_redirect_error(&error);
            }

            #[test]
            fn streaming_post_307_rejects_non_replayable_body_without_contacting_target() {
                aioduct::runtime::CompioRuntime::block_on(
                    assert_streaming_post_rejects_non_replayable(StatusCode::TEMPORARY_REDIRECT),
                )
                .unwrap();
            }

            #[test]
            fn streaming_post_308_rejects_non_replayable_body_without_contacting_target() {
                aioduct::runtime::CompioRuntime::block_on(
                    assert_streaming_post_rejects_non_replayable(StatusCode::PERMANENT_REDIRECT),
                )
                .unwrap();
            }

            #[test]
            fn streaming_post_303_then_307_follows_as_empty_get() {
                aioduct::runtime::CompioRuntime::block_on(async {
                    let recorder = HopRecorder::spawn_303_then_307();
                    let response = aioduct::CompioClient::new()
                        .post_local(&recorder.start_url())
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
                aioduct::runtime::CompioRuntime::block_on(async {
                    let fixture = super::super::super::HttpsDowngradeFixture::spawn();
                    let client = aioduct::CompioClient::builder()
                        .tls(fixture.tls_connector())
                        .https_only(true)
                        .address_family(aioduct::AddressFamily::Ipv4Only)
                        .build_local()
                        .unwrap();
                    fixture.assert_rejected(client).await;
                })
                .unwrap();
            }
        }
    }
}
