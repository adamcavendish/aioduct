use std::sync::{Arc, Mutex};

use aioduct::{HttpClient, RedirectPolicy, RequestBuilderExt, ResponseExt, RuntimeCompletion};
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use http::header::{
    CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_LOCATION, CONTENT_TYPE, HeaderMap,
    HeaderName, HeaderValue, LAST_MODIFIED, LOCATION,
};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full};

const DIGEST: HeaderName = HeaderName::from_static("digest");
const CONTENT_DISPOSITION: HeaderName = HeaderName::from_static("content-disposition");
const X_CUSTOM: HeaderName = HeaderName::from_static("x-custom");

const STRIPPED_HEADERS: [HeaderName; 7] = [
    CONTENT_ENCODING,
    CONTENT_LANGUAGE,
    CONTENT_LOCATION,
    CONTENT_TYPE,
    CONTENT_LENGTH,
    DIGEST,
    LAST_MODIFIED,
];

#[derive(Debug)]
struct ObservedHop {
    method: Method,
    path: String,
    body: Bytes,
    headers: HeaderMap,
}

fn spawn_recording_server(
    responder: impl Fn(&str) -> (StatusCode, Option<&'static str>) + Send + Sync + 'static,
) -> (H1Server, Arc<Mutex<Vec<ObservedHop>>>) {
    let hops = Arc::new(Mutex::new(Vec::new()));
    let recorded = hops.clone();
    let responder = Arc::new(responder);
    let server = H1Server::spawn(move |req| {
        let recorded = recorded.clone();
        let responder = responder.clone();
        async move {
            let (parts, body) = req.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let path = parts.uri.path().to_owned();
            recorded.lock().unwrap().push(ObservedHop {
                method: parts.method,
                path: path.clone(),
                body: bytes,
                headers: parts.headers,
            });
            let (status, location) = responder(&path);
            let mut builder = Response::builder().status(status);
            if let Some(loc) = location {
                builder = builder.header(LOCATION, loc);
            }
            Ok(builder.body(Full::new(Bytes::new())).unwrap())
        }
    });
    (server, hops)
}

fn explicit_content_header_pairs() -> [(HeaderName, HeaderValue); 8] {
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

fn assert_hop_has_all_content_headers(hop: &ObservedHop, label: &str) {
    assert_eq!(
        hop.headers.get(&CONTENT_LENGTH).map(HeaderValue::as_bytes),
        Some(b"5".as_slice()),
        "{label}: expected Content-Length"
    );
    for (name, expected) in explicit_content_header_pairs() {
        assert_eq!(
            hop.headers.get(&name).map(HeaderValue::as_bytes),
            Some(expected.as_bytes()),
            "{label}: expected {name}"
        );
    }
}

fn assert_hop_stripped_content_headers(hop: &ObservedHop, label: &str) {
    for name in &STRIPPED_HEADERS {
        assert!(
            !hop.headers.contains_key(name),
            "{label}: expected {name} to be stripped, got {:?}",
            hop.headers.get(name)
        );
    }
    assert_eq!(
        hop.headers
            .get(&CONTENT_DISPOSITION)
            .map(HeaderValue::as_bytes),
        Some(b"inline".as_slice()),
        "{label}: non-listed Content-* header must not be bulk-stripped"
    );
    assert_eq!(
        hop.headers.get(&X_CUSTOM).map(HeaderValue::as_bytes),
        Some(b"keep-me".as_slice()),
        "{label}: unrelated custom header must be preserved"
    );
}

//= references/rfc/rfc9110.txt#section-15.4
//# 5.  If the request method has been changed to GET or HEAD, remove
//#     content-specific header fields, including (but not limited to)
//#     Content-Encoding, Content-Language, Content-Location,
//#     Content-Type, Content-Length, Digest, Last-Modified.
async fn post_301_302_303_strips_explicit_content_headers(client: impl HttpClient) {
    for status in [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::SEE_OTHER,
    ] {
        let (server, hops) = spawn_recording_server(move |path| {
            if path == "/start" {
                (status, Some("/dst"))
            } else {
                (StatusCode::OK, None)
            }
        });

        let mut req = client
            .post(&format!("http://{}/start", server.addr))
            .unwrap()
            .body("hello");
        for (name, value) in explicit_content_header_pairs() {
            req = req.header(name, value);
        }

        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(server.counter.requests(), 2);

        let hops = hops.lock().unwrap();
        assert_eq!(hops.len(), 2);

        assert_eq!(hops[0].method, Method::POST);
        assert_eq!(hops[0].path, "/start");
        assert_eq!(hops[0].body, Bytes::from_static(b"hello"));
        assert_hop_has_all_content_headers(&hops[0], &format!("{status} hop 1"));

        assert_eq!(hops[1].method, Method::GET);
        assert_eq!(hops[1].path, "/dst");
        assert!(hops[1].body.is_empty(), "{status} hop 2 body must be empty");
        assert_hop_stripped_content_headers(&hops[1], &format!("{status} hop 2"));
    }
}

//= references/rfc/rfc9110.txt#section-15.4
//= reason=Contrast case: 307/308 preserve method and body, so content-specific headers stay intact.
//# 5.  If the request method has been changed to GET or HEAD, remove
//#     content-specific header fields, including (but not limited to)
//#     Content-Encoding, Content-Language, Content-Location,
//#     Content-Type, Content-Length, Digest, Last-Modified.
async fn post_307_308_preserves_content_headers(client: impl HttpClient) {
    for status in [
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let (server, hops) = spawn_recording_server(move |path| {
            if path == "/start" {
                (status, Some("/dst"))
            } else {
                (StatusCode::OK, None)
            }
        });

        let mut req = client
            .post(&format!("http://{}/start", server.addr))
            .unwrap()
            .body("hello");
        for (name, value) in explicit_content_header_pairs() {
            req = req.header(name, value);
        }

        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(server.counter.requests(), 2);

        let hops = hops.lock().unwrap();
        assert_eq!(hops.len(), 2);

        assert_eq!(hops[0].method, Method::POST);
        assert_eq!(hops[0].path, "/start");
        assert_eq!(hops[0].body, Bytes::from_static(b"hello"));
        assert_hop_has_all_content_headers(&hops[0], &format!("{status} hop 1"));

        assert_eq!(hops[1].method, Method::POST);
        assert_eq!(hops[1].path, "/dst");
        assert_eq!(hops[1].body, Bytes::from_static(b"hello"));
        assert_hop_has_all_content_headers(&hops[1], &format!("{status} hop 2"));
    }
}

async fn post_303_then_307_chain_strips_content_headers(client: impl HttpClient) {
    let (server, hops) = spawn_recording_server(|path| match path {
        "/start" => (StatusCode::SEE_OTHER, Some("/mid")),
        "/mid" => (StatusCode::TEMPORARY_REDIRECT, Some("/final")),
        _ => (StatusCode::OK, None),
    });

    let mut req = client
        .post(&format!("http://{}/start", server.addr))
        .unwrap()
        .body("hello");
    for (name, value) in explicit_content_header_pairs() {
        req = req.header(name, value);
    }

    let resp = req.send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(server.counter.requests(), 3);

    let hops = hops.lock().unwrap();
    assert_eq!(hops.len(), 3);

    assert_eq!(hops[0].method, Method::POST);
    assert_eq!(hops[0].path, "/start");
    assert_eq!(hops[0].body, Bytes::from_static(b"hello"));
    assert_hop_has_all_content_headers(&hops[0], "303->307 hop 1");

    assert_eq!(hops[1].method, Method::GET);
    assert_eq!(hops[1].path, "/mid");
    assert!(hops[1].body.is_empty());
    assert_hop_stripped_content_headers(&hops[1], "303->307 hop 2");

    assert_eq!(hops[2].method, Method::GET);
    assert_eq!(hops[2].path, "/final");
    assert!(hops[2].body.is_empty());
    assert_hop_stripped_content_headers(&hops[2], "303->307 hop 3");
}

//= references/rfc/rfc9110.txt#section-15.4
//# 5.  If the request method has been changed to GET or HEAD, remove
//#     content-specific header fields, including (but not limited to)
//#     Content-Encoding, Content-Language, Content-Location,
//#     Content-Type, Content-Length, Digest, Last-Modified.
async fn assert_post_303_strips_default_content_headers(client: impl HttpClient) {
    let (server, hops) = spawn_recording_server(|path| {
        if path == "/start" {
            (StatusCode::SEE_OTHER, Some("/dst"))
        } else {
            (StatusCode::OK, None)
        }
    });

    let resp = client
        .post(&format!("http://{}/start", server.addr))
        .unwrap()
        .body("hello")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(server.counter.requests(), 2);

    let hops = hops.lock().unwrap();
    assert_eq!(hops.len(), 2);
    assert_eq!(hops[0].method, Method::POST);
    assert_eq!(hops[0].path, "/start");
    assert_eq!(hops[0].body, Bytes::from_static(b"hello"));
    assert_hop_has_all_content_headers(&hops[0], "default headers hop 1");

    assert_eq!(hops[1].method, Method::GET);
    assert_eq!(hops[1].path, "/dst");
    assert!(hops[1].body.is_empty());
    assert_hop_stripped_content_headers(&hops[1], "default headers hop 2");
}

async fn assert_post_303_with_redirect_policy_none(client: impl HttpClient) {
    let (server, hops) = spawn_recording_server(|path| {
        if path == "/start" {
            (StatusCode::SEE_OTHER, Some("/dst"))
        } else {
            (StatusCode::OK, None)
        }
    });

    let mut req = client
        .post(&format!("http://{}/start", server.addr))
        .unwrap()
        .body("hello");
    for (name, value) in explicit_content_header_pairs() {
        req = req.header(name, value);
    }

    let resp = req.send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get(LOCATION).map(HeaderValue::as_bytes),
        Some(b"/dst".as_slice())
    );
    assert_eq!(server.counter.requests(), 1);

    let hops = hops.lock().unwrap();
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].method, Method::POST);
    assert_eq!(hops[0].path, "/start");
    assert_eq!(hops[0].body, Bytes::from_static(b"hello"));
    assert_hop_has_all_content_headers(&hops[0], "policy none hop 1");
}

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! send_content_header_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use super::super::super::{
                    HeaderMap,
                    RedirectPolicy,
                    RuntimeCompletion,
                    assert_post_303_strips_default_content_headers,
                    assert_post_303_with_redirect_policy_none,
                    explicit_content_header_pairs,
                };

                aioduct_test_support::native_client_cases!(
                    $runtime,
                    $client;
                    post_301_302_303_strips_explicit_content_headers,
                    post_307_308_preserves_content_headers,
                    post_303_then_307_chain_strips_content_headers,
                );

                #[test]
                fn post_303_strips_default_content_headers() {
                    aioduct::runtime::$runtime::block_on(async {
                        let default_headers = HeaderMap::from_iter(explicit_content_header_pairs());
                        let client = aioduct::$client::builder()
                            .default_headers(default_headers)
                            .build()
                            .unwrap();
                        assert_post_303_strips_default_content_headers(client).await;
                    })
                    .unwrap();
                }

                #[test]
                fn post_303_with_redirect_policy_none_has_no_second_hop() {
                    aioduct::runtime::$runtime::block_on(async {
                        let client = aioduct::$client::builder()
                            .redirect_policy(RedirectPolicy::none())
                            .build()
                            .unwrap();
                        assert_post_303_with_redirect_policy_none(client).await;
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    send_content_header_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    send_content_header_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    mod compio {
        mod core {
            use super::super::super::{
                HeaderMap, RedirectPolicy, RuntimeCompletion,
                assert_post_303_strips_default_content_headers,
                assert_post_303_with_redirect_policy_none, explicit_content_header_pairs,
            };

            aioduct_test_support::native_client_cases!(
                CompioRuntime,
                CompioClient;
                post_301_302_303_strips_explicit_content_headers,
                post_307_308_preserves_content_headers,
                post_303_then_307_chain_strips_content_headers,
            );

            #[test]
            fn post_303_strips_default_content_headers() {
                aioduct::runtime::CompioRuntime::block_on(async {
                    let default_headers = HeaderMap::from_iter(explicit_content_header_pairs());
                    let client = aioduct::CompioClient::builder()
                        .default_headers(default_headers)
                        .build_local()
                        .unwrap();
                    assert_post_303_strips_default_content_headers(client).await;
                })
                .unwrap();
            }

            #[test]
            fn post_303_with_redirect_policy_none_has_no_second_hop() {
                aioduct::runtime::CompioRuntime::block_on(async {
                    let client = aioduct::CompioClient::builder()
                        .redirect_policy(RedirectPolicy::none())
                        .build_local()
                        .unwrap();
                    assert_post_303_with_redirect_policy_none(client).await;
                })
                .unwrap();
            }
        }
    }
}
