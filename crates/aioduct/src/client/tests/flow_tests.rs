use http::header::{
    CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_LOCATION, CONTENT_TYPE, HeaderName,
    HeaderValue, LAST_MODIFIED,
};

use super::super::request_flow::RedirectReplayBody;
use super::super::*;
#[cfg(feature = "rustls")]
use super::builder_tests::install_crypto;
use crate::redirect::RedirectAuthContext;
use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};
#[cfg(all(feature = "http3", feature = "rustls"))]
#[tokio::test]
async fn builder_http3_enable_then_disable() {
    install_crypto();
    let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::with_webpki_roots())
        .http3(crate::Http3Mode::Strict)
        .http3(crate::Http3Mode::Disabled)
        .build()
        .unwrap();
    assert_eq!(client.inner.core.h3_mode, crate::Http3Mode::Disabled);
    assert!(client.inner.h3_endpoint.is_none());
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[tokio::test]
async fn builder_alt_svc_h3_enable_creates_endpoint() {
    install_crypto();
    let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::with_webpki_roots())
        .http3(crate::Http3Mode::AltSvc)
        .build()
        .unwrap();
    assert_eq!(client.inner.core.h3_mode, crate::Http3Mode::AltSvc);
    assert!(
        client.inner.h3_endpoint.is_some(),
        "Http3Mode::AltSvc should create an h3 endpoint for opportunistic upgrade"
    );
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[tokio::test]
async fn builder_alt_svc_h3_disable_clears_endpoint_without_prefer() {
    install_crypto();
    let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::with_webpki_roots())
        .http3(crate::Http3Mode::AltSvc)
        .http3(crate::Http3Mode::Disabled)
        .build()
        .unwrap();
    assert!(
        client.inner.h3_endpoint.is_none(),
        "Http3Mode::Disabled should remove the endpoint"
    );
    assert_eq!(client.inner.core.h3_mode, crate::Http3Mode::Disabled);
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[tokio::test]
async fn builder_http3_enable_sets_prefer_and_endpoint() {
    install_crypto();
    let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::with_webpki_roots())
        .http3(crate::Http3Mode::Strict)
        .build()
        .unwrap();
    assert_eq!(client.inner.core.h3_mode, crate::Http3Mode::Strict);
    assert!(client.inner.h3_endpoint.is_some());
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[tokio::test]
async fn builder_http3_0rtt_enables_for_any_setter_order_and_is_noop_without_h3() {
    install_crypto();
    let after_http3 = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::with_webpki_roots())
        .http3(crate::Http3Mode::Strict)
        .h3_zero_rtt(true)
        .build()
        .expect("http3(Strict) followed by h3_zero_rtt(true) should succeed");
    assert!(
        after_http3
            .inner
            .h3_endpoint
            .as_ref()
            .is_some_and(crate::h3_transport::Endpoints::has_zero_rtt)
    );

    let before_http3 = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::with_webpki_roots())
        .h3_zero_rtt(true)
        .http3(crate::Http3Mode::Strict)
        .build()
        .expect("h3_zero_rtt(true) followed by http3(Strict) should succeed");
    assert!(
        before_http3
            .inner
            .h3_endpoint
            .as_ref()
            .is_some_and(crate::h3_transport::Endpoints::has_zero_rtt)
    );

    let with_alt_svc = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::with_webpki_roots())
        .http3(crate::Http3Mode::AltSvc)
        .h3_zero_rtt(true)
        .build()
        .expect("http3(AltSvc) + h3_zero_rtt(true) should succeed");
    assert!(
        with_alt_svc
            .inner
            .h3_endpoint
            .as_ref()
            .is_some_and(crate::h3_transport::Endpoints::has_zero_rtt)
    );

    let without_h3 = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::with_webpki_roots())
        .h3_zero_rtt(true)
        .build()
        .expect("h3_zero_rtt(true) without HTTP/3 enabled should be a clean no-op");
    assert!(without_h3.inner.h3_endpoint.is_none());
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[test]
fn builder_http3_prefer_sets_prefer_mode_and_endpoint() {
    install_crypto();
    let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::with_webpki_roots())
        .http3(crate::Http3Mode::Prefer)
        .build()
        .unwrap();
    assert_eq!(client.inner.core.h3_mode, crate::Http3Mode::Prefer);
    assert!(client.inner.h3_endpoint.is_some());
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[tokio::test]
async fn builder_http3_without_explicit_tls_uses_default_webpki() {
    install_crypto();
    // http3(Strict) without calling .tls() first succeeds using default WebPKI roots.
    let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .http3(crate::Http3Mode::Strict)
        .build()
        .expect("http3(Strict) without explicit .tls() should use default WebPKI roots");
    assert!(client.inner.h3_endpoint.is_some());
    assert_eq!(client.inner.core.h3_mode, crate::Http3Mode::Strict);
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[tokio::test]
async fn builder_h3_zero_rtt_can_be_disabled_before_build() {
    install_crypto();
    let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .tls(crate::tls::RustlsConnector::with_webpki_roots())
        .http3(crate::Http3Mode::Strict)
        .h3_zero_rtt(true)
        .h3_zero_rtt(false)
        .build()
        .unwrap();
    assert!(client.inner.h3_endpoint.is_some());
}

// ── process_redirect tests ──────────────────────────────────────────

fn make_redirect_response(status: StatusCode, location: &str) -> crate::response::Response {
    use http_body_util::BodyExt;
    let http_resp = http::Response::builder()
        .status(status)
        .header(http::header::LOCATION, location)
        .body(crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
        ))
        .unwrap();
    crate::response::Response::<crate::response::ResponseBody>::from_boxed(
        http_resp,
        "http://origin.com/".parse().unwrap(),
    )
}

fn make_test_core() -> HttpEngineCore<crate::body::BoxBodySend> {
    let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .build()
        .unwrap();
    client.into_inner_for_test().core
}

//= references/rfc/rfc9110.txt#section-15.4.2
//= type=test
//# For historical reasons, a user agent MAY change the
//# |  request method from POST to GET for the subsequent request.
#[test]
fn process_redirect_301_changes_method_to_get() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::MOVED_PERMANENTLY, "http://origin.com/new");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    let result = core
        .process_redirect(
            &resp,
            &uri,
            Method::POST,
            RedirectReplayBody::Buffered(bytes::Bytes::from_static(b"payload")),
            &mut headers,
            None,
        )
        .unwrap();
    let (next_uri, next_method, next_body, _frag) = result.unwrap();
    assert_eq!(next_uri.path(), "/new");
    assert_eq!(next_method, Method::GET);
    assert!(next_body.is_none());
}

//= references/rfc/rfc9110.txt#section-15.4.3
//= type=test
//# For historical reasons, a user agent MAY change the
//# |  request method from POST to GET for the subsequent request.
#[test]
fn process_redirect_302_changes_method_to_get() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::FOUND, "http://origin.com/found");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    let result = core
        .process_redirect(
            &resp,
            &uri,
            Method::POST,
            RedirectReplayBody::Buffered(bytes::Bytes::from_static(b"payload")),
            &mut headers,
            None,
        )
        .unwrap();
    let (next_uri, next_method, next_body, _frag) = result.unwrap();
    assert_eq!(next_uri.path(), "/found");
    assert_eq!(next_method, Method::GET);
    assert!(next_body.is_none());
}

//= references/rfc/rfc9110.txt#section-15.4.4
//= type=test
//# A user agent can perform
//# a retrieval request targeting that URI (a GET or HEAD request if
//# using HTTP), which might also be redirected, and present the eventual
//# result as an answer to the original request.
#[test]
fn process_redirect_303_changes_method_to_get() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::SEE_OTHER, "http://origin.com/see");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    let result = core
        .process_redirect(
            &resp,
            &uri,
            Method::POST,
            RedirectReplayBody::Empty,
            &mut headers,
            None,
        )
        .unwrap();
    let (_, next_method, next_body, _frag) = result.unwrap();
    assert_eq!(next_method, Method::GET);
    assert!(next_body.is_none());
}

#[test]
fn process_redirect_301_302_preserves_non_post_method_body_and_content_headers() {
    let core = make_test_core();
    let uri: Uri = "http://origin.com/old".parse().unwrap();

    for status in [StatusCode::MOVED_PERMANENTLY, StatusCode::FOUND] {
        for method in [Method::PUT, Method::DELETE, Method::PATCH] {
            let resp = make_redirect_response(status, "http://origin.com/next");
            let mut headers = make_content_header_map();
            let body = bytes::Bytes::from_static(b"hello");

            let (_, next_method, next_body, _) = core
                .process_redirect(
                    &resp,
                    &uri,
                    method.clone(),
                    RedirectReplayBody::Buffered(body),
                    &mut headers,
                    None,
                )
                .unwrap()
                .unwrap();
            assert_eq!(
                next_method, method,
                "{status} must preserve non-POST method {method}"
            );
            assert!(
                next_body.is_some(),
                "{status} must preserve buffered body for {method}"
            );
            for kept in &RFC9110_CONTENT_HEADERS {
                assert!(
                    headers.contains_key(kept),
                    "{status} {method}: expected {kept} to be preserved"
                );
            }
        }
    }
}

#[test]
fn process_redirect_301_302_rejects_one_shot_non_post_body() {
    let core = make_test_core();
    let uri: Uri = "http://origin.com/old".parse().unwrap();

    for status in [StatusCode::MOVED_PERMANENTLY, StatusCode::FOUND] {
        let resp = make_redirect_response(status, "http://origin.com/next");
        let mut headers = HeaderMap::new();

        let err = core
            .process_redirect(
                &resp,
                &uri,
                Method::PUT,
                RedirectReplayBody::OneShot,
                &mut headers,
                None,
            )
            .unwrap_err();
        match err {
            crate::error::AioductError::Redirect(msg) => {
                assert!(
                    msg.contains("cannot replay"),
                    "{status}: expected 'cannot replay' error, got: {msg}"
                );
            }
            other => panic!("{status}: expected Redirect error, got {other:?}"),
        }
    }
}

#[test]
fn process_redirect_301_302_307_308_allows_bodyless_non_get_methods() {
    let core = make_test_core();
    let uri: Uri = "http://origin.com/old".parse().unwrap();

    for status in [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        for method in [Method::DELETE, Method::PUT, Method::OPTIONS] {
            let resp = make_redirect_response(status, "http://origin.com/next");
            let mut headers = HeaderMap::new();

            let (_, next_method, next_body, _) = core
                .process_redirect(
                    &resp,
                    &uri,
                    method.clone(),
                    RedirectReplayBody::Empty,
                    &mut headers,
                    None,
                )
                .unwrap()
                .unwrap();
            assert_eq!(next_method, method, "{status} {method}");
            assert!(next_body.is_none(), "{status} {method}");
        }
    }

    for status in [
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let resp = make_redirect_response(status, "http://origin.com/next");
        let mut headers = HeaderMap::new();

        let (_, next_method, next_body, _) = core
            .process_redirect(
                &resp,
                &uri,
                Method::POST,
                RedirectReplayBody::Empty,
                &mut headers,
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(next_method, Method::POST, "{status} bodyless POST");
        assert!(next_body.is_none(), "{status} bodyless POST");
    }
}

#[test]
fn process_redirect_303_converts_put_and_delete_to_get_and_strips_content_headers() {
    let core = make_test_core();
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let content_disposition = HeaderName::from_static("content-disposition");
    let custom = HeaderName::from_static("x-custom");

    for method in [Method::PUT, Method::DELETE, Method::PATCH] {
        let resp = make_redirect_response(StatusCode::SEE_OTHER, "http://origin.com/next");
        let mut headers = make_content_header_map();
        headers.insert(
            content_disposition.clone(),
            HeaderValue::from_static("inline"),
        );
        headers.insert(custom.clone(), HeaderValue::from_static("keep"));
        let body = bytes::Bytes::from_static(b"hello");

        let (_, next_method, next_body, _) = core
            .process_redirect(
                &resp,
                &uri,
                method.clone(),
                RedirectReplayBody::Buffered(body),
                &mut headers,
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(next_method, Method::GET, "303 {method} must become GET");
        assert!(next_body.is_none(), "303 {method} must drop body");
        for stripped in &RFC9110_CONTENT_HEADERS {
            assert!(
                !headers.contains_key(stripped),
                "303 {method}: expected {stripped} to be stripped"
            );
        }
        assert_eq!(headers.get(&content_disposition).unwrap(), "inline");
        assert_eq!(headers.get(&custom).unwrap(), "keep");
    }

    let resp = make_redirect_response(StatusCode::SEE_OTHER, "http://origin.com/next");
    let mut headers = HeaderMap::new();
    let (_, next_method, next_body, _) = core
        .process_redirect(
            &resp,
            &uri,
            Method::HEAD,
            RedirectReplayBody::Empty,
            &mut headers,
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(next_method, Method::HEAD);
    assert!(next_body.is_none());
}

const DIGEST_HEADER: HeaderName = HeaderName::from_static("digest");

const RFC9110_CONTENT_HEADERS: [HeaderName; 7] = [
    CONTENT_ENCODING,
    CONTENT_LANGUAGE,
    CONTENT_LOCATION,
    CONTENT_TYPE,
    CONTENT_LENGTH,
    DIGEST_HEADER,
    LAST_MODIFIED,
];

fn make_content_header_map() -> HeaderMap {
    HeaderMap::from_iter([
        (CONTENT_ENCODING, HeaderValue::from_static("identity")),
        (CONTENT_LANGUAGE, HeaderValue::from_static("en")),
        (CONTENT_LOCATION, HeaderValue::from_static("/original")),
        (CONTENT_TYPE, HeaderValue::from_static("text/plain")),
        (CONTENT_LENGTH, HeaderValue::from_static("5")),
        (DIGEST_HEADER, HeaderValue::from_static("sha-256=abc123")),
        (
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        ),
    ])
}

//= references/rfc/rfc9110.txt#section-15.4
//= type=test
//# 5.  If the request method has been changed to GET or HEAD, remove
//#     content-specific header fields, including (but not limited to)
//#     Content-Encoding, Content-Language, Content-Location,
//#     Content-Type, Content-Length, Digest, Last-Modified.
#[test]
fn process_redirect_301_302_303_strips_rfc9110_content_headers_and_keeps_unrelated() {
    let core = make_test_core();
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let content_disposition = HeaderName::from_static("content-disposition");
    let custom = HeaderName::from_static("x-custom");

    for status in [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::SEE_OTHER,
    ] {
        let resp = make_redirect_response(status, "http://origin.com/next");
        let mut headers = make_content_header_map();
        headers.insert(
            content_disposition.clone(),
            HeaderValue::from_static("inline"),
        );
        headers.insert(custom.clone(), HeaderValue::from_static("keep"));

        let (_, next_method, next_body, _) = core
            .process_redirect(
                &resp,
                &uri,
                Method::POST,
                RedirectReplayBody::Empty,
                &mut headers,
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(next_method, Method::GET);
        assert!(next_body.is_none());

        for stripped in &RFC9110_CONTENT_HEADERS {
            assert!(
                !headers.contains_key(stripped),
                "{status}: expected {stripped} to be stripped"
            );
        }
        assert_eq!(headers.get(&content_disposition).unwrap(), "inline");
        assert_eq!(headers.get(&custom).unwrap(), "keep");
    }
}

//= references/rfc/rfc9110.txt#section-15.4
//= type=test
//= reason=Contrast case: 307/308 preserve the method and body, so content-specific headers stay intact.
//# 5.  If the request method has been changed to GET or HEAD, remove
//#     content-specific header fields, including (but not limited to)
//#     Content-Encoding, Content-Language, Content-Location,
//#     Content-Type, Content-Length, Digest, Last-Modified.
#[test]
fn process_redirect_307_308_preserves_content_headers() {
    let core = make_test_core();
    let uri: Uri = "http://origin.com/old".parse().unwrap();

    for status in [
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
    ] {
        let resp = make_redirect_response(status, "http://origin.com/next");
        let mut headers = make_content_header_map();
        let body = bytes::Bytes::from_static(b"hello");

        let (_, next_method, next_body, _) = core
            .process_redirect(
                &resp,
                &uri,
                Method::POST,
                RedirectReplayBody::Buffered(body),
                &mut headers,
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(next_method, Method::POST);
        assert!(next_body.is_some());

        for kept in &RFC9110_CONTENT_HEADERS {
            assert!(
                headers.contains_key(kept),
                "{status}: expected {kept} to be preserved"
            );
        }
    }
}

//= references/rfc/rfc9110.txt#section-15.4.8
//= type=test
//# The 307 (Temporary Redirect) status code indicates that the target
//# resource resides temporarily under a different URI and the user agent
//# MUST NOT change the request method if it performs an automatic
//# redirection to that URI.
#[test]
fn process_redirect_307_preserves_method_and_body() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::TEMPORARY_REDIRECT, "http://origin.com/temp");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();
    let body = bytes::Bytes::from("hello");

    let result = core
        .process_redirect(
            &resp,
            &uri,
            Method::POST,
            RedirectReplayBody::Buffered(body),
            &mut headers,
            None,
        )
        .unwrap();
    let (next_uri, next_method, next_body, _frag) = result.unwrap();
    assert_eq!(next_uri.path(), "/temp");
    assert_eq!(next_method, Method::POST);
    assert!(next_body.is_some(), "body should be replayed on 307");
}

//= references/rfc/rfc9110.txt#section-15.4
//= type=test
//# 307
//# |  (Temporary Redirect) and 308 (Permanent Redirect) [RFC7538]
//# |  were later added to unambiguously indicate method-preserving
//# |  redirects
#[test]
fn process_redirect_308_preserves_method_and_body() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::PERMANENT_REDIRECT, "http://origin.com/perm");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();
    let body = bytes::Bytes::from("data");

    let result = core
        .process_redirect(
            &resp,
            &uri,
            Method::PUT,
            RedirectReplayBody::Buffered(body),
            &mut headers,
            None,
        )
        .unwrap();
    let (_, next_method, next_body, _frag) = result.unwrap();
    assert_eq!(next_method, Method::PUT);
    assert!(next_body.is_some());
}

#[test]
fn process_redirect_307_get_without_body_succeeds() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::TEMPORARY_REDIRECT, "http://origin.com/next");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    // GET without body on 307 should succeed (no body needed)
    let result = core
        .process_redirect(
            &resp,
            &uri,
            Method::GET,
            RedirectReplayBody::Empty,
            &mut headers,
            None,
        )
        .unwrap();
    let (_, next_method, next_body, _frag) = result.unwrap();
    assert_eq!(next_method, Method::GET);
    assert!(next_body.is_none());
}

#[test]
fn process_redirect_307_head_without_body_succeeds() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::TEMPORARY_REDIRECT, "http://origin.com/next");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    let result = core
        .process_redirect(
            &resp,
            &uri,
            Method::HEAD,
            RedirectReplayBody::Empty,
            &mut headers,
            None,
        )
        .unwrap();
    let (_, next_method, _, _frag) = result.unwrap();
    assert_eq!(next_method, Method::HEAD);
}

#[test]
fn process_redirect_307_one_shot_post_fails() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::TEMPORARY_REDIRECT, "http://origin.com/next");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    // POST with a one-shot streaming body on 307 cannot be replayed.
    let result = core.process_redirect(
        &resp,
        &uri,
        Method::POST,
        RedirectReplayBody::OneShot,
        &mut headers,
        None,
    );
    let err = result.unwrap_err();
    match err {
        crate::error::AioductError::Redirect(msg) => {
            assert!(
                msg.contains("cannot replay"),
                "expected 'cannot replay' error, got: {msg}"
            );
        }
        other => panic!("expected Redirect error, got {other:?}"),
    }
}

#[test]
fn process_redirect_unexpected_status_returns_error() {
    use http_body_util::BodyExt;
    let core = make_test_core();
    // Use a status that is not a redirect (e.g., 299 or 305)
    let http_resp = http::Response::builder()
        .status(StatusCode::from_u16(305).unwrap())
        .header(http::header::LOCATION, "http://origin.com/proxy")
        .body(crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
        ))
        .unwrap();
    let resp = crate::response::Response::<crate::response::ResponseBody>::from_boxed(
        http_resp,
        "http://origin.com/".parse().unwrap(),
    );
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    let result = core.process_redirect(
        &resp,
        &uri,
        Method::GET,
        RedirectReplayBody::Empty,
        &mut headers,
        None,
    );
    let err = result.unwrap_err();
    match err {
        crate::error::AioductError::Redirect(msg) => {
            assert!(
                msg.contains("unexpected redirect status"),
                "expected 'unexpected redirect status', got: {msg}"
            );
        }
        other => panic!("expected Redirect error, got {other:?}"),
    }
}

#[test]
fn process_redirect_cross_origin_strips_sensitive_headers() {
    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .sensitive_header(http::header::HeaderName::from_static("x-api-key"))
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;
    let resp = make_redirect_response(StatusCode::FOUND, "http://other.com/new");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(http::header::AUTHORIZATION, "Bearer token".parse().unwrap());
    headers.insert(http::header::COOKIE, "session=abc".parse().unwrap());
    headers.insert(
        http::header::HeaderName::from_static("x-api-key"),
        "secret".parse().unwrap(),
    );

    let result = core
        .process_redirect(
            &resp,
            &uri,
            Method::GET,
            RedirectReplayBody::Empty,
            &mut headers,
            None,
        )
        .unwrap();
    assert!(result.is_some());
    // Sensitive headers should be stripped on cross-origin redirect
    assert!(
        headers.get(http::header::AUTHORIZATION).is_none(),
        "Authorization should be stripped"
    );
    assert!(
        headers.get(http::header::COOKIE).is_none(),
        "Cookie should be stripped"
    );
    assert!(
        headers
            .get(http::header::HeaderName::from_static("x-api-key"))
            .is_none(),
        "custom sensitive header should be stripped"
    );
}

#[test]
fn process_redirect_same_origin_preserves_sensitive_headers() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::FOUND, "http://origin.com/new");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(http::header::AUTHORIZATION, "Bearer token".parse().unwrap());

    let result = core
        .process_redirect(
            &resp,
            &uri,
            Method::GET,
            RedirectReplayBody::Empty,
            &mut headers,
            None,
        )
        .unwrap();
    assert!(result.is_some());
    // Same-origin redirect should keep Authorization
    assert!(
        headers.get(http::header::AUTHORIZATION).is_some(),
        "Authorization should be preserved on same-origin redirect"
    );
}

#[test]
fn process_redirect_rewrites_existing_host_header() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::FOUND, "http://newhost.com/path");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(http::header::HOST, "origin.com".parse().unwrap());

    let result = core
        .process_redirect(
            &resp,
            &uri,
            Method::GET,
            RedirectReplayBody::Empty,
            &mut headers,
            None,
        )
        .unwrap();
    let (next_uri, _, _, _frag) = result.unwrap();
    assert_eq!(next_uri.host(), Some("newhost.com"));
    // Host header should be set to new authority
    assert_eq!(headers.get(http::header::HOST).unwrap(), "newhost.com");
}

#[test]
fn process_redirect_with_referer_enabled() {
    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .referer(true)
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;
    let resp = make_redirect_response(StatusCode::FOUND, "http://origin.com/new");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    let _ = core
        .process_redirect(
            &resp,
            &uri,
            Method::GET,
            RedirectReplayBody::Empty,
            &mut headers,
            None,
        )
        .unwrap();
    // Referer should be set to the current URI
    let referer = headers
        .get(http::header::REFERER)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        referer.contains("origin.com/old"),
        "Referer should contain the previous URI, got: {referer}"
    );
}

#[test]
fn process_redirect_missing_location_returns_error() {
    use http_body_util::BodyExt;
    let core = make_test_core();
    // Response without Location header
    let http_resp = http::Response::builder()
        .status(StatusCode::FOUND)
        .body(crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
        ))
        .unwrap();
    let resp = crate::response::Response::<crate::response::ResponseBody>::from_boxed(
        http_resp,
        "http://origin.com/".parse().unwrap(),
    );
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    let result = core.process_redirect(
        &resp,
        &uri,
        Method::GET,
        RedirectReplayBody::Empty,
        &mut headers,
        None,
    );
    let err = result.unwrap_err();
    match err {
        crate::error::AioductError::Redirect(msg) => {
            assert!(msg.contains("Location"), "got: {msg}");
        }
        other => panic!("expected Redirect error, got {other:?}"),
    }
}

// ── prepare_request_headers tests ───────────────────────────────────

#[test]
fn prepare_request_headers_applies_cookies() {
    let jar = crate::cookie::CookieJar::new();
    let mut cookie_headers = http::HeaderMap::new();
    cookie_headers.insert(
        http::header::SET_COOKIE,
        "session=abc123; Path=/".parse().unwrap(),
    );
    jar.store_from_response("example.com", "/", &cookie_headers);

    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .cookie_jar(jar)
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;

    let uri: Uri = "http://example.com/page".parse().unwrap();
    let mut headers = HeaderMap::new();
    core.prepare_request_headers_tracking(&uri, None, RedirectAuthContext::default(), &mut headers);

    let cookie_header = headers.get(http::header::COOKIE).unwrap().to_str().unwrap();
    assert!(
        cookie_header.contains("session=abc123"),
        "expected cookie in header, got: {cookie_header}"
    );
}

#[test]
fn refresh_replay_headers_replaces_only_the_previous_jar_cookie() {
    let jar = crate::cookie::CookieJar::new();
    let mut first_response = http::HeaderMap::new();
    first_response.insert(
        http::header::SET_COOKIE,
        "session=old; Path=/".parse().unwrap(),
    );
    jar.store_from_response("example.com", "/", &first_response);

    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .cookie_jar(jar.clone())
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;
    let uri: Uri = "http://example.com/page".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(http::header::COOKIE, "caller=preserved".parse().unwrap());
    let previous = core
        .prepare_request_headers_tracking(&uri, None, RedirectAuthContext::default(), &mut headers)
        .unwrap();

    let mut redirected_response = http::HeaderMap::new();
    redirected_response.insert(
        http::header::SET_COOKIE,
        "session=new; Path=/".parse().unwrap(),
    );
    jar.store_from_response("example.com", "/", &redirected_response);

    let current = core
        .refresh_replay_headers(
            &uri,
            None,
            RedirectAuthContext::default(),
            Some(&previous),
            &mut headers,
        )
        .unwrap();
    assert_eq!(current, "session=new");
    assert_eq!(
        headers.get(http::header::COOKIE).unwrap(),
        "caller=preserved; session=new"
    );
}

#[test]
fn prepare_request_headers_defers_host_until_protocol_is_known() {
    let core = make_test_core();
    let uri: Uri = "http://example.com:8080/path".parse().unwrap();
    let mut headers = HeaderMap::new();

    core.prepare_request_headers_tracking(&uri, None, RedirectAuthContext::default(), &mut headers);

    assert!(!headers.contains_key(http::header::HOST));
}

#[test]
fn prepare_request_headers_does_not_overwrite_existing_host() {
    let core = make_test_core();
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(http::header::HOST, "custom-host.com".parse().unwrap());

    core.prepare_request_headers_tracking(&uri, None, RedirectAuthContext::default(), &mut headers);

    assert_eq!(headers.get(http::header::HOST).unwrap(), "custom-host.com");
}

#[test]
fn prepare_request_headers_no_cookie_jar_is_noop() {
    let core = make_test_core();
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(http::header::HOST, "already-set".parse().unwrap());

    core.prepare_request_headers_tracking(&uri, None, RedirectAuthContext::default(), &mut headers);

    assert!(headers.get(http::header::COOKIE).is_none());
    assert_eq!(headers.get(http::header::HOST).unwrap(), "already-set");
}

// ── post_execute tests ──────────────────────────────────────────────

#[test]
fn post_execute_done_on_non_redirect() {
    use http_body_util::BodyExt;
    let core = make_test_core();
    let http_resp = http::Response::builder()
        .status(StatusCode::OK)
        .body(crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
        ))
        .unwrap();
    let resp = crate::response::Response::<crate::response::ResponseBody>::from_boxed(
        http_resp,
        "http://example.com/".parse().unwrap(),
    );
    let uri: Uri = "http://example.com/page".parse().unwrap();
    let mut headers = HeaderMap::new();

    let action = core
        .post_execute(
            &resp,
            &Method::GET,
            &uri,
            &mut headers,
            RedirectReplayBody::Empty,
            None,
        )
        .unwrap();
    assert!(matches!(
        action,
        super::request_flow::PostExecuteAction::Done
    ));
}

#[test]
fn post_execute_done_on_not_modified() {
    use http_body_util::BodyExt;
    let http_resp = http::Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .body(crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
        ))
        .unwrap();
    let resp = crate::response::Response::<crate::response::ResponseBody>::from_boxed(
        http_resp,
        "http://example.com/".parse().unwrap(),
    );
    let core = make_test_core();
    let uri: Uri = "http://example.com/page".parse().unwrap();
    let mut headers = HeaderMap::new();

    let action = core
        .post_execute(
            &resp,
            &Method::GET,
            &uri,
            &mut headers,
            RedirectReplayBody::Empty,
            None,
        )
        .unwrap();
    assert!(matches!(
        action,
        super::request_flow::PostExecuteAction::Done
    ));
}

#[test]
fn post_execute_redirect_on_302() {
    let core = make_test_core();
    let resp = make_redirect_response(StatusCode::FOUND, "http://example.com/new");
    let uri: Uri = "http://example.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    let action = core
        .post_execute(
            &resp,
            &Method::GET,
            &uri,
            &mut headers,
            RedirectReplayBody::Empty,
            None,
        )
        .unwrap();
    match action {
        super::request_flow::PostExecuteAction::Redirect {
            uri,
            method,
            body,
            fragment: _,
        } => {
            assert_eq!(uri.path(), "/new");
            assert_eq!(method, Method::GET);
            assert!(body.is_none());
        }
        super::request_flow::PostExecuteAction::Done => {
            panic!("expected Redirect action");
        }
    }
}

#[test]
fn post_execute_stores_cookies_and_learns_hsts() {
    let jar = crate::cookie::CookieJar::new();
    let store = crate::hsts::HstsStore::new();

    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .cookie_jar(jar.clone())
        .system_hsts(store.clone())
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;

    use http_body_util::BodyExt;
    let http_resp = http::Response::builder()
        .status(StatusCode::OK)
        .header(http::header::SET_COOKIE, "token=xyz; Path=/")
        .header("strict-transport-security", "max-age=31536000")
        .body(crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
        ))
        .unwrap();
    let resp = crate::response::Response::<crate::response::ResponseBody>::from_boxed(
        http_resp,
        "https://secure.example.com/api".parse().unwrap(),
    );

    let uri: Uri = "https://secure.example.com/api".parse().unwrap();
    let mut headers = HeaderMap::new();

    let action = core
        .post_execute(
            &resp,
            &Method::GET,
            &uri,
            &mut headers,
            RedirectReplayBody::Empty,
            None,
        )
        .unwrap();
    assert!(matches!(
        action,
        super::request_flow::PostExecuteAction::Done
    ));

    assert!(
        store.should_upgrade("secure.example.com"),
        "HSTS should be learned from response"
    );

    let mut cookie_headers = HeaderMap::new();
    jar.apply_to_request("secure.example.com", true, "/", None, &mut cookie_headers);
    let cookie_val = cookie_headers
        .get(http::header::COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        cookie_val.contains("token=xyz"),
        "cookie should be stored from response, got: {cookie_val}"
    );
}

//= references/rfc/rfc6797.txt#section-8.1
//= type=test
//# If an HTTP response is received over insecure transport, the UA
//# MUST ignore any present STS header field(s).
#[test]
fn post_execute_ignores_hsts_over_insecure_http() {
    let store = crate::hsts::HstsStore::new();
    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .system_hsts(store.clone())
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;

    use http_body_util::BodyExt;
    let http_resp = http::Response::builder()
        .status(StatusCode::OK)
        .header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        )
        .body(crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
        ))
        .unwrap();
    let uri: Uri = "http://insecure.example.com/api".parse().unwrap();
    let resp = crate::response::Response::<crate::response::ResponseBody>::from_boxed(
        http_resp,
        uri.clone(),
    );
    let mut headers = HeaderMap::new();

    let action = core
        .post_execute(
            &resp,
            &Method::GET,
            &uri,
            &mut headers,
            RedirectReplayBody::Empty,
            None,
        )
        .unwrap();
    assert!(matches!(
        action,
        super::request_flow::PostExecuteAction::Done
    ));
    assert!(
        !store.should_upgrade("insecure.example.com"),
        "HSTS header received over plain HTTP must be ignored"
    );
}

#[test]
fn post_execute_invalidates_cache_on_non_safe_method() {
    let cache = crate::cache::HttpCache::new();

    let status = StatusCode::OK;
    let mut resp_headers = http::HeaderMap::new();
    resp_headers.insert(http::header::CACHE_CONTROL, "max-age=3600".parse().unwrap());
    cache.store(
        &Method::GET,
        &"http://example.com/data".parse().unwrap(),
        status,
        &resp_headers,
        &bytes::Bytes::from("cached"),
        &HeaderMap::new(),
    );

    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .system_cache(cache.clone())
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;

    use http_body_util::BodyExt;
    let http_resp = http::Response::builder()
        .status(StatusCode::OK)
        .body(crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
        ))
        .unwrap();
    let resp = crate::response::Response::<crate::response::ResponseBody>::from_boxed(
        http_resp,
        "http://example.com/data".parse().unwrap(),
    );
    let uri: Uri = "http://example.com/data".parse().unwrap();
    let mut headers = HeaderMap::new();

    let _ = core
        .post_execute(
            &resp,
            &Method::POST,
            &uri,
            &mut headers,
            RedirectReplayBody::Empty,
            None,
        )
        .unwrap();

    let lookup_headers = HeaderMap::new();
    let result = cache.lookup(&Method::GET, &uri, &lookup_headers);
    assert!(
        matches!(result, crate::cache::CacheLookup::Miss),
        "cache should be invalidated after POST"
    );
}

#[test]
fn post_execute_redirect_applies_hsts_upgrade() {
    let store = crate::hsts::HstsStore::new();
    let mut sts_headers = http::HeaderMap::new();
    sts_headers.insert(
        http::header::HeaderName::from_static("strict-transport-security"),
        "max-age=31536000".parse().unwrap(),
    );
    store.store_from_response("target.example.com", &sts_headers);

    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .system_hsts(store)
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;

    let resp = make_redirect_response(StatusCode::FOUND, "http://target.example.com/redirected");
    let uri: Uri = "http://origin.example.com/start".parse().unwrap();
    let mut headers = HeaderMap::new();

    let action = core
        .post_execute(
            &resp,
            &Method::GET,
            &uri,
            &mut headers,
            RedirectReplayBody::Empty,
            None,
        )
        .unwrap();
    match action {
        super::request_flow::PostExecuteAction::Redirect { uri, .. } => {
            assert_eq!(
                uri.scheme_str(),
                Some("https"),
                "redirect target should be HSTS-upgraded to https"
            );
            assert_eq!(uri.host(), Some("target.example.com"));
        }
        _ => panic!("expected Redirect action"),
    }
}

#[test]
fn post_execute_redirect_https_only_rejects_http_target() {
    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .https_only(true)
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;

    let resp = make_redirect_response(StatusCode::FOUND, "http://insecure.com/page");
    let uri: Uri = "https://origin.com/start".parse().unwrap();
    let mut headers = HeaderMap::new();

    let result = core.post_execute(
        &resp,
        &Method::GET,
        &uri,
        &mut headers,
        RedirectReplayBody::Empty,
        None,
    );
    let err = result.unwrap_err();
    assert!(
        matches!(err, crate::error::AioductError::HttpsOnly(_)),
        "expected HttpsOnly error, got: {err:?}"
    );
}

#[test]
fn post_execute_done_when_redirect_policy_none() {
    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .redirect_policy(crate::redirect::RedirectPolicy::none())
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;

    let resp = make_redirect_response(StatusCode::FOUND, "http://origin.com/new");
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    let mut headers = HeaderMap::new();

    let action = core
        .post_execute(
            &resp,
            &Method::GET,
            &uri,
            &mut headers,
            RedirectReplayBody::Empty,
            None,
        )
        .unwrap();
    assert!(
        matches!(action, super::request_flow::PostExecuteAction::Done),
        "should return Done when redirect policy is None"
    );
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn hsts_include_subdomains_end_to_end() {
    use bytes::Bytes;
    use http_body_util::Full;
    use std::convert::Infallible;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    install_crypto();

    let sub_requested = Arc::new(AtomicBool::new(false));
    let sub_requested_clone = sub_requested.clone();

    let (addr, cert_der, _counter) =
        aioduct_test_server::tls::tls_server_with(&[b"http/1.1"], move |req| {
            let sub = sub_requested_clone.clone();
            async move {
                let host = req
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if host.starts_with("sub.") {
                    sub.store(true, Ordering::SeqCst);
                }
                let response = http::Response::builder()
                    .status(200)
                    .header(
                        "strict-transport-security",
                        "max-age=3600; includeSubDomains",
                    )
                    .body(Full::new(Bytes::from("ok")))
                    .unwrap();
                Ok::<_, Infallible>(response)
            }
        })
        .await;

    let cert = crate::tls::Certificate::from_der(cert_der.to_vec());
    let store = crate::hsts::HstsStore::new();

    // Use localhost hostname to match the TLS cert from generate_self_signed
    let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .system_hsts(store.clone())
        .add_root_certificates(&[cert])
        .danger_accept_invalid_hostnames(true)
        .timeout(std::time::Duration::from_secs(5))
        .resolver(move |_request: crate::ResolveRequest| async move { Ok(vec![addr]) })
        .build()
        .unwrap();

    // First request: HTTPS — server returns HSTS header with includeSubDomains
    let resp = client
        .get(&format!("https://localhost:{}/", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "ok");
    assert!(
        store.should_upgrade("localhost"),
        "HSTS should be stored for localhost"
    );
    assert!(
        store.should_upgrade("sub.localhost"),
        "includeSubDomains should cover sub.localhost"
    );

    // Second request: http://sub.localhost should be upgraded to https://
    let resp = client
        .get(&format!("http://sub.localhost:{}/", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "ok");
    assert!(
        sub_requested.load(Ordering::SeqCst),
        "sub.localhost should have been requested (via HTTPS upgrade)"
    );
}

#[test]
fn trace_header_sensitivity_uses_scheme_and_effective_port() {
    let core = make_test_core();
    let uri: Uri = "http://origin.com/old".parse().unwrap();
    for (target, preserved) in [
        ("http://origin.com:80/new", true),
        ("http://origin.com:81/new", false),
        ("https://origin.com/new", false),
    ] {
        let resp = make_redirect_response(StatusCode::FOUND, target);
        let mut headers = HeaderMap::new();
        let mut sensitive = http::HeaderValue::from_static("private-context");
        sensitive.set_sensitive(true);
        headers.insert("baggage", sensitive);
        headers.insert(
            "traceparent",
            http::HeaderValue::from_static("public-context"),
        );
        core.process_redirect(
            &resp,
            &uri,
            Method::GET,
            RedirectReplayBody::Empty,
            &mut headers,
            None,
        )
        .unwrap();
        assert_eq!(headers.contains_key("baggage"), preserved, "{target}");
        assert!(headers.contains_key("traceparent"));
    }
}

//= references/rfc/rfc9110.txt#section-10.1.3
//= type=test
//# A user agent MUST NOT send a Referer header field in an
//# unsecured HTTP request if the referring resource was accessed with a
//# secure protocol.
#[test]
fn process_redirect_strips_referer_on_https_to_http_downgrade_after_prior_hop() {
    for referer_enabled in [true, false] {
        let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
            .referer(referer_enabled)
            .build()
            .unwrap()
            .into_inner_for_test()
            .core;
        let resp = make_redirect_response(StatusCode::FOUND, "http://other.example/plain");
        let uri: Uri = "https://origin.example/step2".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::REFERER,
            HeaderValue::from_static("https://origin.example/secret"),
        );

        let _ = core
            .process_redirect(
                &resp,
                &uri,
                Method::GET,
                RedirectReplayBody::Empty,
                &mut headers,
                None,
            )
            .unwrap();
        assert!(
            !headers.contains_key(http::header::REFERER),
            "Referer must be stripped on HTTPS->HTTP downgrade (referer_enabled={referer_enabled})"
        );
    }
}

#[test]
fn apply_default_headers_with_preserves_multi_value_headers_when_non_empty() {
    let mut defaults = HeaderMap::new();
    defaults.append(
        HeaderName::from_static("x-tag"),
        HeaderValue::from_static("first"),
    );
    defaults.append(
        HeaderName::from_static("x-tag"),
        HeaderValue::from_static("second"),
    );
    let core = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::builder()
        .default_headers(defaults)
        .build()
        .unwrap()
        .into_inner_for_test()
        .core;

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-caller"),
        HeaderValue::from_static("1"),
    );
    core.apply_default_headers_with(&mut headers, true);
    let tags: Vec<&str> = headers
        .get_all("x-tag")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(tags, vec!["first", "second"]);

    // Caller-supplied header still overrides all default values for that name.
    let mut overridden = HeaderMap::new();
    overridden.insert(
        HeaderName::from_static("x-tag"),
        HeaderValue::from_static("custom"),
    );
    core.apply_default_headers_with(&mut overridden, true);
    let tags: Vec<&str> = overridden
        .get_all("x-tag")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(tags, vec!["custom"]);
}

#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
#[tokio::test]
async fn http3_convenience_constructors_configure_endpoint() {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    crate::tls::install_default_crypto_provider();

    let h3_client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::with_http3().unwrap();
    assert_eq!(h3_client.inner.core.h3_mode, crate::Http3Mode::Strict);
    assert!(h3_client.inner.h3_endpoint.is_some());

    let alt_svc_client =
        crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::with_alt_svc_h3().unwrap();
    assert_eq!(alt_svc_client.inner.core.h3_mode, crate::Http3Mode::AltSvc);
    assert!(alt_svc_client.inner.h3_endpoint.is_some());
}
