use super::*;
use crate::body::BoxBodySend;
use http_body_util::BodyExt;

fn empty_body() -> ResponseBody {
    ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
    ))
}

fn make_response(status: u16) -> Response {
    let inner = http::Response::builder()
        .status(status)
        .body(empty_body())
        .unwrap();
    Response::new(inner, "http://example.com".parse().unwrap())
}

#[test]
fn status_returns_correct_code() {
    let resp = make_response(200);
    assert_eq!(resp.status(), StatusCode::OK);
}

#[test]
fn url_returns_request_uri() {
    let resp = make_response(200);
    assert_eq!(resp.url().to_string(), "http://example.com/");
}

#[test]
fn error_for_status_ok_on_2xx() {
    let resp = make_response(200);
    assert!(resp.error_for_status().is_ok());
}

#[test]
fn error_for_status_err_on_4xx() {
    let resp = make_response(404);
    let err = resp.error_for_status().unwrap_err();
    match err {
        AioductError::Status(s) => assert_eq!(s, StatusCode::NOT_FOUND),
        _ => panic!("expected AioductError::Status"),
    }
}

#[test]
fn error_for_status_err_on_5xx() {
    let resp = make_response(500);
    assert!(resp.error_for_status().is_err());
}

#[test]
fn error_for_status_ref_ok_on_2xx() {
    let resp = make_response(200);
    assert!(resp.error_for_status_ref().is_ok());
}

#[test]
fn error_for_status_ref_err_on_4xx() {
    let resp = make_response(403);
    assert!(resp.error_for_status_ref().is_err());
}

fn make_response_with_headers(headers: &[(&str, &str)]) -> Response {
    let mut builder = http::Response::builder();
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    Response::new(
        builder.body(empty_body()).unwrap(),
        "http://example.com".parse().unwrap(),
    )
}

#[test]
fn content_length_present() {
    assert_eq!(
        make_response_with_headers(&[("Content-Length", "42")]).content_length(),
        Some(42)
    );
    assert_eq!(
        make_response_with_headers(&[("Content-Length", "0")]).content_length(),
        Some(0)
    );
    assert_eq!(
        make_response_with_headers(&[("Content-Length", "18446744073709551615")]).content_length(),
        Some(u64::MAX)
    );
}

#[test]
fn content_length_missing() {
    let resp = make_response(200);
    assert_eq!(resp.content_length(), None);
}

#[test]
fn content_length_non_numeric() {
    for value in [
        "abc", "42abc", "42 42", "", "   ", "42,", ",42", "42,,42", "42, , 42",
    ] {
        assert_eq!(
            make_response_with_headers(&[("Content-Length", value)]).content_length(),
            None,
            "accepted invalid Content-Length `{value}`"
        );
    }

    let mut inner = http::Response::builder().body(empty_body()).unwrap();
    inner.headers_mut().insert(
        http::header::CONTENT_LENGTH,
        http::header::HeaderValue::from_bytes(b"\xff").unwrap(),
    );
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    assert_eq!(resp.content_length(), None);
}

#[test]
fn content_length_rejects_signed_and_overflowing_values() {
    for value in ["+42", "-42", "+0", "18446744073709551616"] {
        assert_eq!(
            make_response_with_headers(&[("Content-Length", value)]).content_length(),
            None,
            "accepted non-1*DIGIT or overflowing Content-Length `{value}`"
        );
    }
}

#[test]
fn content_length_trims_ows_and_accepts_identical_duplicates() {
    assert_eq!(
        make_response_with_headers(&[("Content-Length", " 42 ")]).content_length(),
        Some(42)
    );
    assert_eq!(
        make_response_with_headers(&[("Content-Length", "\t42\t")]).content_length(),
        Some(42)
    );
    assert_eq!(
        make_response_with_headers(&[("Content-Length", "42"), ("Content-Length", "42")])
            .content_length(),
        Some(42)
    );
    assert_eq!(
        make_response_with_headers(&[("Content-Length", "042"), ("Content-Length", "42")])
            .content_length(),
        Some(42)
    );
    assert_eq!(
        make_response_with_headers(&[("Content-Length", "42, 42")]).content_length(),
        Some(42)
    );
    assert_eq!(
        make_response_with_headers(&[
            ("Content-Length", " 42 , \t42\t "),
            ("Content-Length", "042"),
        ])
        .content_length(),
        Some(42)
    );
}

#[test]
fn content_length_rejects_conflicting_duplicates() {
    assert_eq!(
        make_response_with_headers(&[("Content-Length", "42"), ("Content-Length", "43")])
            .content_length(),
        None
    );
    assert_eq!(
        make_response_with_headers(&[("Content-Length", "42, 43")]).content_length(),
        None
    );
    assert_eq!(
        make_response_with_headers(&[("Content-Length", "42"), ("Content-Length", "abc")])
            .content_length(),
        None
    );
}

#[test]
fn content_length_is_ignored_when_transfer_encoding_is_present() {
    assert_eq!(
        make_response_with_headers(&[("Transfer-Encoding", "chunked"), ("Content-Length", "42"),])
            .content_length(),
        None
    );
    assert_eq!(
        make_response_with_headers(&[("Transfer-Encoding", "gzip"), ("Content-Length", "42")])
            .content_length(),
        None
    );
}

//= references/rfc/rfc9110.txt#section-14.4
//= type=test
//# The Content-Range header field has no meaning for status codes that
//# do not explicitly describe its semantic.  For this specification,
//# only the 206 (Partial Content) and 416 (Range Not Satisfiable) status
//# codes describe a meaning for Content-Range.
//
//= references/rfc/rfc9110.txt#section-15.3.7
//= type=test
//# A client MUST inspect a 206 response's Content-Type and Content-Range
//# field(s) to determine what parts are enclosed and whether additional
//# requests are needed.
#[test]
fn content_range_enforces_rfc9110_status_and_header_semantics() {
    let satisfied = Response::new(
        http::Response::builder()
            .status(206)
            .header("Content-Range", "bytes 0-9/100")
            .body(empty_body())
            .unwrap(),
        "http://example.com".parse().unwrap(),
    );
    let parsed = satisfied.content_range().unwrap();
    assert_eq!(parsed.byte_range(), Some((0, 9)));
    assert_eq!(parsed.byte_len(), Some(10));
    assert_eq!(parsed.complete_length(), Some(100));
    assert!(!parsed.is_unsatisfied());

    let unsatisfied = Response::new(
        http::Response::builder()
            .status(416)
            .header("Content-Range", "bytes */100")
            .body(empty_body())
            .unwrap(),
        "http://example.com".parse().unwrap(),
    );
    let parsed = unsatisfied.content_range().unwrap();
    assert_eq!(parsed.byte_range(), None);
    assert_eq!(parsed.complete_length(), Some(100));
    assert!(parsed.is_unsatisfied());

    // RFC 9110 §14.4: no meaning for status codes other than 206 and 416.
    let ok_with_range = Response::new(
        http::Response::builder()
            .status(200)
            .header("Content-Range", "bytes 0-9/100")
            .body(empty_body())
            .unwrap(),
        "http://example.com".parse().unwrap(),
    );
    assert_eq!(ok_with_range.content_range(), None);

    // Mismatched range kind for status code.
    let partial_unsatisfied = Response::new(
        http::Response::builder()
            .status(206)
            .header("Content-Range", "bytes */100")
            .body(empty_body())
            .unwrap(),
        "http://example.com".parse().unwrap(),
    );
    assert_eq!(partial_unsatisfied.content_range(), None);

    let rns_satisfied = Response::new(
        http::Response::builder()
            .status(416)
            .header("Content-Range", "bytes 0-9/100")
            .body(empty_body())
            .unwrap(),
        "http://example.com".parse().unwrap(),
    );
    assert_eq!(rns_satisfied.content_range(), None);

    // RFC 9110 §15.3.7.2: multipart/byteranges carries Content-Range per part, not top-level.
    let multipart = Response::new(
        http::Response::builder()
            .status(206)
            .header("Content-Type", "multipart/byteranges; boundary=abc")
            .header("Content-Range", "bytes 0-9/100")
            .body(empty_body())
            .unwrap(),
        "http://example.com".parse().unwrap(),
    );
    assert_eq!(multipart.content_range(), None);

    let missing = make_response(200);
    assert_eq!(missing.content_range(), None);

    let duplicate = Response::new(
        http::Response::builder()
            .status(206)
            .header("Content-Range", "bytes 0-9/100")
            .header("Content-Range", "bytes 0-9/100")
            .body(empty_body())
            .unwrap(),
        "http://example.com".parse().unwrap(),
    );
    assert_eq!(duplicate.content_range(), None);
}

#[test]
fn remote_addr_initially_none() {
    let resp = make_response(200);
    assert!(resp.remote_addr().is_none());
}

#[test]
fn remote_addr_set_and_get() {
    let mut resp = make_response(200);
    let addr: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
    resp.set_remote_addr(Some(addr));
    assert_eq!(resp.remote_addr(), Some(addr));
}

#[test]
fn version_returns_http_version() {
    let resp = make_response(200);
    assert_eq!(resp.version(), Version::HTTP_11);
}

#[test]
fn headers_mut_allows_modification() {
    let mut resp = make_response(200);
    resp.headers_mut()
        .insert("x-test", "value".parse().unwrap());
    assert_eq!(resp.headers().get("x-test").unwrap(), "value");
}

#[test]
fn extensions_insert_and_read() {
    let mut resp = make_response(200);
    resp.extensions_mut().insert(42u32);
    assert_eq!(resp.extensions().get::<u32>(), Some(&42));
}

#[test]
fn debug_format() {
    let resp = make_response(200);
    let dbg = format!("{resp:?}");
    assert!(dbg.contains("Response"));
    assert!(dbg.contains("200"));
}

#[test]
fn tls_info_initially_none() {
    let resp = make_response(200);
    assert!(resp.tls_info().is_none());
}

#[test]
fn links_empty_when_no_link_header() {
    let resp = make_response(200);
    assert!(resp.links().is_empty());
}

#[test]
fn links_parsed_from_header() {
    let inner = http::Response::builder()
        .header("link", "<https://example.com>; rel=\"next\"")
        .body(empty_body())
        .unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let links = resp.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].uri(), "https://example.com");
    assert_eq!(links[0].rel(), Some("next"));
}

#[tokio::test]
async fn bytes_returns_body() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("hello")).map_err(|never| match never {}),
    ));
    let inner = http::Response::builder().body(body).unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let bytes = resp.bytes().await.unwrap();
    assert_eq!(&bytes[..], b"hello");
}

#[tokio::test]
async fn text_returns_string() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("world")).map_err(|never| match never {}),
    ));
    let inner = http::Response::builder().body(body).unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let text = resp.text().await.unwrap();
    assert_eq!(text, "world");
}

#[test]
fn from_boxed_constructor() {
    let boxed_body: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
    );
    let inner = http::Response::builder().body(boxed_body).unwrap();
    let resp: Response = Response::from_boxed(inner, "http://example.com".parse().unwrap());
    assert_eq!(resp.status(), StatusCode::OK);
}

#[test]
fn error_for_status_3xx_is_ok() {
    let resp = make_response(301);
    assert!(resp.error_for_status().is_ok());
}

#[test]
fn error_for_status_ref_5xx() {
    let resp = make_response(503);
    assert!(resp.error_for_status_ref().is_err());
}

#[test]
fn is_end_stream_empty_boxed() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Empty::new().map_err(|never| match never {}),
    ));
    assert!(http_body::Body::is_end_stream(&body));
}

#[test]
fn is_end_stream_non_empty_boxed() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("data")).map_err(|never| match never {}),
    ));
    assert!(!http_body::Body::is_end_stream(&body));
}

#[test]
fn size_hint_empty_boxed() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Empty::new().map_err(|never| match never {}),
    ));
    let hint = http_body::Body::size_hint(&body);
    assert_eq!(hint.exact(), Some(0));
}

#[test]
fn size_hint_full_boxed() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("hello")).map_err(|never| match never {}),
    ));
    let hint = http_body::Body::size_hint(&body);
    assert_eq!(hint.exact(), Some(5));
}

#[test]
fn error_for_status_1xx_is_ok() {
    let resp = make_response(100);
    assert!(resp.error_for_status().is_ok());
}

#[test]
fn error_for_status_ref_1xx_is_ok() {
    let resp = make_response(100);
    assert!(resp.error_for_status_ref().is_ok());
}

#[cfg(feature = "json")]
#[tokio::test]
async fn json_valid() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from(r#"{"key":"value"}"#))
            .map_err(|never| match never {}),
    ));
    let inner = http::Response::builder().body(body).unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let result: Result<serde_json::Value, _> = resp.json().await;
    assert!(result.is_ok());
    assert_eq!(result.unwrap()["key"], "value");
}

#[cfg(feature = "json")]
#[tokio::test]
async fn json_invalid() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("not json")).map_err(|never| match never {}),
    ));
    let inner = http::Response::builder().body(body).unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let err = resp.json::<serde_json::Value>().await.unwrap_err();
    assert!(
        matches!(
            err,
            crate::AioductError::BodyDecode {
                kind: crate::BodyDecodeKind::Json {
                    category: crate::JsonErrorCategory::Syntax,
                    ..
                },
                ..
            }
        ),
        "expected BodyDecode(Json/Syntax), got {err:?}"
    );
}

#[cfg(feature = "json")]
#[tokio::test]
async fn problem_details_matching_content_type() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from(
            r#"{"type":"about:blank","title":"Not Found","status":404}"#,
        ))
        .map_err(|never| match never {}),
    ));
    let inner = http::Response::builder()
        .header("content-type", "application/problem+json")
        .body(body)
        .unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let result = resp.problem_details().await;
    assert!(result.is_some());
    let pd = result.unwrap().unwrap();
    assert_eq!(pd.title.as_deref(), Some("Not Found"));
}

#[cfg(feature = "json")]
#[tokio::test]
async fn problem_details_non_matching_content_type() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("{}")).map_err(|never| match never {}),
    ));
    let inner = http::Response::builder()
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    assert!(resp.problem_details().await.is_none());
}

#[cfg(feature = "json")]
#[tokio::test]
async fn problem_details_no_content_type() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("{}")).map_err(|never| match never {}),
    ));
    let inner = http::Response::builder().body(body).unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    assert!(resp.problem_details().await.is_none());
}

#[tokio::test]
async fn text_non_utf8() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from(vec![0xff, 0xfe, 0x41]))
            .map_err(|never| match never {}),
    ));
    let inner = http::Response::builder().body(body).unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let result = resp.text().await;
    #[cfg(not(feature = "charset"))]
    assert!(matches!(
        result,
        Err(crate::AioductError::BodyDecode {
            kind: crate::BodyDecodeKind::Utf8 {
                valid_up_to: 0,
                error_len: Some(1),
            },
            ..
        })
    ));
    #[cfg(feature = "charset")]
    assert!(result.is_ok());
}

#[test]
fn cookies_parses_set_cookie_headers() {
    let inner = http::Response::builder()
        .header("set-cookie", "session=abc123; Path=/; HttpOnly")
        .header("set-cookie", "lang=en; Path=/")
        .body(empty_body())
        .unwrap();
    let resp = Response::new(inner, "http://example.com/path".parse().unwrap());
    let cookies = resp.cookies();
    assert_eq!(cookies.len(), 2);
    assert!(
        cookies
            .iter()
            .any(|c| c.name() == "session" && c.value() == "abc123")
    );
    assert!(
        cookies
            .iter()
            .any(|c| c.name() == "lang" && c.value() == "en")
    );
}

#[test]
fn cookies_empty_when_no_set_cookie_header() {
    let resp = make_response(200);
    let cookies = resp.cookies();
    assert!(cookies.is_empty());
}

#[test]
fn cookies_skips_malformed_set_cookie() {
    let inner = http::Response::builder()
        .header("set-cookie", "=no_name")
        .header("set-cookie", "good=value")
        .body(empty_body())
        .unwrap();
    let resp = Response::new(inner, "http://example.com/".parse().unwrap());
    let cookies = resp.cookies();
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].name(), "good");
}

#[test]
fn tls_info_initially_none_and_remote_addr_none() {
    let resp = make_response(200);
    assert!(resp.tls_info().is_none());
    assert!(resp.remote_addr().is_none());
}

#[cfg(feature = "charset")]
#[tokio::test]
async fn text_with_charset_latin1() {
    // Latin-1 encoded byte 0xe9 is 'e' with acute accent
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from(vec![0x63, 0x61, 0x66, 0xe9]))
            .map_err(|never| match never {}),
    ));
    let inner = http::Response::builder()
        .header("content-type", "text/plain; charset=iso-8859-1")
        .body(body)
        .unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let text = resp.text().await.unwrap();
    assert_eq!(text, "caf\u{e9}");
}

#[cfg(feature = "charset")]
#[tokio::test]
async fn text_with_charset_defaults_to_utf8() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("hello utf8")).map_err(|never| match never {}),
    ));
    let inner = http::Response::builder()
        .header("content-type", "text/plain")
        .body(body)
        .unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let text = resp.text().await.unwrap();
    assert_eq!(text, "hello utf8");
}

#[test]
fn into_boxed_from_incoming_variant() {
    // Test the Incoming variant's into_boxed() path
    // We can't easily create a real Incoming, so test via from_boxed path
    let boxed: BoxBodySend = crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("test")).map_err(|never| match never {}),
    );
    let body = ResponseBody::<SendMode>::from_boxed(boxed);
    // Verify the body has data
    assert!(!http_body::Body::is_end_stream(&body));
    let hint = http_body::Body::size_hint(&body);
    assert_eq!(hint.exact(), Some(4));
}

#[test]
fn decompress_passthrough_no_encoding() {
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("raw")).map_err(|never| match never {}),
    ));
    let inner = http::Response::builder().body(body).unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let accept = crate::decompress::AcceptEncoding::default();
    let resp = resp.decompress(&accept, None).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[cfg(all(feature = "gzip", not(target_arch = "wasm32")))]
#[test]
fn decompress_skips_206_partial_content_and_preserves_headers() {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&b"AIODUCT-RANGE-REPRO-".repeat(40))
        .unwrap();
    let encoded = encoder.finish().unwrap();
    let slice = bytes::Bytes::copy_from_slice(&encoded[..encoded.len() / 2]);

    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(slice.clone()).map_err(|never| match never {}),
    ));
    let inner = http::Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(http::header::CONTENT_ENCODING, "gzip")
        .header(http::header::CONTENT_LENGTH, slice.len().to_string())
        .header(
            http::header::CONTENT_RANGE,
            format!("bytes 0-{}/{}", slice.len() - 1, encoded.len()),
        )
        .body(body)
        .unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let accept = crate::decompress::AcceptEncoding::default();
    let resp = resp.decompress(&accept, None).unwrap();

    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        resp.headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(slice.len().to_string().as_str())
    );
    let collected = crate::runtime::fake::block_on(resp.bytes()).unwrap();
    assert_eq!(collected, slice);
}

#[cfg(feature = "gzip")]
#[test]
fn decompress_skips_204_and_304_and_preserves_headers() {
    let accept = crate::decompress::AcceptEncoding::default();
    for status in [StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED] {
        let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
            http_body_util::Empty::new().map_err(|never| match never {}),
        ));
        let inner = http::Response::builder()
            .status(status)
            .header(http::header::CONTENT_ENCODING, "gzip")
            .header(http::header::CONTENT_LENGTH, "49")
            .body(body)
            .unwrap();
        let resp = Response::new(inner, "http://example.com".parse().unwrap())
            .decompress(&accept, None)
            .unwrap();
        assert_eq!(resp.status(), status);
        assert_eq!(
            resp.headers()
                .get(http::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            resp.headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("49")
        );
    }
}

#[test]
fn apply_read_timeout_wraps_body() {
    use crate::runtime::fake::FakeRuntime;
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("timeout")).map_err(|never| match never {}),
    ));
    let inner = http::Response::builder().body(body).unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let resp = resp.apply_read_timeout::<FakeRuntime>(std::time::Duration::from_secs(5));
    assert_eq!(resp.status(), StatusCode::OK);
}

#[test]
fn apply_bandwidth_limit_wraps_body() {
    use crate::runtime::fake::FakeRuntime;
    let body = ResponseBody::<SendMode>::from_boxed(crate::body::box_send_body(
        http_body_util::Full::new(bytes::Bytes::from("limited")).map_err(|never| match never {}),
    ));
    let inner = http::Response::builder().body(body).unwrap();
    let resp = Response::new(inner, "http://example.com".parse().unwrap());
    let limiter = crate::bandwidth::BandwidthLimiter::new(1024)
        .unwrap()
        .into_attached();
    let resp = resp.apply_bandwidth_limit::<FakeRuntime>(limiter);
    assert_eq!(resp.status(), StatusCode::OK);
}

#[cfg(feature = "charset")]
//= references/rfc/rfc9110.txt#section-5.6.4
//= type=test
//# Recipients
//# that process the value of a quoted-string MUST handle a quoted-pair
//# as if it were replaced by the octet following the backslash.
//= references/rfc/rfc9110.txt#section-5.6.6
//= type=test
//# Parameter names are case-insensitive.  Parameter values might or
//# might not be case-sensitive, depending on the semantics of the
//# parameter name.
//= references/rfc/rfc9110.txt#section-5.6.6
//= type=test
//# A parameter value that matches the token production can be
//# transmitted either as a token or within a quoted-string.  The quoted
//# and unquoted values are equivalent.
//= references/rfc/rfc9110.txt#section-5.6.6
//= type=test
//# |  *Note:* Parameters do not allow whitespace (not even "bad"
//# |  whitespace) around the "=" character.
//= references/rfc/rfc9110.txt#section-8.3.1
//= type=test
//# The type and subtype tokens are case-insensitive.
//= references/rfc/rfc9110.txt#section-8.3.1
//= type=test
//# The type/subtype MAY be followed by semicolon-delimited parameters
//# (Section 5.6.6) in the form of name/value pairs.
//= references/rfc/rfc9110.txt#section-8.3.2
//= type=test
//# In both cases, charset names are matched case-
//# insensitively.
#[test]
fn resolve_text_encoding_enforces_rfc9110_media_type_and_charset_rules() {
    // Equivalent RFC 9110 §8.3.1 forms (token vs quoted-string, case-insensitive
    // type/subtype, parameter names, and charset values, plus HTAB OWS & quoted-pair).
    for ct in [
        "text/html;charset=iso-8859-1",
        "Text/HTML;Charset=\"iso-8859-1\"",
        "text/html; charset=\"iso-8859-1\"",
        "text/html;\tCHARSET=ISO-8859-1",
        " \tText/Plain\t ; \tcharset=\"iso\\-8859\\-1\" \t",
        "text/plain; ; a=\"x;charset=utf-8\"; charset=\"iso-8859-1\";",
        "text/plain; charset=iso-8859-1; charset=utf-8",
    ] {
        assert_eq!(
            resolve_text_encoding(Some(ct), "utf-8"),
            encoding_rs::WINDOWS_1252,
            "expected WINDOWS_1252 (iso-8859-1) for `{ct}`"
        );
    }

    // Unknown or empty charset falls back to `default_encoding`, not hardcoded UTF-8.
    for ct in [
        "text/plain; charset=bogus-encoding",
        "text/plain; charset=\"\"",
        "text/plain; foo=bar",
    ] {
        assert_eq!(
            resolve_text_encoding(Some(ct), "iso-8859-1"),
            encoding_rs::WINDOWS_1252,
            "unknown/missing charset in `{ct}` must fall back to default_encoding"
        );
        assert_eq!(
            resolve_text_encoding(Some(ct), "also-unknown"),
            encoding_rs::UTF_8,
            "unknown default_encoding must fall back to UTF-8"
        );
    }

    // Malformed media-type or parameters (spaces around `/` or `=`, bare parameter,
    // unterminated quote, CTLs, trailing garbage, non-OWS NBSP) fall back to default_encoding.
    for bad in [
        "text / plain; charset=iso-8859-1",
        "text/ plain; charset=iso-8859-1",
        "text /plain; charset=iso-8859-1",
        "text/plain; charset = iso-8859-1",
        "text/plain; charset= iso-8859-1",
        "text/plain; charset =iso-8859-1",
        "text/plain; bogus; charset=iso-8859-1",
        "text/plain; charset=iso-8859-1; bogus",
        "text/plain; charset=\"iso-8859-1",
        "text/plain; charset=\"iso-8859-1\"trailing",
        "text/plain; charset=\"iso-8859-1\x01\"",
        "text/plain; a=\"bad\\\x01\"; charset=iso-8859-1",
        "\u{00A0}text/plain; charset=iso-8859-1",
        "text/plain; charset=iso-8859-1, text/html",
    ] {
        assert_eq!(
            extract_media_type_charset(bad),
            None,
            "malformed Content-Type `{bad}` must be rejected"
        );
        assert_eq!(
            resolve_text_encoding(Some(bad), "utf-8"),
            encoding_rs::UTF_8,
            "malformed Content-Type `{bad}` must fall back to default_encoding"
        );
    }
}

// ── Tests for Response<ResponseBody<LocalMode>> ───────────────────────────

#[cfg(not(target_arch = "wasm32"))]
mod local_tests {
    use super::*;
    use http_body_util::BodyExt;

    fn local_body(data: &[u8]) -> crate::response::ResponseBody<crate::mode::LocalMode> {
        crate::response::ResponseBody::<crate::mode::LocalMode>::from_boxed(Box::pin(
            http_body_util::Full::new(bytes::Bytes::from(data.to_vec()))
                .map_err(|never| match never {}),
        ))
    }

    fn empty_local_body() -> crate::response::ResponseBody<crate::mode::LocalMode> {
        crate::response::ResponseBody::<crate::mode::LocalMode>::from_boxed(Box::pin(
            http_body_util::Full::new(bytes::Bytes::new()).map_err(|never| match never {}),
        ))
    }

    fn make_local_response(
        status: u16,
    ) -> Response<crate::response::ResponseBody<crate::mode::LocalMode>> {
        let inner = http::Response::builder()
            .status(status)
            .body(empty_local_body())
            .unwrap();
        Response {
            inner,
            url: "http://example.com".parse().unwrap(),
            remote_addr: None,
            tls_info: None,
            quic_stats: None,
            fragment: None,
            pending_upgrade: None,
        }
    }

    #[test]
    fn status_returns_correct_code() {
        let resp = make_local_response(200);
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn url_returns_request_uri() {
        let resp = make_local_response(200);
        assert_eq!(resp.url().to_string(), "http://example.com/");
    }

    #[test]
    fn error_for_status_ok_on_2xx() {
        let resp = make_local_response(200);
        assert!(resp.error_for_status().is_ok());
    }

    #[test]
    fn error_for_status_err_on_4xx() {
        let resp = make_local_response(404);
        let err = resp.error_for_status().unwrap_err();
        match err {
            AioductError::Status(s) => assert_eq!(s, StatusCode::NOT_FOUND),
            _ => panic!("expected AioductError::Status"),
        }
    }

    #[test]
    fn error_for_status_err_on_5xx() {
        let resp = make_local_response(500);
        assert!(resp.error_for_status().is_err());
    }

    #[test]
    fn error_for_status_ref_ok_on_2xx() {
        let resp = make_local_response(200);
        assert!(resp.error_for_status_ref().is_ok());
    }

    #[test]
    fn error_for_status_ref_err_on_4xx() {
        let resp = make_local_response(403);
        assert!(resp.error_for_status_ref().is_err());
    }

    #[test]
    fn content_length_present() {
        let inner = http::Response::builder()
            .header("Content-Length", "42")
            .body(empty_local_body())
            .unwrap();
        let resp = Response {
            inner,
            url: "http://example.com".parse().unwrap(),
            remote_addr: None,
            tls_info: None,
            quic_stats: None,
            fragment: None,
            pending_upgrade: None,
        };
        assert_eq!(resp.content_length(), Some(42));
    }

    #[test]
    fn content_length_missing() {
        let resp = make_local_response(200);
        assert_eq!(resp.content_length(), None);
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_apply_read_timeout() {
        use std::time::Duration;
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let inner = http::Response::builder()
                .status(200)
                .body(local_body(b"local-timeout"))
                .unwrap();
            let resp = Response::new(inner, "http://example.com/".parse().unwrap())
                .apply_read_timeout::<crate::runtime::compio_rt::CompioRuntime>(
                Duration::from_secs(5),
            );
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.text().await.unwrap(), "local-timeout");
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_apply_bandwidth_limit_and_owner_survives_transform() {
        struct NoopObserver;
        impl crate::body::BodyObserver for NoopObserver {
            fn on_body_end(&self, _end: crate::body::BodyEnd) {}
        }

        let body = ResponseBody::<crate::mode::LocalMode>::with_owner(
            Box::pin(
                http_body_util::Full::new(bytes::Bytes::from_static(b"owned"))
                    .map_err(|never| match never {}),
            ),
            Some(crate::body::ObservationHandle::new(std::sync::Arc::new(
                NoopObserver,
            ))),
        );
        let inner = http::Response::builder().status(200).body(body).unwrap();
        let response = Response::new(inner, "http://example.com/".parse().unwrap())
            .apply_bandwidth_limit::<crate::runtime::compio_rt::CompioRuntime>(
            crate::bandwidth::BandwidthLimiter::new(1024)
                .unwrap()
                .into_attached(),
        );
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_http_response().into_body();
        let (_inner, owner) = body.into_parts();
        assert!(owner.is_some());
    }

    #[cfg(feature = "gzip")]
    #[tokio::test]
    async fn local_decompress_works_without_send_conversion() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"local gzip payload").unwrap();
        let compressed = encoder.finish().unwrap();

        let inner = http::Response::builder()
            .status(200)
            .header(http::header::CONTENT_ENCODING, "gzip")
            .body(local_body(&compressed))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap())
            .decompress(&crate::decompress::AcceptEncoding::default(), None)
            .unwrap();
        assert!(!resp.headers().contains_key(http::header::CONTENT_ENCODING));
        assert_eq!(resp.text().await.unwrap(), "local gzip payload");
    }

    #[tokio::test]
    async fn bytes_returns_body() {
        let inner = http::Response::builder()
            .body(local_body(b"hello"))
            .unwrap();
        let resp = Response {
            inner,
            url: "http://example.com".parse().unwrap(),
            remote_addr: None,
            tls_info: None,
            quic_stats: None,
            fragment: None,
            pending_upgrade: None,
        };
        let bytes = resp.bytes().await.unwrap();
        assert_eq!(&bytes[..], b"hello");
    }

    #[tokio::test]
    async fn text_returns_string() {
        let inner = http::Response::builder()
            .body(local_body(b"world"))
            .unwrap();
        let resp = Response {
            inner,
            url: "http://example.com".parse().unwrap(),
            remote_addr: None,
            tls_info: None,
            quic_stats: None,
            fragment: None,
            pending_upgrade: None,
        };
        let text = resp.text().await.unwrap();
        assert_eq!(text, "world");
    }

    #[cfg(feature = "json")]
    #[tokio::test]
    async fn json_valid() {
        let inner = http::Response::builder()
            .body(local_body(br#"{"key":"value"}"#))
            .unwrap();
        let resp = Response {
            inner,
            url: "http://example.com".parse().unwrap(),
            remote_addr: None,
            tls_info: None,
            quic_stats: None,
            fragment: None,
            pending_upgrade: None,
        };
        let result: Result<serde_json::Value, _> = resp.json().await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap()["key"], "value");
    }

    #[cfg(feature = "json")]
    #[tokio::test]
    async fn json_invalid() {
        let inner = http::Response::builder()
            .body(local_body(b"not json"))
            .unwrap();
        let resp = Response {
            inner,
            url: "http://example.com".parse().unwrap(),
            remote_addr: None,
            tls_info: None,
            quic_stats: None,
            fragment: None,
            pending_upgrade: None,
        };
        let result: Result<serde_json::Value, _> = resp.json().await;
        assert!(result.is_err());
    }

    #[test]
    fn debug_format() {
        let resp = make_local_response(200);
        let dbg = format!("{resp:?}");
        assert!(dbg.contains("Response"));
        assert!(dbg.contains("200"));
    }

    #[tokio::test]
    async fn limited_body_clamps_size_hint_without_panicking_and_fuses_after_limit_error() {
        use bytes::Bytes;
        use http_body::{Body as _, Frame};
        use http_body_util::BodyExt;

        // 1. Exact inner size exceeding remaining must clamp cleanly to exact(remaining)
        //    instead of panicking in SizeHint::set_upper.
        let inner = http_body_util::Full::new(Bytes::from_static(b"0123456789"))
            .map_err(|never| match never {});
        let limited = super::LimitedBody::new(inner, 4);
        assert_eq!(limited.size_hint().exact(), Some(4));

        // 2. Unbounded inner upper bound must still clamp upper to remaining, and
        //    exceeding the limit must latch EOF on subsequent polls.
        let frames: Vec<Result<Frame<Bytes>, crate::error::AioductError>> = vec![
            Ok(Frame::data(Bytes::from_static(b"ab"))),
            Ok(Frame::data(Bytes::from_static(b"cdef"))),
            Ok(Frame::data(Bytes::from_static(b"z"))),
        ];
        let mut limited = super::LimitedBody::new(
            http_body_util::StreamBody::new(futures_util::stream::iter(frames)),
            4,
        );
        assert_eq!(limited.size_hint().lower(), 0);
        assert_eq!(limited.size_hint().upper(), Some(4));

        let first = limited.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, Bytes::from_static(b"ab"));
        assert_eq!(limited.size_hint().upper(), Some(2));

        let err = limited.frame().await.unwrap().unwrap_err();
        assert!(matches!(
            err,
            crate::error::AioductError::DownloadTooLarge {
                limit_bytes: 4,
                actual_bytes: None,
            }
        ));
        assert!(limited.is_end_stream());
        assert_eq!(limited.size_hint().exact(), Some(0));
        assert!(
            limited.frame().await.is_none(),
            "LimitedBody must stay fused after DownloadTooLarge"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn quic_stats_preserved_across_map_body_drain_and_buffer() {
        use std::future::Future;
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};

        fn poll_ready<F: Future>(fut: F) -> F::Output {
            let mut fut = pin!(fut);
            let mut cx = Context::from_waker(Waker::noop());
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(out) => out,
                Poll::Pending => panic!("in-memory body future unexpectedly yielded Pending"),
            }
        }

        let stats = crate::QuicConnectionStats::default();
        let make_with_stats = || {
            let inner = http::Response::builder()
                .status(StatusCode::OK)
                .body(ResponseBody::<SendMode>::from_boxed(
                    crate::body::box_send_body(
                        http_body_util::Full::new(bytes::Bytes::from_static(b"payload"))
                            .map_err(|never| match never {}),
                    ),
                ))
                .unwrap();
            Response {
                inner,
                url: "https://example.com/".parse().unwrap(),
                remote_addr: None,
                tls_info: None,
                quic_stats: Some(Box::new(stats)),
                fragment: None,
                pending_upgrade: None,
            }
        };

        let base = make_with_stats();
        assert_eq!(base.quic_stats(), Some(&stats));
        let mapped = base.map_body(|b| b);
        assert_eq!(mapped.quic_stats(), Some(&stats));

        let drained = poll_ready(make_with_stats().into_drained_body::<SendMode>()).unwrap();
        assert_eq!(drained.quic_stats(), Some(&stats));

        let (buffered, bytes) =
            poll_ready(make_with_stats().into_buffered_with_limit::<SendMode>(64, "test")).unwrap();
        assert_eq!(bytes.as_ref(), b"payload");
        assert_eq!(buffered.quic_stats(), Some(&stats));
    }
}
