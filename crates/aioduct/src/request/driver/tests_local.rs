use std::time::Duration;

use http::header::{HeaderMap, HeaderValue};
use http::{Method, Version};

use crate::body::RequestBody;
use crate::client::HttpEngineLocal;
use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};

use super::*;

fn test_client() -> HttpEngineLocal<CompioRuntime, TcpConnector> {
    HttpEngineLocal::new()
}

#[test]
fn header_sets_value() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let rb = rb.header(http::header::ACCEPT, HeaderValue::from_static("text/html"));
    let req = rb.build().unwrap();
    assert_eq!(req.headers().get("accept").unwrap(), "text/html");
}

#[test]
fn builder_read_accessors() {
    let client = test_client();
    let rb = client
        .post("http://example.com/path?q=1")
        .unwrap()
        .header(http::header::ACCEPT, HeaderValue::from_static("text/html"));

    assert_eq!(rb.method_ref(), &http::Method::POST);
    assert_eq!(rb.url().to_string(), "http://example.com/path?q=1");
    assert_eq!(
        rb.headers_ref().get(http::header::ACCEPT).unwrap(),
        "text/html"
    );
}

#[test]
fn headers_extends() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let mut hm = HeaderMap::new();
    hm.insert(
        http::header::ACCEPT,
        HeaderValue::from_static("application/json"),
    );
    hm.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache"),
    );
    let rb = rb.headers(hm);
    let req = rb.build().unwrap();
    assert!(req.headers().contains_key("accept"));
    assert!(req.headers().contains_key("cache-control"));
}

#[test]
fn header_str_valid() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let rb = rb.header_str("x-custom", "value").unwrap();
    let req = rb.build().unwrap();
    assert_eq!(req.headers().get("x-custom").unwrap(), "value");
}

#[test]
fn header_str_invalid_name() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let result = rb.header_str("invalid header\n", "value");
    assert!(result.is_err());
}

#[test]
fn header_str_invalid_value() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let result = rb.header_str("x-custom", "bad\0value");
    assert!(result.is_err());
}

#[test]
fn bearer_auth_sets_authorization() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let rb = rb.bearer_auth("mytoken");
    let req = rb.build().unwrap();
    let auth = req
        .headers()
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(auth.starts_with("Bearer "));
    assert!(auth.contains("mytoken"));
}

#[test]
fn basic_auth_with_password() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let rb = rb.basic_auth("user", Some("pass"));
    let req = rb.build().unwrap();
    let auth = req
        .headers()
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(auth.starts_with("Basic "));
}

#[test]
fn basic_auth_without_password() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let rb = rb.basic_auth("user", None);
    let req = rb.build().unwrap();
    assert!(req.headers().contains_key("authorization"));
}

#[test]
fn query_appends_params() {
    let client = test_client();
    let rb = client.get("http://example.com/path").unwrap();
    let rb = rb.query(&[("key", "value"), ("a", "b")]);
    let req = rb.build().unwrap();
    let uri = req.uri().to_string();
    assert!(uri.contains("key=value"));
    assert!(uri.contains("a=b"));
}

#[test]
fn query_appends_to_existing() {
    let client = test_client();
    let rb = client.get("http://example.com/path?existing=1").unwrap();
    let rb = rb.query(&[("new", "2")]);
    let req = rb.build().unwrap();
    let uri = req.uri().to_string();
    assert!(uri.contains("existing=1"));
    assert!(uri.contains("new=2"));
}

#[test]
fn query_encodes_special_chars() {
    let client = test_client();
    let rb = client.get("http://example.com/path").unwrap();
    let rb = rb.query(&[("key", "hello world"), ("tag", "a&b=c")]);
    let req = rb.build().unwrap();
    let uri = req.uri().to_string();
    assert!(uri.contains("hello%20world"));
    assert!(uri.contains("a%26b%3Dc"));
}

#[cfg(feature = "json")]
#[test]
fn query_serde_appends_params() {
    #[derive(serde::Serialize)]
    struct Params {
        key: String,
        num: i32,
    }
    let client = test_client();
    let rb = client.get("http://example.com/").unwrap();
    let rb = rb
        .query_serde(&Params {
            key: "val".into(),
            num: 42,
        })
        .unwrap();
    let req = rb.build().unwrap();
    let uri = req.uri().to_string();
    assert!(uri.contains("key=val"));
    assert!(uri.contains("num=42"));
}

#[cfg(feature = "json")]
#[test]
fn query_serde_empty_struct() {
    #[derive(serde::Serialize)]
    struct Empty {}
    let client = test_client();
    let rb = client.get("http://example.com/path").unwrap();
    let rb = rb.query_serde(&Empty {}).unwrap();
    let req = rb.build().unwrap();
    let uri = req.uri().to_string();
    assert!(!uri.contains('?'));
}

#[test]
fn body_sets_buffered() {
    let client = test_client();
    let rb = client.post("http://example.com").unwrap();
    let rb = rb.body("hello");
    let req = rb.build().unwrap();
    match req.into_body() {
        RequestBody::Buffered(b) => assert_eq!(b, "hello"),
        _ => panic!("expected buffered"),
    }
}

#[cfg(feature = "json")]
#[test]
fn json_sets_content_type_and_body() {
    let client = test_client();
    let rb = client.post("http://example.com").unwrap();
    let rb = rb.json(&serde_json::json!({"key": "value"})).unwrap();
    let req = rb.build().unwrap();
    assert_eq!(
        req.headers().get("content-type").unwrap(),
        "application/json"
    );
}

#[cfg(feature = "json")]
#[test]
fn json_preserves_existing_content_type() {
    let client = test_client();
    let rb = client.post("http://example.com").unwrap();
    let rb = rb
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.api+json"),
        )
        .json(&serde_json::json!({"key": "value"}))
        .unwrap();
    let req = rb.build().unwrap();
    assert_eq!(
        req.headers().get("content-type").unwrap(),
        "application/vnd.api+json"
    );
}

#[test]
fn form_sets_content_type_and_body() {
    let client = test_client();
    let rb = client.post("http://example.com").unwrap();
    let rb = rb.form(&[("a", "1"), ("b", "2")]);
    let req = rb.build().unwrap();
    assert_eq!(
        req.headers().get("content-type").unwrap(),
        "application/x-www-form-urlencoded"
    );
    match req.into_body() {
        RequestBody::Buffered(b) => {
            let s = String::from_utf8(b.to_vec()).unwrap();
            assert!(s.contains("a=1"));
            assert!(s.contains("b=2"));
        }
        _ => panic!("expected buffered"),
    }
}

#[cfg(feature = "json")]
#[test]
fn form_serde_sets_body() {
    #[derive(serde::Serialize)]
    struct FormData {
        name: String,
    }
    let client = test_client();
    let rb = client.post("http://example.com").unwrap();
    let rb = rb
        .form_serde(&FormData {
            name: "test".into(),
        })
        .unwrap();
    let req = rb.build().unwrap();
    assert_eq!(
        req.headers().get("content-type").unwrap(),
        "application/x-www-form-urlencoded"
    );
}

#[test]
fn version_sets_http_version() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let rb = rb.version(Version::HTTP_11);
    let req = rb.build().unwrap();
    assert_eq!(req.version(), Version::HTTP_11);
}

#[test]
fn build_default_body() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let req = rb.build().unwrap();
    assert_eq!(*req.method(), Method::GET);
}

#[test]
fn try_clone_buffered() {
    let client = test_client();
    let rb = client.post("http://example.com").unwrap().body("data");
    let cloned = rb.try_clone();
    assert!(cloned.is_some());
}

#[test]
fn try_clone_no_body() {
    let client = test_client();
    let rb = client.get("http://example.com").unwrap();
    let cloned = rb.try_clone();
    assert!(cloned.is_some());
}

#[test]
fn try_clone_streaming_returns_none() {
    let client = test_client();
    let rb = client.post("http://example.com").unwrap();
    let stream_body = crate::body::StreamingBody::empty();
    let rb = rb.body_stream(stream_body);
    let cloned = rb.try_clone();
    assert!(cloned.is_none());
}

//= references/rfc/rfc6455.txt#section-4.1
//= type=test
//# 5.   The request MUST contain an |Upgrade| header field whose value
//#      MUST include the "websocket" keyword.
//= references/rfc/rfc6455.txt#section-4.1
//= type=test
//# 6.   The request MUST contain a |Connection| header field whose value
//#      MUST include the "Upgrade" token.
//= references/rfc/rfc6455.txt#section-4.1
//= type=test
//# 7.   The request MUST include a header field with the name
//#      |Sec-WebSocket-Key|.  The value of this header field MUST be a
//#      nonce consisting of a randomly selected 16-byte value that has
//#      been base64-encoded (see Section 4 of [RFC4648]).  The nonce
//#      MUST be selected randomly for each connection.
//= references/rfc/rfc6455.txt#section-4.1
//= type=test
//# 9.   The request MUST include a header field with the name
//#      |Sec-WebSocket-Version|.  The value of this header field MUST be
//#      13.
#[test]
fn upgrade_sets_headers() {
    use base64::Engine;

    let client = test_client();
    let req = client
        .get("http://example.com")
        .unwrap()
        .upgrade()
        .build()
        .unwrap();
    let req2 = client
        .get("http://example.com")
        .unwrap()
        .upgrade()
        .build()
        .unwrap();
    assert_eq!(req.headers().get("connection").unwrap(), "Upgrade");
    assert_eq!(req.headers().get("upgrade").unwrap(), "websocket");
    assert_eq!(req.headers().get("sec-websocket-version").unwrap(), "13");
    let key1 = req
        .headers()
        .get("sec-websocket-key")
        .unwrap()
        .to_str()
        .unwrap();
    let key2 = req2
        .headers()
        .get("sec-websocket-key")
        .unwrap()
        .to_str()
        .unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(key1)
        .unwrap();
    assert_eq!(decoded.len(), 16);
    assert_ne!(key1, key2);
    assert_eq!(req.version(), Version::HTTP_11);
}

#[test]
fn multipart_sets_content_type() {
    let mp = crate::multipart::Multipart::new().text("field", "value");
    let client = test_client();
    let rb = client.post("http://example.com").unwrap();
    let rb = rb.multipart(mp);
    let req = rb.build().unwrap();
    let ct = req.headers().get("content-type").unwrap().to_str().unwrap();
    assert!(ct.starts_with("multipart/form-data; boundary="));
}

#[test]
fn timeout_setter() {
    let client = test_client();
    let rb = client
        .get("http://example.com")
        .unwrap()
        .timeout(Duration::from_secs(5));
    let _req = rb.build().unwrap();
}

#[test]
fn connect_timeout_setter() {
    let client = test_client();
    let rb = client
        .get("http://example.com")
        .unwrap()
        .connect_timeout(Duration::from_secs(2));
    assert_eq!(rb.inner.connect_timeout, Some(Duration::from_secs(2)));
}

#[test]
fn debug_request_builder_local() {
    let client = test_client();
    let rb = client.get("http://example.com/path").unwrap();
    let dbg = format!("{rb:?}");
    assert!(
        dbg.contains("RequestBuilder"),
        "Debug output should contain struct name, got: {dbg}"
    );
    assert!(
        dbg.contains("GET"),
        "Debug output should contain method, got: {dbg}"
    );
}

#[test]
fn force_addr_setter_local() {
    let client = test_client();
    let addr: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let rb = client.get("http://example.com").unwrap().force_addr(addr);
    assert_eq!(rb.inner.force_addr, Some(addr));
}

#[test]
fn retry_setter_and_try_clone_local() {
    let client = test_client();
    let rb = client
        .get("http://example.com")
        .unwrap()
        .retry(RetryConfig::default().max_retries(5))
        .max_download_bytes(4096);
    assert_eq!(rb.inner.retry.as_ref().unwrap().max_retries, 5);
    assert_eq!(rb.inner.max_download_bytes, Some(4096));
    let cloned = rb.try_clone().unwrap();
    assert_eq!(cloned.inner.retry.as_ref().unwrap().max_retries, 5);
    assert_eq!(cloned.inner.max_download_bytes, Some(4096));
}
