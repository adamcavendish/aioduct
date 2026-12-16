use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_LOCATION, CONTENT_TYPE, HeaderMap,
    HeaderName, HeaderValue, LAST_MODIFIED, LOCATION,
};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response};

use aioduct::BlockingTokioClient;
use aioduct::TokioClient;

async fn hello(_req: Request<hyper::body::Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(Response::new(Full::new(Bytes::from("hello blocking"))))
}

async fn echo_body(
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    use http_body_util::BodyExt;
    let body = req.collect().await.unwrap().to_bytes();
    Ok(Response::new(Full::new(body)))
}

async fn slow(_req: Request<hyper::body::Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    tokio::time::sleep(Duration::from_secs(5)).await;
    Ok(Response::new(Full::new(Bytes::from("slow"))))
}

fn start_server_with<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
    Fut: std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send,
{
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tx.send(addr).unwrap();

            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let io = aioduct::runtime::tokio_rt::TokioIo::new(stream);
                let handler = handler.clone();
                tokio::spawn(async move {
                    let _ = server_http1::Builder::new()
                        .serve_connection(io, service_fn(handler))
                        .await;
                });
            }
        });
    });
    rx.recv().unwrap()
}

#[test]
fn blocking_get() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    let body = resp.text().unwrap();
    assert_eq!(body, "hello blocking");
}

#[test]
fn blocking_post_with_body() {
    let addr = start_server_with(echo_body);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .body("request body")
        .send()
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    let body = resp.text().unwrap();
    assert_eq!(body, "request body");
}

#[test]
fn blocking_post_form_sends_urlencoded_body() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        use http_body_util::BodyExt;

        let content_type = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let body = req.collect().await.unwrap().to_bytes();
        let body = String::from_utf8(body.to_vec()).unwrap();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
            "{content_type}|{body}"
        )))))
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .form(&[("name", "hello world"), ("tag", "a&b=c")])
        .send()
        .unwrap();

    assert_eq!(
        resp.text().unwrap(),
        "application/x-www-form-urlencoded|name=hello+world&tag=a%26b%3Dc"
    );
}

#[test]
fn blocking_custom_header() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        let val = req
            .headers()
            .get("x-custom")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(val))))
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .header(
            http::header::HeaderName::from_static("x-custom"),
            http::header::HeaderValue::from_static("test-value"),
        )
        .send()
        .unwrap();

    assert_eq!(resp.text().unwrap(), "test-value");
}

#[test]
fn blocking_timeout() {
    let addr = start_server_with(slow);
    let client = BlockingTokioClient::new(
        TokioClient::builder()
            .timeout(Duration::from_millis(100))
            .build()
            .unwrap(),
    )
    .unwrap();
    let result = client.get(&format!("http://{addr}/")).unwrap().send();
    assert!(result.is_err());
}

#[test]
fn blocking_head_request() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .head(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
}

#[test]
fn blocking_put_request() {
    let addr = start_server_with(echo_body);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .put(&format!("http://{addr}/"))
        .unwrap()
        .body("put data")
        .send()
        .unwrap();
    assert_eq!(resp.text().unwrap(), "put data");
}

#[test]
fn blocking_error_for_status() {
    let addr = start_server_with(|_req: Request<hyper::body::Incoming>| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .status(404)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    });
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert!(resp.error_for_status().is_err());
}

#[test]
fn blocking_connection_reuse() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let url = format!("http://{addr}/");

    let resp1 = client.get(&url).unwrap().send().unwrap();
    assert_eq!(resp1.status(), http::StatusCode::OK);
    let _ = resp1.bytes().unwrap();

    let resp2 = client.get(&url).unwrap().send().unwrap();
    assert_eq!(resp2.status(), http::StatusCode::OK);
    assert_eq!(resp2.text().unwrap(), "hello blocking");
}

#[test]
fn blocking_content_length() {
    let addr = start_server_with(|_req: Request<hyper::body::Incoming>| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .header("Content-Length", "5")
                .body(Full::new(Bytes::from("12345")))
                .unwrap(),
        )
    });
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(resp.content_length(), Some(5));
}

#[cfg(feature = "json")]
#[test]
fn blocking_json() {
    let addr = start_server_with(|_req: Request<hyper::body::Incoming>| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(r#"{"key":"value"}"#))))
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    let data: serde_json::Value = resp.json().unwrap();
    assert_eq!(data["key"], "value");
}

#[test]
fn blocking_default_headers() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        let val = req
            .headers()
            .get("x-default")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(val))))
    });

    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::HeaderName::from_static("x-default"),
        http::header::HeaderValue::from_static("default-val"),
    );
    let client = BlockingTokioClient::new(
        TokioClient::builder()
            .default_headers(headers)
            .build()
            .unwrap(),
    )
    .unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(resp.text().unwrap(), "default-val");
}

#[test]
fn blocking_override_default_headers() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        let val = req
            .headers()
            .get("authorization")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(val))))
    });

    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        http::header::HeaderValue::from_static("default-token"),
    );
    let client = BlockingTokioClient::new(
        TokioClient::builder()
            .default_headers(headers)
            .build()
            .unwrap(),
    )
    .unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .header(
            http::header::AUTHORIZATION,
            http::header::HeaderValue::from_static("override-token"),
        )
        .send()
        .unwrap();
    assert_eq!(resp.text().unwrap(), "override-token");
}

#[test]
fn blocking_error_for_status_5xx() {
    let addr = start_server_with(|_req: Request<hyper::body::Incoming>| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .status(500)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    });
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    let err = resp.error_for_status().unwrap_err();
    assert!(err.is_status());
}

#[test]
fn blocking_get_no_content_length() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        assert!(
            req.headers().get("content-length").is_none(),
            "GET should not set content-length"
        );
        assert!(
            req.headers().get("transfer-encoding").is_none(),
            "GET should not set transfer-encoding"
        );
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
}

#[test]
fn blocking_https_only_rejects_http() {
    let client =
        BlockingTokioClient::new(TokioClient::builder().https_only(true).build().unwrap()).unwrap();
    let result = client.get("http://example.com/").unwrap().send();
    assert!(result.is_err());
}

#[test]
fn blocking_remote_addr() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    let remote = resp.remote_addr();
    assert!(remote.is_some());
    assert_eq!(remote.unwrap().port(), addr.port());
}

#[test]
fn blocking_patch_request() {
    let addr = start_server_with(echo_body);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .patch(&format!("http://{addr}/"))
        .unwrap()
        .body("patch data")
        .send()
        .unwrap();
    assert_eq!(resp.text().unwrap(), "patch data");
}

#[test]
fn blocking_delete_request() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .delete(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
}

#[test]
fn blocking_custom_method() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        let method = req.method().to_string();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(method))))
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .request(http::Method::OPTIONS, &format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(resp.text().unwrap(), "OPTIONS");
}

#[test]
fn blocking_bearer_auth() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        let auth = req
            .headers()
            .get("authorization")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(auth))))
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .bearer_auth("test-token")
        .send()
        .unwrap();
    assert_eq!(resp.text().unwrap(), "Bearer test-token");
}

#[test]
fn blocking_bulk_headers() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        let h1 = req
            .headers()
            .get("x-one")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let h2 = req
            .headers()
            .get("x-two")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!("{h1},{h2}")))))
    });

    let mut headers = http::HeaderMap::new();
    headers.insert("x-one", "1".parse().unwrap());
    headers.insert("x-two", "2".parse().unwrap());

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .headers(headers)
        .send()
        .unwrap();
    assert_eq!(resp.text().unwrap(), "1,2");
}

#[test]
fn blocking_error_for_status_ref_4xx() {
    let addr = start_server_with(|_req: Request<hyper::body::Incoming>| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .status(403)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    });
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert!(resp.error_for_status_ref().is_err());
    assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
}

#[test]
fn blocking_error_for_status_ref_ok() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert!(resp.error_for_status_ref().is_ok());
}

#[test]
fn blocking_url() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/path"))
        .unwrap()
        .send()
        .unwrap();
    assert!(resp.url().to_string().contains("/path"));
}

#[test]
fn blocking_version() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(resp.version(), http::Version::HTTP_11);
}

#[test]
fn blocking_tls_info_none_for_http() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert!(resp.tls_info().is_none());
}

#[test]
fn blocking_bytes_method() {
    let addr = start_server_with(|_req: Request<hyper::body::Incoming>| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("raw bytes data"))))
    });
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    let bytes = resp.bytes().unwrap();
    assert_eq!(bytes, Bytes::from("raw bytes data"));
}

#[test]
fn blocking_response_debug_format() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    let debug_str = format!("{resp:?}");
    assert!(
        debug_str.contains("BlockingResponse"),
        "Debug format should contain BlockingResponse, got: {debug_str}"
    );
    assert!(
        debug_str.contains("200"),
        "Debug format should contain status code, got: {debug_str}"
    );
}

#[test]
fn blocking_error_for_status_ok_passes() {
    let addr = start_server_with(hello);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    let resp = resp.error_for_status().unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
}

#[test]
fn blocking_headers_accessor() {
    let addr = start_server_with(|_req: Request<hyper::body::Incoming>| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .header("x-test", "test-val")
                .body(Full::new(Bytes::from("ok")))
                .unwrap(),
        )
    });
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(
        resp.headers().get("x-test").unwrap().to_str().unwrap(),
        "test-val"
    );
}

#[test]
fn blocking_request_timeout_per_request() {
    let addr = start_server_with(slow);
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let result = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .timeout(Duration::from_millis(50))
        .send();
    assert!(result.is_err(), "per-request timeout should fire");
}

#[test]
fn blocking_basic_auth() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        let auth = req
            .headers()
            .get("authorization")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(auth))))
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .basic_auth("user", Some("pass"))
        .send()
        .unwrap();

    let auth = resp.text().unwrap();
    assert!(
        auth.starts_with("Basic "),
        "expected Basic auth header, got: {auth}"
    );
}

#[test]
fn blocking_query_params() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        let query = req.uri().query().unwrap_or("").to_owned();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(query))))
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .query(&[("key", "value"), ("foo", "bar")])
        .send()
        .unwrap();

    let body = resp.text().unwrap();
    assert!(
        body.contains("key=value"),
        "expected key=value in query, got: {body}"
    );
    assert!(
        body.contains("foo=bar"),
        "expected foo=bar in query, got: {body}"
    );
}

#[test]
fn blocking_request_version() {
    let addr = start_server_with(|req: Request<hyper::body::Incoming>| async move {
        let version = format!("{:?}", req.version());
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(version))))
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .version(http::Version::HTTP_11)
        .send()
        .unwrap();

    let version = resp.text().unwrap();
    assert_eq!(version, "HTTP/1.1", "expected HTTP/1.1, got: {version}");
}

#[test]
fn blocking_connect_timeout() {
    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    // TEST-NET-1 address (RFC 5737) — should be unroutable, triggering connect timeout
    let result = client
        .get("http://192.0.2.1:81/")
        .unwrap()
        .connect_timeout(Duration::from_millis(50))
        .send();
    assert!(result.is_err(), "connect timeout should produce an error");
}

#[cfg(feature = "gzip")]
#[test]
fn blocking_no_decompression_returns_raw_body() {
    use std::io::Write;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"blocking raw gzip").unwrap();
    let compressed = Bytes::from(encoder.finish().unwrap());

    let addr = start_server_with(move |_req: Request<hyper::body::Incoming>| {
        let compressed = compressed.clone();
        async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .header(http::header::CONTENT_ENCODING, "gzip")
                    .body(Full::new(compressed))
                    .unwrap(),
            )
        }
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .no_decompression()
        .send()
        .unwrap();

    assert_eq!(
        resp.headers().get(http::header::CONTENT_ENCODING).unwrap(),
        "gzip"
    );
    assert_ne!(resp.bytes().unwrap().as_ref(), b"blocking raw gzip");
}

#[test]
fn blocking_send_error_contains_url() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let url = format!("http://{addr}/closed-endpoint");
    let err = client
        .get(&url)
        .unwrap()
        .send()
        .expect_err("expected error for closed loopback port");
    assert_eq!(
        err.url().map(ToString::to_string).as_deref(),
        Some(url.as_str())
    );
}

#[test]
fn blocking_post_303_strips_content_headers_and_307_preserves_them() {
    struct ObservedHop {
        method: http::Method,
        path: String,
        body: Bytes,
        headers: HeaderMap,
    }

    let digest = HeaderName::from_static("digest");
    let custom = HeaderName::from_static("x-custom");
    let content_headers = [
        CONTENT_TYPE,
        CONTENT_LENGTH,
        CONTENT_ENCODING,
        CONTENT_LANGUAGE,
        CONTENT_LOCATION,
        digest.clone(),
        LAST_MODIFIED,
    ];

    for (status, expect_get) in [
        (http::StatusCode::SEE_OTHER, true),
        (http::StatusCode::TEMPORARY_REDIRECT, false),
    ] {
        let hops = Arc::new(Mutex::new(Vec::new()));
        let recorded = hops.clone();
        let addr = start_server_with(move |req: Request<hyper::body::Incoming>| {
            let recorded = recorded.clone();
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
                if path == "/start" {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(status)
                            .header(LOCATION, "/dst")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                } else {
                    Ok(Response::new(Full::new(Bytes::from_static(b"ok"))))
                }
            }
        });

        let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
        let resp = client
            .post(&format!("http://{addr}/start"))
            .unwrap()
            .body("hello")
            .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"))
            .header(CONTENT_ENCODING, HeaderValue::from_static("identity"))
            .header(CONTENT_LANGUAGE, HeaderValue::from_static("en"))
            .header(CONTENT_LOCATION, HeaderValue::from_static("/original"))
            .header(digest.clone(), HeaderValue::from_static("sha-256=abc123"))
            .header(
                LAST_MODIFIED,
                HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
            )
            .header(custom.clone(), HeaderValue::from_static("keep"))
            .send()
            .unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.text().unwrap(), "ok");

        let hops = hops.lock().unwrap();
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].method, http::Method::POST);
        assert_eq!(hops[0].path, "/start");
        assert_eq!(hops[0].body, Bytes::from_static(b"hello"));
        for name in &content_headers {
            assert!(
                hops[0].headers.contains_key(name),
                "hop 1 should carry {name}"
            );
        }
        assert_eq!(hops[0].headers.get(&custom).unwrap(), "keep");

        assert_eq!(hops[1].path, "/dst");
        if expect_get {
            assert_eq!(hops[1].method, http::Method::GET);
            assert!(hops[1].body.is_empty());
            for name in &content_headers {
                assert!(
                    !hops[1].headers.contains_key(name),
                    "blocking 303 should strip {name}"
                );
            }
        } else {
            assert_eq!(hops[1].method, http::Method::POST);
            assert_eq!(hops[1].body, Bytes::from_static(b"hello"));
            for name in &content_headers {
                assert!(
                    hops[1].headers.contains_key(name),
                    "blocking 307 should preserve {name}"
                );
            }
        }
        assert_eq!(hops[1].headers.get(&custom).unwrap(), "keep");
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedBlockingHop {
    method: http::Method,
    path: String,
    body: Bytes,
}

fn start_recording_server(
    responder: impl Fn(&str) -> (http::StatusCode, Option<&'static str>, &'static [u8])
    + Send
    + Sync
    + 'static,
) -> (SocketAddr, Arc<Mutex<Vec<RecordedBlockingHop>>>) {
    let hops = Arc::new(Mutex::new(Vec::new()));
    let recorded = hops.clone();
    let responder = Arc::new(responder);
    let addr = start_server_with(move |req: Request<hyper::body::Incoming>| {
        let recorded = recorded.clone();
        let responder = responder.clone();
        async move {
            let (parts, body) = req.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let path = parts.uri.path().to_owned();
            recorded.lock().unwrap().push(RecordedBlockingHop {
                method: parts.method,
                path: path.clone(),
                body: bytes,
            });
            let (status, location, resp_body) = responder(&path);
            let mut builder = Response::builder().status(status);
            if let Some(loc) = location {
                builder = builder.header(LOCATION, loc);
            }
            Ok::<_, Infallible>(
                builder
                    .body(Full::new(Bytes::from_static(resp_body)))
                    .unwrap(),
            )
        }
    });
    (addr, hops)
}

#[test]
fn blocking_post_307_308_replays_body_and_303_307_switches_to_empty_get() {
    for status in [
        http::StatusCode::TEMPORARY_REDIRECT,
        http::StatusCode::PERMANENT_REDIRECT,
    ] {
        let (addr, hops) = start_recording_server(move |path| match path {
            "/start" => (status, Some("/dst"), b""),
            _ => (http::StatusCode::OK, None, b"replayed"),
        });

        let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
        let resp = client
            .post(&format!("http://{addr}/start"))
            .unwrap()
            .body("hello")
            .send()
            .unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.text().unwrap(), "replayed");

        assert_eq!(
            *hops.lock().unwrap(),
            vec![
                RecordedBlockingHop {
                    method: http::Method::POST,
                    path: "/start".to_owned(),
                    body: Bytes::from_static(b"hello"),
                },
                RecordedBlockingHop {
                    method: http::Method::POST,
                    path: "/dst".to_owned(),
                    body: Bytes::from_static(b"hello"),
                },
            ]
        );
    }

    let (addr, hops) = start_recording_server(|path| match path {
        "/start" => (http::StatusCode::SEE_OTHER, Some("/mid"), b""),
        "/mid" => (http::StatusCode::TEMPORARY_REDIRECT, Some("/final"), b""),
        _ => (http::StatusCode::OK, None, b"done"),
    });

    let client = BlockingTokioClient::new(TokioClient::new()).unwrap();
    let resp = client
        .post(&format!("http://{addr}/start"))
        .unwrap()
        .body("hello")
        .send()
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.text().unwrap(), "done");

    assert_eq!(
        *hops.lock().unwrap(),
        vec![
            RecordedBlockingHop {
                method: http::Method::POST,
                path: "/start".to_owned(),
                body: Bytes::from_static(b"hello"),
            },
            RecordedBlockingHop {
                method: http::Method::GET,
                path: "/mid".to_owned(),
                body: Bytes::new(),
            },
            RecordedBlockingHop {
                method: http::Method::GET,
                path: "/final".to_owned(),
                body: Bytes::new(),
            },
        ]
    );
}
