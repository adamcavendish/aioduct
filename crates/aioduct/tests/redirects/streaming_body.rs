use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct::{AioductError, HttpEngineSend};
use aioduct_test_server::h1::h1_server_with;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Response;

// Streaming-body redirect edge tests.
// Non-replayable streaming bodies on 307/308 must return AioductError::Redirect
// after the first hop is received and must never contact the redirect target.

#[derive(Debug, PartialEq, Eq)]
struct RecordedHop {
    method: http::Method,
    path: String,
    body: Bytes,
}

async fn assert_streaming_body_redirect_rejected(status: u16, payload: &'static [u8]) {
    let hops = Arc::new(Mutex::new(Vec::new()));
    let recorded = hops.clone();
    let (addr, counter) = h1_server_with(move |req| {
        let recorded = recorded.clone();
        async move {
            let (parts, body) = req.into_parts();
            let body_bytes = body.collect().await.unwrap().to_bytes();
            let path = parts.uri.path().to_owned();
            recorded.lock().unwrap().push(RecordedHop {
                method: parts.method,
                path: path.clone(),
                body: body_bytes,
            });
            if path == "/redirect" {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(status)
                        .header("Location", "/final")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            } else {
                panic!("unexpected second hop to {path}");
            }
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let stream_body: aioduct::body::RequestBodySend = Full::new(Bytes::from_static(payload))
        .map_err(|never| match never {})
        .boxed_unsync();

    let err = client
        .post(&format!("http://{addr}/redirect"))
        .unwrap()
        .body_stream(stream_body)
        .send()
        .await
        .unwrap_err();

    assert!(
        matches!(err.inner().unwrap_or(&err), AioductError::Redirect(_)),
        "expected inner AioductError::Redirect, got: {err:?}"
    );
    assert_eq!(counter.requests(), 1, "target must receive zero requests");
    assert_eq!(
        *hops.lock().unwrap(),
        vec![RecordedHop {
            method: http::Method::POST,
            path: "/redirect".to_owned(),
            body: Bytes::from_static(payload),
        }]
    );
}

#[tokio::test]
async fn redirect_307_streaming_body_should_not_silently_lose_body() {
    assert_streaming_body_redirect_rejected(307, b"streaming-payload").await;
}

// 308 redirects with streaming bodies have the same replay constraints as 307.
#[tokio::test]
async fn redirect_308_streaming_body_should_not_silently_lose_body() {
    assert_streaming_body_redirect_rejected(308, b"streaming-308-data").await;
}
