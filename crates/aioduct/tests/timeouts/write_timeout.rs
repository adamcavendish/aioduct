use std::convert::Infallible;
use std::time::Duration;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct_test_server::h1::h1_server_with;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::Response;
use hyper::body::Frame;

async fn echo_body(
    request: hyper::Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let bytes = request.into_body().collect().await.unwrap().to_bytes();
    Ok(Response::new(Full::new(bytes)))
}

/// Write timeout does not fire when the server consumes the body quickly.
#[tokio::test]
async fn write_timeout_not_triggered_when_server_consumes_quickly() {
    let (addr, _) = h1_server_with(echo_body).await;

    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let payload = Bytes::from(vec![7; 256 * 1024]);
    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .body(payload.clone())
        .write_timeout(Duration::from_secs(1))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap(), payload);
}

/// Per-request write_timeout overrides the client's default.
#[tokio::test]
async fn write_timeout_per_request_overrides_client_default() {
    let (addr, _) = h1_server_with(echo_body).await;

    let client = aioduct::TokioClient::builder()
        .write_timeout(Duration::from_millis(10))
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    // Every gap exceeds the client default. Total upload time exceeds even
    // the override, so a single timer for the entire upload would also fail.
    let chunks = futures_util::stream::unfold(0, |index| async move {
        if index == 5 {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        Some((
            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(b"x"))),
            index + 1,
        ))
    });
    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .body_stream(aioduct::body::StreamingBody::new(StreamBody::new(chunks)))
        .write_timeout(Duration::from_millis(100))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "xxxxx");
}

#[tokio::test]
async fn write_timeout_not_retried_on_replayable_pooled_put() {
    let (addr, counter) = aioduct_test_server::h2::h2_server_with(|request| async move {
        if request.method() == http::Method::GET {
            return Ok(Response::new(Full::new(Bytes::from_static(b"ready"))));
        }
        let _hold = request;
        std::future::pending().await
    })
    .await;
    let url = format!("http://{addr}/");
    let client = aioduct::TokioClient::builder()
        .write_timeout(Duration::from_millis(100))
        .timeout(Duration::from_secs(1))
        .build()
        .unwrap();
    let response = client
        .get(&url)
        .unwrap()
        .h2c_prior_knowledge()
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "ready");

    // The peer can keep accepting requests. Both method and body permit
    // replay, so the write timeout itself must prevent a second attempt.
    let error = client
        .put(&url)
        .unwrap()
        .h2c_prior_knowledge()
        .body(vec![7; 4 * 1024 * 1024])
        .retry(
            aioduct::RetryConfig::default()
                .max_retries(2)
                .initial_backoff(Duration::from_millis(1)),
        )
        .send()
        .await
        .unwrap_err();
    assert!(error.is_write_timeout(), "{error:?}");
    assert_eq!(counter.requests(), 2);
    assert_eq!(counter.connections(), 1);
}
