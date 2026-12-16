use std::convert::Infallible;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct_test_server::h1::h1_server_with;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response};

/// Accept-Encoding never advertises `br` when the brotli feature is disabled.
#[tokio::test]
async fn accept_encoding_omits_br_without_brotli_feature() {
    let (addr, _counter) = h1_server_with(|req: Request<hyper::body::Incoming>| async move {
        let accept = req
            .headers()
            .get("accept-encoding")
            .map(|v| v.to_str().unwrap_or("").to_string())
            .unwrap_or_default();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(accept))))
    })
    .await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::new();
    let accept = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !accept.contains("br"),
        "must not advertise br without brotli, got: {accept}"
    );
}
