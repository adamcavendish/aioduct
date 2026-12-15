use std::time::Duration;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

pub(crate) fn h1_client() -> HttpEngine<TokioRuntime, TcpConnector> {
    HttpEngine::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

pub(crate) fn h2_client() -> HttpEngine<TokioRuntime, TcpConnector> {
    HttpEngine::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

pub(crate) fn valid_forward_request<B>(mut request: http::Request<B>) -> http::Request<B> {
    if request.version() == http::Version::HTTP_11
        && !request.headers().contains_key(http::header::HOST)
    {
        request.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_static("downstream.test"),
        );
    }
    request
}
