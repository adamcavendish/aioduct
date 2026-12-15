pub(crate) use std::convert::Infallible;
pub(crate) use std::future::Future;
pub(crate) use std::io;
pub(crate) use std::net::{IpAddr, SocketAddr};
pub(crate) use std::sync::Arc;
pub(crate) use std::sync::atomic::{AtomicU32, Ordering};
pub(crate) use std::time::Duration;

pub(crate) use aioduct::HttpEngine;
pub(crate) use aioduct::runtime::tokio_rt::TcpConnector;
pub(crate) use aioduct::runtime::{ConnectorSend, TokioRuntime};
pub(crate) use bytes::Bytes;
pub(crate) use http_body_util::Full;
pub(crate) use hyper::Response;

pub(crate) fn client() -> HttpEngine<TokioRuntime, TcpConnector> {
    HttpEngine::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .build()
        .unwrap()
}

pub(crate) fn client_with_timeout(t: Duration) -> HttpEngine<TokioRuntime, TcpConnector> {
    HttpEngine::builder()
        .pool_idle_timeout(Duration::from_secs(60))
        .timeout(t)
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
