use std::time::Duration;

use bytes::Bytes;
use http::Method;
use http::header::{HeaderMap, HeaderName, HeaderValue};

use super::{HttpClient, RequestBuilderExt};
use crate::client::HttpEngine;
use crate::error::AioductError;
use crate::mode::{EngineMode, ExecutionMode, SendMode};
use crate::response::{Response, ResponseBody};

/// An owned request builder that does not borrow its [`HttpEngine`].
///
/// Returned by [`HttpClient::request()`] on [`HttpEngine`]. Internally wraps
/// a [`RequestBuilder`](crate::request::RequestBuilder) with an owned engine
/// reference.
#[must_use = "call .send() to send the request"]
pub struct OwnedRequestBuilder<
    R: 'static,
    C: 'static,
    O: crate::observer::Observer = crate::observer::NoopObserver,
    M: ExecutionMode = SendMode,
> {
    inner: crate::request::RequestBuilder<'static, R, C, O, M>,
}

impl<R: 'static, C: 'static, O: crate::observer::Observer, M: ExecutionMode> std::fmt::Debug
    for OwnedRequestBuilder<R, C, O, M>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedRequestBuilder")
            .field("inner", &self.inner)
            .finish()
    }
}

impl<R: 'static, C: 'static, O: crate::observer::Observer, M: ExecutionMode>
    OwnedRequestBuilder<R, C, O, M>
{
    /// Override adaptive h2c across redirects and retries, as in
    /// [`RequestBuilder::adaptive_h2c`](crate::RequestBuilder::adaptive_h2c).
    pub fn adaptive_h2c(mut self, enabled: bool) -> Self {
        self.inner = self.inner.adaptive_h2c(enabled);
        self
    }

    /// Set the `:protocol` pseudo-header for HTTP/2 (RFC 8441) or HTTP/3
    /// (RFC 9220) Extended `CONNECT`, as in
    /// [`RequestBuilder::protocol`](crate::RequestBuilder::protocol).
    pub fn protocol(mut self, protocol: impl Into<crate::Protocol>) -> Self {
        self.inner = self.inner.protocol(protocol);
        self
    }

    /// Skip observation for this logical request, before `Observer::begin`.
    pub fn disable_observation(mut self) -> Self {
        self.inner = self.inner.disable_observation();
        self
    }

    /// Supply request-scoped context to the configured observer.
    pub fn observation_context(mut self, context: O::Context) -> Self {
        self.inner = self.inner.observation_context(context);
        self
    }

    #[cfg(test)]
    pub(crate) fn build(self) -> Result<http::Request<crate::body::RequestBody<M>>, AioductError> {
        self.inner.build()
    }
}

impl<R, C, O, M> HttpClient for HttpEngine<R, C, O, M>
where
    R: 'static,
    C: 'static,
    O: crate::observer::Observer,
    M: EngineMode<R, C, O>,
{
    type RequestBuilder = OwnedRequestBuilder<R, C, O, M>;

    fn request(&self, method: Method, uri: &str) -> Result<Self::RequestBuilder, AioductError> {
        let (uri, fragment) =
            crate::client::resolve_request_url(self.inner.core.base_url.as_ref(), uri)?;
        Ok(OwnedRequestBuilder {
            inner: crate::request::RequestBuilder::new_owned(self.clone(), method, uri, fragment),
        })
    }
}

impl<R, C, O, M> RequestBuilderExt for OwnedRequestBuilder<R, C, O, M>
where
    R: 'static,
    C: 'static,
    O: crate::observer::Observer,
    M: EngineMode<R, C, O>,
{
    type Response = Response<ResponseBody<M>>;

    fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.inner = self.inner.header(name, value);
        self
    }

    fn headers(mut self, headers: HeaderMap) -> Self {
        self.inner = self.inner.headers(headers);
        self
    }

    fn bearer_auth(mut self, token: &str) -> Self {
        self.inner = self.inner.bearer_auth(token);
        self
    }

    fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.inner = self.inner.body(body);
        self
    }

    fn timeout(mut self, duration: Duration) -> Self {
        self.inner = self.inner.timeout(duration);
        self
    }

    fn connect_timeout(mut self, duration: Duration) -> Self {
        self.inner = self.inner.connect_timeout(duration);
        self
    }

    fn read_timeout(mut self, duration: Duration) -> Self {
        self.inner = self.inner.read_timeout(duration);
        self
    }

    fn no_decompression(mut self) -> Self {
        self.inner = self.inner.no_decompression();
        self
    }

    fn basic_auth(mut self, username: &str, password: Option<&str>) -> Self {
        self.inner = self.inner.basic_auth(username, password);
        self
    }

    fn query(mut self, params: &[(&str, &str)]) -> Self {
        self.inner = self.inner.query(params);
        self
    }

    fn form(mut self, params: &[(&str, &str)]) -> Self {
        self.inner = self.inner.form(params);
        self
    }

    fn version(mut self, version: http::Version) -> Self {
        self.inner = self.inner.version(version);
        self
    }

    fn send(
        self,
    ) -> impl std::future::Future<Output = Result<Response<ResponseBody<M>>, AioductError>> {
        self.inner.send()
    }
}
