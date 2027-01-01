use std::future::Future;
use std::marker::PhantomData;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};

use crate::content_range::ContentRange;
use crate::error::AioductError;
use crate::runtime::BlockingRuntime;
use crate::traits::{HttpClient, RequestBuilderExt, ResponseExt, SseResponseExt, SseStreamExt};

fn block_on_client_session<R: BlockingRuntime, F: Future>(
    session: &R::Session,
    future: F,
) -> Result<F::Output, AioductError> {
    R::block_on_session(session, future)
}

/// A blocking HTTP client that wraps any async [`HttpClient`] implementor.
///
/// Uses [`BlockingRuntime::block_on_session`] to execute async operations synchronously.
///
/// # Type aliases
///
/// For convenience, use the pre-configured type aliases:
/// - `BlockingTokioClient` (requires `tokio` + `blocking`)
/// - `BlockingSmolClient` (requires `smol` + `blocking`)
/// - `BlockingCompioClient` (requires `compio` + `blocking`)
pub struct BlockingClient<C: HttpClient, R: BlockingRuntime> {
    inner: C,
    session: R::Session,
    _runtime: PhantomData<R>,
}

impl<C: HttpClient, R: BlockingRuntime> std::fmt::Debug for BlockingClient<C, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingClient").finish_non_exhaustive()
    }
}

impl<C: HttpClient, R: BlockingRuntime> Clone for BlockingClient<C, R> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            session: self.session.clone(),
            _runtime: PhantomData,
        }
    }
}

impl<C: HttpClient, R: BlockingRuntime> BlockingClient<C, R> {
    /// Create a blocking client, returning an error if the runtime session cannot be built.
    pub fn new(inner: C) -> Result<Self, AioductError> {
        Ok(Self {
            inner,
            session: R::new_session()?,
            _runtime: PhantomData,
        })
    }

    /// Get a reference to the inner async client.
    pub fn inner(&self) -> &C {
        &self.inner
    }

    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(crate) fn drive_for_test<F: Future>(&self, future: F) -> F::Output {
        block_on_client_session::<R, _>(&self.session, future).unwrap()
    }

    /// Start a GET request.
    pub fn get(&self, uri: &str) -> Result<BlockingRequestBuilder<C, R>, AioductError> {
        Ok(BlockingRequestBuilder {
            inner: self.inner.get(uri)?,
            session: self.session.clone(),
            _runtime: PhantomData,
        })
    }

    /// Start a HEAD request.
    pub fn head(&self, uri: &str) -> Result<BlockingRequestBuilder<C, R>, AioductError> {
        Ok(BlockingRequestBuilder {
            inner: self.inner.head(uri)?,
            session: self.session.clone(),
            _runtime: PhantomData,
        })
    }

    /// Start a POST request.
    pub fn post(&self, uri: &str) -> Result<BlockingRequestBuilder<C, R>, AioductError> {
        Ok(BlockingRequestBuilder {
            inner: self.inner.post(uri)?,
            session: self.session.clone(),
            _runtime: PhantomData,
        })
    }

    /// Start a PUT request.
    pub fn put(&self, uri: &str) -> Result<BlockingRequestBuilder<C, R>, AioductError> {
        Ok(BlockingRequestBuilder {
            inner: self.inner.put(uri)?,
            session: self.session.clone(),
            _runtime: PhantomData,
        })
    }

    /// Start a PATCH request.
    pub fn patch(&self, uri: &str) -> Result<BlockingRequestBuilder<C, R>, AioductError> {
        Ok(BlockingRequestBuilder {
            inner: self.inner.patch(uri)?,
            session: self.session.clone(),
            _runtime: PhantomData,
        })
    }

    /// Start a DELETE request.
    pub fn delete(&self, uri: &str) -> Result<BlockingRequestBuilder<C, R>, AioductError> {
        Ok(BlockingRequestBuilder {
            inner: self.inner.delete(uri)?,
            session: self.session.clone(),
            _runtime: PhantomData,
        })
    }

    /// Start a request with a custom method.
    pub fn request(
        &self,
        method: Method,
        uri: &str,
    ) -> Result<BlockingRequestBuilder<C, R>, AioductError> {
        Ok(BlockingRequestBuilder {
            inner: self.inner.request(method, uri)?,
            session: self.session.clone(),
            _runtime: PhantomData,
        })
    }
}

/// A blocking request builder.
#[must_use = "call .send() to send the request"]
pub struct BlockingRequestBuilder<C: HttpClient, R: BlockingRuntime> {
    inner: C::RequestBuilder,
    session: R::Session,
    _runtime: PhantomData<R>,
}

impl<C: HttpClient, R: BlockingRuntime> std::fmt::Debug for BlockingRequestBuilder<C, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingRequestBuilder")
            .finish_non_exhaustive()
    }
}

impl<C: HttpClient, R: BlockingRuntime> BlockingRequestBuilder<C, R> {
    /// Add a typed header to the request.
    pub fn header(
        mut self,
        name: http::header::HeaderName,
        value: http::header::HeaderValue,
    ) -> Self {
        self.inner = self.inner.header(name, value);
        self
    }

    /// Add multiple headers to the request.
    pub fn headers(mut self, headers: HeaderMap) -> Self {
        self.inner = self.inner.headers(headers);
        self
    }

    /// Set a Bearer token Authorization header.
    pub fn bearer_auth(mut self, token: &str) -> Self {
        self.inner = self.inner.bearer_auth(token);
        self
    }

    /// Set a buffered request body.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.inner = self.inner.body(body);
        self
    }

    /// Set a URL-encoded form body from string pairs.
    pub fn form(mut self, params: &[(&str, &str)]) -> Self {
        self.inner = self.inner.form(params);
        self
    }

    /// Set a timeout for this request.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.inner = self.inner.timeout(timeout);
        self
    }

    /// Set a timeout for establishing this request's connection.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.inner = self.inner.connect_timeout(timeout);
        self
    }

    /// Set a timeout for gaps between response body data chunks.
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.inner = self.inner.read_timeout(timeout);
        self
    }

    /// Disable automatic response decompression for this request.
    pub fn no_decompression(mut self) -> Self {
        self.inner = self.inner.no_decompression();
        self
    }

    /// Set HTTP Basic auth credentials.
    pub fn basic_auth(mut self, username: &str, password: Option<&str>) -> Self {
        self.inner = self.inner.basic_auth(username, password);
        self
    }

    /// Append query parameters to the URL.
    pub fn query(mut self, params: &[(&str, &str)]) -> Self {
        self.inner = self.inner.query(params);
        self
    }

    /// Force a specific HTTP version.
    pub fn version(mut self, version: http::Version) -> Self {
        self.inner = self.inner.version(version);
        self
    }

    /// Send the request and block until the response is received.
    pub fn send(
        self,
    ) -> Result<BlockingResponse<<C::RequestBuilder as RequestBuilderExt>::Response, R>, AioductError>
    {
        let resp = block_on_client_session::<R, _>(&self.session, self.inner.send())??;
        Ok(BlockingResponse {
            inner: resp,
            session: self.session.clone(),
            _runtime: PhantomData,
        })
    }
}

impl<AR, AC, O, M, R> BlockingRequestBuilder<crate::client::HttpEngine<AR, AC, O, M>, R>
where
    AR: 'static,
    AC: 'static,
    O: crate::observer::Observer,
    M: crate::mode::EngineMode<AR, AC, O>,
    R: BlockingRuntime,
{
    /// Override adaptive h2c across redirects and retries, as in
    /// [`RequestBuilder::adaptive_h2c`](crate::RequestBuilder::adaptive_h2c).
    pub fn adaptive_h2c(mut self, enabled: bool) -> Self {
        self.inner = self.inner.adaptive_h2c(enabled);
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
}

/// A blocking HTTP response.
pub struct BlockingResponse<Resp: ResponseExt, R: BlockingRuntime> {
    inner: Resp,
    session: R::Session,
    _runtime: PhantomData<R>,
}

impl<Resp: ResponseExt, R: BlockingRuntime> BlockingResponse<Resp, R> {
    /// Returns the HTTP status code.
    pub fn status(&self) -> StatusCode {
        self.inner.status()
    }

    /// Returns the response headers.
    pub fn headers(&self) -> &HeaderMap {
        self.inner.headers()
    }

    /// Returns the parsed `Content-Length` header value, if present and unambiguous.
    ///
    /// Follows RFC 9110 §8.6 (`1*DIGIT`) and RFC 9112 §6.3: trims optional
    /// whitespace (SP/HTAB), accepts identical duplicate or comma-separated
    /// values, and returns `None` when `Transfer-Encoding` is present or when
    /// `Content-Length` is missing, malformed, overflowing, or conflicting.
    pub fn content_length(&self) -> Option<u64> {
        crate::message_framing::response_content_length(self.inner.headers())
    }

    /// Parse the `Content-Range` header from the response (RFC 9110 §§14.4,
    /// 15.3.7, 15.5.17).
    ///
    /// Returns `None` unless the response is a single-part `206 Partial Content`
    /// with a satisfied byte range or a `416 Range Not Satisfiable` with an
    /// unsatisfied byte range (`bytes */complete-length`).
    pub fn content_range(&self) -> Option<ContentRange> {
        self.inner.content_range()
    }

    /// Returns an error if the status is 4xx or 5xx, consuming the response.
    pub fn error_for_status(self) -> Result<Self, AioductError> {
        let status = self.inner.status();
        if status.is_client_error() || status.is_server_error() {
            Err(AioductError::Status(status))
        } else {
            Ok(self)
        }
    }

    /// Returns an error if the status is 4xx or 5xx, without consuming the response.
    pub fn error_for_status_ref(&self) -> Result<&Self, AioductError> {
        let status = self.inner.status();
        if status.is_client_error() || status.is_server_error() {
            Err(AioductError::Status(status))
        } else {
            Ok(self)
        }
    }

    /// Consume the response body and return it as bytes.
    pub fn bytes(self) -> Result<Bytes, AioductError> {
        block_on_client_session::<R, _>(&self.session, self.inner.bytes())?
    }

    /// Consume the response body and return it as a UTF-8 string.
    pub fn text(self) -> Result<String, AioductError> {
        block_on_client_session::<R, _>(&self.session, self.inner.text())?
    }

    /// Consume the response body and deserialize it as JSON.
    #[cfg(feature = "json")]
    pub fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, AioductError> {
        block_on_client_session::<R, _>(&self.session, self.inner.json())?
    }
}

impl<Resp: SseResponseExt, R: BlockingRuntime> BlockingResponse<Resp, R> {
    /// Convert into a blocking view of the same associated SSE stream.
    pub fn into_sse_stream(self) -> BlockingSseStream<Resp::SseStream, R> {
        BlockingSseStream {
            stream: self.inner.into_sse_stream(),
            session: self.session,
        }
    }
}

/// Blocking Server-Sent Events stream backed by an async response body.
pub struct BlockingSseStream<S: SseStreamExt, R: BlockingRuntime> {
    // Drop the stream while the persistent runtime session is still alive.
    stream: S,
    session: R::Session,
}

impl<S: SseStreamExt, R: BlockingRuntime> std::fmt::Debug for BlockingSseStream<S, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingSseStream").finish()
    }
}

impl<S: SseStreamExt, R: BlockingRuntime> BlockingSseStream<S, R> {
    /// Set the maximum payload size for each event. Pass `0` to disable it.
    pub fn with_max_payload_size(mut self, max: usize) -> Self {
        self.stream = self.stream.with_max_payload_size(max);
        self
    }

    /// Returns the next SSE event, or `None` when the stream ends.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Result<crate::SseEvent, AioductError>> {
        match block_on_client_session::<R, _>(&self.session, self.stream.next()) {
            Ok(event) => event,
            // Driver errors are not reclassified as body/parser errors and do
            // not synthesize an additional observation callback.
            Err(error) => Some(Err(error)),
        }
    }
}

impl<Resp: ResponseExt, R: BlockingRuntime> std::fmt::Debug for BlockingResponse<Resp, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingResponse")
            .field("status", &self.inner.status())
            .finish_non_exhaustive()
    }
}

/// Additional methods available when the inner response is [`Response`](crate::Response)
/// (`Response<ResponseBody<M>>`, covering both [`SendMode`](crate::SendMode) and
/// [`LocalMode`](crate::LocalMode)).
impl<M: crate::mode::ExecutionMode, R: BlockingRuntime>
    BlockingResponse<crate::Response<crate::ResponseBody<M>>, R>
{
    /// Returns the final URL of this response, after any redirects.
    pub fn url(&self) -> &http::Uri {
        self.inner.url()
    }

    /// Returns the remote socket address of the server.
    pub fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.remote_addr()
    }

    /// Returns the HTTP version.
    pub fn version(&self) -> http::Version {
        self.inner.version()
    }

    /// Returns TLS handshake info, if the connection used TLS.
    pub fn tls_info(&self) -> Option<&crate::tls::TlsInfo> {
        self.inner.tls_info()
    }

    /// Returns a snapshot of QUIC connection statistics captured when HTTP/3
    /// response headers were received, or `None` for non-HTTP/3 responses.
    pub fn quic_stats(&self) -> Option<&crate::QuicConnectionStats> {
        self.inner.quic_stats()
    }

    /// Returns a mutable reference to the response headers.
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        self.inner.headers_mut()
    }

    /// Returns a reference to the response extensions.
    pub fn extensions(&self) -> &http::Extensions {
        self.inner.extensions()
    }

    /// Returns a mutable reference to the response extensions.
    pub fn extensions_mut(&mut self) -> &mut http::Extensions {
        self.inner.extensions_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_tokio_default_headers() {
        use crate::runtime::tokio_rt::TcpConnector;
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::builder()
            .user_agent("blocking-test/1.0")
            .build()
            .unwrap();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let result = client.get("http://127.0.0.1:1/nonexistent");
        assert!(result.is_ok());
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_tokio_wraps_http2_keep_alive_config() {
        use crate::runtime::tokio_rt::TcpConnector;

        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::builder()
            .http2_keep_alive_interval(Some(Duration::from_secs(30)))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let config = client
            .inner
            .inner
            .core
            .http2
            .as_ref()
            .expect("http2 config");
        assert_eq!(
            client.inner.inner.core.timeout,
            Some(Duration::from_secs(5))
        );
        assert_eq!(config.keep_alive_interval, Some(Duration::from_secs(30)));
        assert_eq!(config.keep_alive_timeout, Some(Duration::from_secs(10)));
        assert_eq!(config.keep_alive_while_idle, Some(true));
    }

    #[cfg(feature = "smol")]
    #[test]
    fn blocking_smol_wraps_http2_keep_alive_config() {
        use crate::runtime::smol_rt::TcpConnector;

        let engine = crate::HttpEngine::<crate::runtime::SmolRuntime, TcpConnector>::builder()
            .http2_keep_alive_interval(Some(Duration::from_secs(30)))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let client = BlockingClient::<_, crate::runtime::SmolRuntime>::new(engine).unwrap();
        let config = client
            .inner
            .inner
            .core
            .http2
            .as_ref()
            .expect("http2 config");
        assert_eq!(
            client.inner.inner.core.timeout,
            Some(Duration::from_secs(5))
        );
        assert_eq!(config.keep_alive_interval, Some(Duration::from_secs(30)));
        assert_eq!(config.keep_alive_timeout, Some(Duration::from_secs(10)));
        assert_eq!(config.keep_alive_while_idle, Some(true));
    }

    #[cfg(feature = "compio")]
    #[test]
    fn blocking_compio_wraps_http2_keep_alive_config() {
        let engine = crate::CompioClient::builder()
            .http2_keep_alive_interval(Some(Duration::from_secs(30)))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let client = BlockingClient::<_, crate::runtime::CompioRuntime>::new(engine).unwrap();
        let config = client
            .inner
            .inner
            .core
            .http2
            .as_ref()
            .expect("http2 config");
        assert_eq!(
            client.inner.inner.core.timeout,
            Some(Duration::from_secs(5))
        );
        assert_eq!(config.keep_alive_interval, Some(Duration::from_secs(30)));
        assert_eq!(config.keep_alive_timeout, Some(Duration::from_secs(10)));
        assert_eq!(config.keep_alive_while_idle, Some(true));
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_client_all_methods() {
        use crate::runtime::tokio_rt::TcpConnector;
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        assert!(client.get("http://127.0.0.1:1/").is_ok());
        assert!(client.head("http://127.0.0.1:1/").is_ok());
        assert!(client.post("http://127.0.0.1:1/").is_ok());
        assert!(client.put("http://127.0.0.1:1/").is_ok());
        assert!(client.patch("http://127.0.0.1:1/").is_ok());
        assert!(client.delete("http://127.0.0.1:1/").is_ok());
        assert!(
            client
                .request(Method::OPTIONS, "http://127.0.0.1:1/")
                .is_ok()
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_client_invalid_url() {
        use crate::runtime::tokio_rt::TcpConnector;
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        assert!(client.get("not a valid url\n").is_err());
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_client_invalid_url_all_methods() {
        use crate::runtime::tokio_rt::TcpConnector;
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let bad_url = "not a valid url\n";
        assert!(client.head(bad_url).is_err());
        assert!(client.post(bad_url).is_err());
        assert!(client.put(bad_url).is_err());
        assert!(client.patch(bad_url).is_err());
        assert!(client.delete(bad_url).is_err());
        assert!(client.request(Method::OPTIONS, bad_url).is_err());
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_error_for_status_ok() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server();
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{}/", addr))
            .unwrap()
            .send()
            .unwrap();
        assert!(resp.error_for_status().is_ok());
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_error_for_status_ref_ok() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server();
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{}/", addr))
            .unwrap()
            .send()
            .unwrap();
        assert!(resp.error_for_status_ref().is_ok());
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_debug() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server();
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{}/", addr))
            .unwrap()
            .send()
            .unwrap();
        let dbg = format!("{:?}", resp);
        assert!(dbg.contains("BlockingResponse"));
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_bytes_and_text() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server();
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{}/", addr))
            .unwrap()
            .send()
            .unwrap();
        let body = resp.bytes().unwrap();
        assert!(!body.is_empty());

        let resp2 = client
            .get(&format!("http://{}/", addr))
            .unwrap()
            .send()
            .unwrap();
        let text = resp2.text().unwrap();
        assert!(!text.is_empty());
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_url_and_version() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server();
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{}/", addr))
            .unwrap()
            .send()
            .unwrap();
        assert!(resp.url().to_string().contains(&addr.to_string()));
        assert_eq!(resp.version(), http::Version::HTTP_11);
        assert!(resp.remote_addr().is_some());
        assert!(resp.tls_info().is_none());
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_native_metadata_mutators() {
        use crate::runtime::tokio_rt::TcpConnector;

        #[derive(Clone, Debug, PartialEq)]
        struct Marker(&'static str);

        let addr = aioduct_test_server::h1::spawn_h1_server();
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let mut resp = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .send()
            .unwrap();

        resp.headers_mut()
            .insert("x-blocking-mutated", http::HeaderValue::from_static("yes"));
        assert_eq!(resp.headers().get("x-blocking-mutated").unwrap(), "yes");

        assert!(resp.extensions().get::<Marker>().is_none());
        resp.extensions_mut().insert(Marker("native"));
        assert_eq!(
            resp.extensions().get::<Marker>().map(|marker| marker.0),
            Some("native")
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_head_sends_and_returns_status() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(aioduct_test_server::h1::echo);
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .head(&format!("http://{}/test", addr))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_post_sends_body_and_returns_echo() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(aioduct_test_server::h1::echo);
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .post(&format!("http://{}/submit", addr))
            .unwrap()
            .body("payload")
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().unwrap();
        assert!(
            text.contains("method=POST"),
            "expected POST method in echo: {text}"
        );
        assert!(
            text.contains("body=payload"),
            "expected body in echo: {text}"
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_put_sends_and_echoes_method() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(aioduct_test_server::h1::echo);
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .put(&format!("http://{}/resource", addr))
            .unwrap()
            .body("update")
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().unwrap();
        assert!(
            text.contains("method=PUT"),
            "expected PUT method in echo: {text}"
        );
        assert!(
            text.contains("body=update"),
            "expected body in echo: {text}"
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_patch_sends_and_echoes_method() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(aioduct_test_server::h1::echo);
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .patch(&format!("http://{}/resource", addr))
            .unwrap()
            .body("partial")
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().unwrap();
        assert!(
            text.contains("method=PATCH"),
            "expected PATCH method in echo: {text}"
        );
        assert!(
            text.contains("body=partial"),
            "expected body in echo: {text}"
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_delete_sends_and_echoes_method() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(aioduct_test_server::h1::echo);
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .delete(&format!("http://{}/resource/42", addr))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().unwrap();
        assert!(
            text.contains("method=DELETE"),
            "expected DELETE method in echo: {text}"
        );
        assert!(
            text.contains("path=/resource/42"),
            "expected path in echo: {text}"
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_custom_method_sends_and_echoes() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(aioduct_test_server::h1::echo);
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .request(Method::OPTIONS, &format!("http://{}/options", addr))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().unwrap();
        assert!(
            text.contains("method=OPTIONS"),
            "expected OPTIONS method in echo: {text}"
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_error_for_status_4xx() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(|_req| async {
            Ok(hyper::Response::builder()
                .status(404)
                .body(http_body_util::Full::new(bytes::Bytes::from("not found")))
                .unwrap())
        });
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{}/missing", addr))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let err = resp.error_for_status().unwrap_err();
        match err {
            crate::error::AioductError::Status(s) => assert_eq!(s, StatusCode::NOT_FOUND),
            other => panic!("expected AioductError::Status, got: {other:?}"),
        }
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_error_for_status_5xx() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(|_req| async {
            Ok(hyper::Response::builder()
                .status(500)
                .body(http_body_util::Full::new(bytes::Bytes::from(
                    "internal error",
                )))
                .unwrap())
        });
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{}/fail", addr))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let err = resp.error_for_status().unwrap_err();
        match err {
            crate::error::AioductError::Status(s) => {
                assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR)
            }
            other => panic!("expected AioductError::Status, got: {other:?}"),
        }
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_error_for_status_ref_4xx() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(|_req| async {
            Ok(hyper::Response::builder()
                .status(403)
                .body(http_body_util::Full::new(bytes::Bytes::from("forbidden")))
                .unwrap())
        });
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{}/secret", addr))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let err = resp.error_for_status_ref().unwrap_err();
        match err {
            crate::error::AioductError::Status(s) => assert_eq!(s, StatusCode::FORBIDDEN),
            other => panic!("expected AioductError::Status, got: {other:?}"),
        }
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_content_length_present() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(|_req| async {
            Ok(hyper::Response::builder()
                .header("content-length", "7")
                .body(http_body_util::Full::new(bytes::Bytes::from("1234567")))
                .unwrap())
        });
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{}/", addr))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.content_length(), Some(7));
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_content_length_enforces_rfc_framing_rules() {
        use crate::runtime::tokio_rt::TcpConnector;
        use http::header::{CONTENT_LENGTH, HeaderValue, TRANSFER_ENCODING};

        let addr = aioduct_test_server::h1::spawn_h1_server_with(|_req| async {
            Ok(hyper::Response::builder()
                .body(http_body_util::Full::new(bytes::Bytes::new()))
                .unwrap())
        });
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let mut resp = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .send()
            .unwrap();

        resp.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("+7"));
        assert_eq!(resp.content_length(), None);

        resp.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static(" 7 , \t7\t "));
        resp.headers_mut()
            .append(CONTENT_LENGTH, HeaderValue::from_static("07"));
        assert_eq!(resp.content_length(), Some(7));

        resp.headers_mut()
            .append(CONTENT_LENGTH, HeaderValue::from_static("8"));
        assert_eq!(resp.content_length(), None);

        resp.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("7"));
        resp.headers_mut()
            .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert_eq!(resp.content_length(), None);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn blocking_response_content_range_present() {
        let addr = aioduct_test_server::h1::spawn_h1_server_with(|_req| async {
            Ok(hyper::Response::builder()
                .status(206)
                .header("content-range", "bytes 0-3/12")
                .header("content-length", "4")
                .body(http_body_util::Full::new(bytes::Bytes::from("AAAA")))
                .unwrap())
        });
        let engine = crate::HttpEngine::<
            crate::runtime::TokioRuntime,
            crate::runtime::tokio_rt::TcpConnector,
        >::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{addr}/"))
            .unwrap()
            .send()
            .unwrap();
        let range = resp.content_range().unwrap();
        assert_eq!(range.byte_range(), Some((0, 3)));
        assert_eq!(range.byte_len(), Some(4));
        assert_eq!(range.complete_length(), Some(12));
        assert!(!range.is_unsatisfied());
    }

    #[cfg(all(feature = "tokio", feature = "json"))]
    #[test]
    fn blocking_json_deserialization() {
        use crate::runtime::tokio_rt::TcpConnector;

        let addr = aioduct_test_server::h1::spawn_h1_server_with(|_req| async {
            let body = r#"{"name":"aioduct","version":1}"#;
            Ok(hyper::Response::builder()
                .header("content-type", "application/json")
                .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                .unwrap())
        });
        let engine = crate::HttpEngine::<crate::runtime::TokioRuntime, TcpConnector>::new();
        let client = BlockingClient::<_, crate::runtime::TokioRuntime>::new(engine).unwrap();
        let resp = client
            .get(&format!("http://{}/", addr))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        #[derive(serde::Deserialize, Debug)]
        struct Info {
            name: String,
            version: u32,
        }
        let info: Info = resp.json().unwrap();
        assert_eq!(info.name, "aioduct");
        assert_eq!(info.version, 1);

        assert!(format!("{client:?}").contains("BlockingClient"));
        let req = client.get(&format!("http://{addr}/")).unwrap();
        assert!(format!("{req:?}").contains("BlockingRequestBuilder"));
    }

    #[cfg(all(feature = "tokio", feature = "json"))]
    #[test]
    fn blocking_response_json_works_for_generic_response_ext() {
        struct CustomResponse {
            status: StatusCode,
            headers: HeaderMap,
            payload: Bytes,
        }

        struct EmptyByteStream;

        impl crate::ByteStreamExt for EmptyByteStream {
            type Next<'a> = std::future::Ready<Option<Result<Bytes, AioductError>>>;
            fn next(&mut self) -> Self::Next<'_> {
                std::future::ready(None)
            }
        }

        impl ResponseExt for CustomResponse {
            type ByteStream = EmptyByteStream;
            fn status(&self) -> StatusCode {
                self.status
            }
            fn headers(&self) -> &HeaderMap {
                &self.headers
            }
            async fn bytes(self) -> Result<Bytes, AioductError> {
                Ok(self.payload)
            }
            async fn text(self) -> Result<String, AioductError> {
                String::from_utf8(self.payload.to_vec())
                    .map_err(|e| AioductError::from_utf8_decode_error(&e.utf8_error()))
            }
            async fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, AioductError> {
                serde_json::from_slice(&self.payload)
                    .map_err(|e| AioductError::from_serde_json_decode_error(&e))
            }
            fn into_bytes_stream(self) -> Self::ByteStream {
                EmptyByteStream
            }
        }

        #[derive(serde::Deserialize, Debug, PartialEq, Eq)]
        struct Payload {
            ok: bool,
        }

        let session = <crate::runtime::TokioRuntime as BlockingRuntime>::new_session().unwrap();
        let ok_resp: BlockingResponse<CustomResponse, crate::runtime::TokioRuntime> =
            BlockingResponse {
                inner: CustomResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    payload: Bytes::from_static(br#"{"ok":true}"#),
                },
                session: session.clone(),
                _runtime: PhantomData,
            };
        assert_eq!(ok_resp.json::<Payload>().unwrap(), Payload { ok: true });

        let bad_resp: BlockingResponse<CustomResponse, crate::runtime::TokioRuntime> =
            BlockingResponse {
                inner: CustomResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    payload: Bytes::from_static(b"not-json"),
                },
                session,
                _runtime: PhantomData,
            };
        assert!(bad_resp.json::<Payload>().is_err());
    }

    #[cfg(feature = "compio")]
    #[test]
    fn blocking_compio_response_metadata_and_json() {
        let addr = aioduct_test_server::h1::spawn_h1_server_with(|_req| async {
            let body = r#"{"name":"compio","version":3}"#;
            Ok(hyper::Response::builder()
                .header("content-type", "application/json")
                .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                .unwrap())
        });
        let client = crate::BlockingCompioClient::new(crate::CompioClient::new()).unwrap();
        let mut resp = client
            .get(&format!("http://{addr}/meta"))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), http::Version::HTTP_11);
        assert_eq!(resp.url().path(), "/meta");
        assert!(resp.remote_addr().is_some());
        assert!(resp.tls_info().is_none());
        resp.headers_mut().insert(
            http::header::HeaderName::from_static("x-local-meta"),
            http::header::HeaderValue::from_static("ok"),
        );
        assert_eq!(resp.headers().get("x-local-meta").unwrap(), "ok");
        assert!(resp.extensions().is_empty());
        resp.extensions_mut().insert(42u32);
        assert_eq!(resp.extensions().get::<u32>(), Some(&42));

        #[cfg(feature = "json")]
        {
            #[derive(serde::Deserialize, Debug)]
            struct Info {
                name: String,
                version: u32,
            }
            let info: Info = resp.json().unwrap();
            assert_eq!(info.name, "compio");
            assert_eq!(info.version, 3);
        }
    }

    #[cfg(all(feature = "tokio", not(miri)))]
    #[test]
    fn blocking_tokio_clients_share_bandwidth_rate_and_hsts_on_system_monotonic() {
        use std::sync::{Arc, Barrier};

        // 1. Two independent `BlockingTokioClient` instances sharing one
        //    `TokioClient` configured with `SystemClock` stores (`BandwidthLimiter`,
        //    `RateLimiter`, `HstsStore`) share OS-monotonic state cleanly across
        //    `send()` and `bytes()` without starvation or timeline conflation.
        let payload_drain = Bytes::from(vec![b'd'; 4_000]);
        let payload_part = Bytes::from(vec![b'p'; 1_200]);
        let drain_resp = payload_drain.clone();
        let part_resp = payload_part.clone();
        let addr = aioduct_test_server::h1::spawn_h1_server_with(move |req| {
            let body = match req.uri().path() {
                "/drain" => drain_resp.clone(),
                "/ping" => Bytes::from_static(b"ok"),
                _ => part_resp.clone(),
            };
            async move {
                Ok(hyper::Response::builder()
                    .body(http_body_util::Full::new(body))
                    .unwrap())
            }
        });

        // 1a. System-clock BandwidthLimiter + HstsStore: drain the 4 KiB burst,
        //     then run two barrier-synchronized concurrent `BlockingTokioClient`
        //     downloads bounded by `read_timeout`.
        let hsts = crate::HstsStore::new();
        let bw_limiter = crate::BandwidthLimiter::new(4_000).unwrap();
        let bw_engine = crate::TokioClient::builder()
            .system_bandwidth_limiter(bw_limiter.clone())
            .system_hsts(hsts.clone())
            .build()
            .unwrap();
        assert!(bw_engine.bandwidth_limiter().unwrap().is_system_clock());
        assert!(bw_engine.hsts().unwrap().is_system_clock());

        let bw_client1 = crate::BlockingTokioClient::new(bw_engine.clone()).unwrap();
        let bw_client2 = crate::BlockingTokioClient::new(bw_engine).unwrap();

        let drained = bw_client1
            .get(&format!("http://{addr}/drain"))
            .unwrap()
            .timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(5))
            .send()
            .unwrap()
            .bytes()
            .unwrap();
        assert_eq!(drained, payload_drain);

        let part_url = Arc::new(format!("http://{addr}/part"));
        let bw_barrier = Arc::new(Barrier::new(2));
        let (r1, r2) = std::thread::scope(|scope| {
            let u1 = Arc::clone(&part_url);
            let b1 = Arc::clone(&bw_barrier);
            let h1 = scope.spawn(move || {
                b1.wait();
                bw_client1
                    .get(&u1)
                    .unwrap()
                    .timeout(Duration::from_secs(5))
                    .read_timeout(Duration::from_secs(5))
                    .send()
                    .unwrap()
                    .bytes()
                    .unwrap()
            });
            let u2 = Arc::clone(&part_url);
            let b2 = Arc::clone(&bw_barrier);
            let h2 = scope.spawn(move || {
                b2.wait();
                bw_client2
                    .get(&u2)
                    .unwrap()
                    .timeout(Duration::from_secs(5))
                    .read_timeout(Duration::from_secs(5))
                    .send()
                    .unwrap()
                    .bytes()
                    .unwrap()
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });
        assert_eq!(r1, payload_part);
        assert_eq!(r2, payload_part);
        assert!(bw_limiter.is_system_clock());

        // 1b. System-clock RateLimiter: exhaust the 1-token burst, then run 4
        //     concurrent requests (2 per client) behind a barrier across two
        //     distinct `BlockingTokioClient` sessions.
        let rate_limiter = crate::RateLimiter::new(1, Duration::from_millis(40)).unwrap();
        let rl_engine = crate::TokioClient::builder()
            .system_rate_limiter(rate_limiter.clone())
            .build()
            .unwrap();
        assert!(rl_engine.rate_limiter().unwrap().is_system_clock());
        let rl_client1 = crate::BlockingTokioClient::new(rl_engine.clone()).unwrap();
        let rl_client2 = crate::BlockingTokioClient::new(rl_engine).unwrap();

        let ping_url = Arc::new(format!("http://{addr}/ping"));
        // Consume the single initial burst token before starting the timed race.
        assert_eq!(
            rl_client1
                .get(&ping_url)
                .unwrap()
                .timeout(Duration::from_secs(5))
                .send()
                .unwrap()
                .bytes()
                .unwrap(),
            Bytes::from_static(b"ok")
        );

        let rl_barrier = Arc::new(Barrier::new(2));
        let rl_start = std::time::Instant::now();
        std::thread::scope(|scope| {
            for client in [rl_client1, rl_client2] {
                let u = Arc::clone(&ping_url);
                let b = Arc::clone(&rl_barrier);
                scope.spawn(move || {
                    b.wait();
                    for _ in 0..2 {
                        let body = client
                            .get(&u)
                            .unwrap()
                            .timeout(Duration::from_secs(5))
                            .send()
                            .unwrap()
                            .bytes()
                            .unwrap();
                        assert_eq!(body, Bytes::from_static(b"ok"));
                    }
                });
            }
        });
        // 4 requests after consuming the initial burst on a 1-token / 40 ms
        // bucket require at least 3 refill intervals (>= 120 ms, or 4 / ~160 ms
        // when the warm-up completes within 40 ms); verify pacing wasn't bypassed.
        assert!(
            rl_start.elapsed() >= Duration::from_millis(120),
            "expected >= 120ms for 4 rate-limited refills across two BlockingTokioClients, got {:?}",
            rl_start.elapsed()
        );
        assert!(rate_limiter.is_system_clock());

        // 2. System-clock HstsStore shared across BlockingTokioClients keeps
        //    entries live on the OS monotonic clock after the writing client is
        //    dropped.
        let writer = crate::BlockingTokioClient::new(
            crate::TokioClient::builder()
                .system_hsts(hsts.clone())
                .build()
                .unwrap(),
        )
        .unwrap();
        let mut sts_headers = HeaderMap::new();
        sts_headers.insert(
            "strict-transport-security",
            http::HeaderValue::from_static("max-age=60"),
        );
        writer
            .inner()
            .hsts()
            .unwrap()
            .store_from_response("blocking-shared.example", &sts_headers);
        drop(writer);
        assert!(hsts.should_upgrade("blocking-shared.example"));
    }

    #[cfg(all(feature = "tokio", not(miri)))]
    #[test]
    fn blocking_tokio_clients_share_runtime_bound_shortcuts_after_session_drop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let addr = aioduct_test_server::h1::spawn_h1_server_with(move |_req| {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok(hyper::Response::builder()
                    .header("cache-control", "max-age=60")
                    .body(http_body_util::Full::new(Bytes::from_static(
                        b"cached-blocking-body",
                    )))
                    .unwrap())
            }
        });

        let engine = crate::TokioClient::builder()
            .with_default_cache()
            .with_hsts()
            .max_requests_per_sec(100)
            .max_download_speed(64 * 1024)
            .build()
            .unwrap();
        assert!(!engine.cache().unwrap().is_system_clock());
        assert!(!engine.hsts().unwrap().is_system_clock());
        assert!(!engine.rate_limiter().unwrap().is_system_clock());
        assert!(!engine.bandwidth_limiter().unwrap().is_system_clock());

        let client1 = crate::BlockingTokioClient::new(engine.clone()).unwrap();
        let client2 = crate::BlockingTokioClient::new(engine).unwrap();

        let url = format!("http://{addr}/item");
        let first = client1
            .get(&url)
            .unwrap()
            .timeout(Duration::from_secs(5))
            .send()
            .unwrap()
            .bytes()
            .unwrap();
        assert_eq!(first.as_ref(), b"cached-blocking-body");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let mut sts_headers = HeaderMap::new();
        sts_headers.insert(
            "strict-transport-security",
            http::HeaderValue::from_static("max-age=60"),
        );
        client1
            .inner()
            .hsts()
            .unwrap()
            .store_from_response("rt-blocking.example", &sts_headers);

        // Dropping the first blocking session's Tokio runtime must not break
        // shared runtime-bound stores on the surviving client2 session.
        drop(client1);

        let second = client2
            .get(&url)
            .unwrap()
            .timeout(Duration::from_secs(5))
            .send()
            .unwrap();
        assert!(second.headers().contains_key("age"));
        assert_eq!(second.bytes().unwrap().as_ref(), b"cached-blocking-body");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "client2 must get a fresh hit from the shared runtime-bound cache after client1 drops"
        );
        assert!(
            client2
                .inner()
                .hsts()
                .unwrap()
                .should_upgrade("rt-blocking.example")
        );
    }
}
