use std::fmt::Write as _;
use std::future::Future;
use std::marker::PhantomData;
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Uri, Version};

use crate::body::RequestBody;
use crate::body::RequestBodySend;
use crate::client::{
    AttemptTimeouts, BodyReplayability, FinalizedRequestState, HttpEngineSend, ReplayReason,
    RequestReplayPolicy,
};
use crate::error::{AioductError, BuilderError};
use crate::pool::ProtocolHint;
use crate::response::Response;
use crate::retry::RetryConfig;
use crate::runtime::{ConnectorSend, RuntimePoll};
use crate::timeout::Timeout;

use super::EngineRef;

// Consume only immediately available wire frames when discarding a coalesced
// 421. Reaching EOF preserves reuse of the healthy multiplexed connection.
// A streaming error response must neither delay recovery nor monopolize a poll.
fn discard_ready_frames(response: &mut Response) -> (Result<bool, AioductError>, u64) {
    use http_body::Body;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    let body = response.body_mut();
    let mut bytes = 0;
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..16 {
        match Pin::new(&mut *body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    bytes += data.len() as u64;
                }
            }
            Poll::Ready(None) => return (Ok(true), bytes),
            Poll::Ready(Some(Err(error))) => return (Err(error), bytes),
            Poll::Pending => return (Ok(false), bytes),
        }
    }
    (Ok(body.is_end_stream()), bytes)
}

/// Builder for configuring and sending an HTTP request.
#[must_use = "a RequestBuilder does nothing unless you call `.send()` or `.build()`"]
pub struct RequestBuilderSend<
    'a,
    R: RuntimePoll,
    C: ConnectorSend,
    O: crate::observer::Observer = crate::observer::NoopObserver,
> {
    client: EngineRef<'a, HttpEngineSend<R, C, O>>,
    observation_disabled: bool,
    observation_context: Option<O::Context>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Option<RequestBody>,
    version: Option<Version>,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    no_decompression: bool,
    bypass_cache: bool,
    max_download_bytes: Option<u64>,
    force_no_timeout: bool,
    retry: Option<RetryConfig>,
    force_addr: Option<std::net::SocketAddr>,
    protocol_hint: ProtocolHint,
    automatic_content_digest: Option<bool>,
    builder_error: Option<BuilderError>,
    /// Original URL fragment from the user-provided URL string.
    /// Preserved across redirects per RFC 7231 Section 7.1.2.
    fragment: Option<String>,
    _runtime: PhantomData<(R, C)>,
}

impl<R: RuntimePoll, C: ConnectorSend, O: crate::observer::Observer> std::fmt::Debug
    for RequestBuilderSend<'_, R, C, O>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestBuilderSend")
            .field("method", &self.method)
            .field("uri", &self.uri)
            .field("body", &self.body)
            .finish()
    }
}

impl<'a, R: RuntimePoll, C: ConnectorSend, O> RequestBuilderSend<'a, R, C, O>
where
    O: crate::observer::Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
{
    pub(crate) fn new(
        client: &'a HttpEngineSend<R, C, O>,
        method: Method,
        uri: Uri,
        fragment: Option<String>,
    ) -> Self {
        Self {
            client: EngineRef::Borrowed(client),
            observation_disabled: false,
            observation_context: None,
            method,
            uri,
            headers: HeaderMap::new(),
            body: None,
            version: None,
            timeout: None,
            connect_timeout: None,
            read_timeout: None,
            write_timeout: None,
            no_decompression: false,
            bypass_cache: false,
            max_download_bytes: None,
            force_no_timeout: false,
            retry: None,
            force_addr: None,
            protocol_hint: ProtocolHint::Auto,
            automatic_content_digest: None,
            builder_error: None,
            fragment,
            _runtime: PhantomData,
        }
    }

    pub(crate) fn new_owned(
        client: HttpEngineSend<R, C, O>,
        method: Method,
        uri: Uri,
        fragment: Option<String>,
    ) -> Self {
        Self {
            client: EngineRef::Owned(Box::new(client)),
            observation_disabled: false,
            observation_context: None,
            method,
            uri,
            headers: HeaderMap::new(),
            body: None,
            version: None,
            timeout: None,
            connect_timeout: None,
            read_timeout: None,
            write_timeout: None,
            no_decompression: false,
            bypass_cache: false,
            max_download_bytes: None,
            force_no_timeout: false,
            retry: None,
            force_addr: None,
            protocol_hint: ProtocolHint::Auto,
            automatic_content_digest: None,
            builder_error: None,
            fragment,
            _runtime: PhantomData,
        }
    }

    /// Disable observation for this logical request, including retries and redirects.
    /// The observer's `begin` method is not called.
    pub fn disable_observation(mut self) -> Self {
        self.observation_disabled = true;
        self
    }

    /// Supply the observer's associated context before this request executes.
    /// Omitting context does not disable observation.
    pub fn observation_context(mut self, context: O::Context) -> Self {
        self.observation_context = Some(context);
        self
    }

    /// Add a typed header to the request.
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// Add multiple headers to the request.
    pub fn headers(mut self, headers: HeaderMap) -> Self {
        self.headers.extend(headers);
        self
    }

    /// Add a header from string name and value.
    pub fn header_str(mut self, name: &str, value: &str) -> Result<Self, AioductError> {
        let name: HeaderName = name.parse().map_err(|e: http::header::InvalidHeaderName| {
            AioductError::InvalidHeader(e.to_string())
        })?;
        let value: HeaderValue = value
            .parse()
            .map_err(|e: http::header::InvalidHeaderValue| {
                AioductError::InvalidHeader(e.to_string())
            })?;
        self.headers.insert(name, value);
        Ok(self)
    }

    /// Set a Bearer token Authorization header.
    ///
    /// If the token contains invalid header characters, the builder records an
    /// error returned by [`build`](Self::build) or [`send`](Self::send).
    pub fn bearer_auth(mut self, token: &str) -> Self {
        let Ok(value) = HeaderValue::from_str(&format!("Bearer {token}")) else {
            BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_header("invalid bearer token header value"),
            );
            return self;
        };
        self.headers.insert(AUTHORIZATION, value);
        self
    }

    /// Set a Basic Authorization header.
    ///
    /// If the username or password produce an invalid header value, the builder
    /// records an error returned by [`build`](Self::build) or [`send`](Self::send).
    pub fn basic_auth(mut self, username: &str, password: Option<&str>) -> Self {
        use base64::engine::{Engine, general_purpose::STANDARD};
        let credentials = match password {
            Some(pw) => format!("{username}:{pw}"),
            None => format!("{username}:"),
        };
        let encoded = STANDARD.encode(credentials);
        let Ok(value) = HeaderValue::from_str(&format!("Basic {encoded}")) else {
            BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_header("invalid basic authorization header value"),
            );
            return self;
        };
        self.headers.insert(AUTHORIZATION, value);
        self
    }

    /// Append URL query parameters from string pairs.
    pub fn query(mut self, params: &[(&str, &str)]) -> Self {
        use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
        const QUERY_ENCODE: &AsciiSet = &CONTROLS
            .add(b' ')
            .add(b'"')
            .add(b'#')
            .add(b'<')
            .add(b'>')
            .add(b'&')
            .add(b'=')
            .add(b'+')
            .add(b'%');

        let mut uri_str = self.uri.to_string();
        let has_query = self.uri.query().is_some();
        for (i, (key, val)) in params.iter().enumerate() {
            let sep = if i == 0 && !has_query { '?' } else { '&' };
            let key = utf8_percent_encode(key, QUERY_ENCODE);
            let val = utf8_percent_encode(val, QUERY_ENCODE);
            let _ = write!(uri_str, "{sep}{key}={val}");
        }
        match uri_str.parse() {
            Ok(new_uri) => self.uri = new_uri,
            Err(e) => BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_url(format!("failed to append query parameters: {e}")),
            ),
        }
        self
    }

    #[cfg(feature = "json")]
    /// Append URL query parameters from a serializable value.
    pub fn query_serde(mut self, params: &impl serde::Serialize) -> Result<Self, AioductError> {
        let query_string =
            serde_urlencoded::to_string(params).map_err(|e| AioductError::Other(Box::new(e)))?;
        if !query_string.is_empty() {
            let mut uri_str = self.uri.to_string();
            let sep = if self.uri.query().is_some() { '&' } else { '?' };
            let _ = write!(uri_str, "{sep}{query_string}");
            let new_uri = uri_str.parse().map_err(|e| {
                AioductError::InvalidUrl(format!("failed to append query parameters: {e}"))
            })?;
            self.uri = new_uri;
        }
        Ok(self)
    }

    /// Set a buffered request body.
    ///
    /// If another body-setter method (`json()`, `form()`, `multipart()`, etc.)
    /// is called after this, the body will be silently replaced.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Some(RequestBody::Buffered(body.into()));
        self
    }

    /// Set a streaming request body.
    ///
    /// If another body-setter method (`body()`, `json()`, `form()`, etc.)
    /// is called after this, the body will be silently replaced.
    pub fn body_stream(mut self, body: RequestBodySend) -> Self {
        self.body = Some(RequestBody::Streaming(body));
        self
    }

    /// Override automatic `Content-Digest` generation for this request.
    ///
    /// When enabled, dispatch inserts a SHA-256 `Content-Digest` header for a
    /// buffered body that does not already have one. Streaming
    /// bodies are not buffered; set `Content-Digest`
    /// explicitly for those requests.
    pub fn automatic_content_digest(mut self, enable: bool) -> Self {
        self.automatic_content_digest = Some(enable);
        self
    }

    #[cfg(feature = "json")]
    /// Serialize a value as JSON and set it as the request body.
    ///
    /// If another body-setter method is called after this, the body will be
    /// silently replaced.
    pub fn json(mut self, value: &impl serde::Serialize) -> Result<Self, AioductError> {
        let bytes = serde_json::to_vec(value).map_err(|e| AioductError::Other(Box::new(e)))?;
        self.headers
            .entry(http::header::CONTENT_TYPE)
            .or_insert_with(|| HeaderValue::from_static("application/json"));
        self.body = Some(RequestBody::Buffered(bytes.into()));
        Ok(self)
    }

    /// Set a URL-encoded form body from string pairs.
    ///
    /// If another body-setter method is called after this, the body will be
    /// silently replaced.
    pub fn form(mut self, params: &[(&str, &str)]) -> Self {
        use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
        const FORM_ENCODE: &AsciiSet = &CONTROLS
            .add(b' ')
            .add(b'"')
            .add(b'#')
            .add(b'<')
            .add(b'>')
            .add(b'&')
            .add(b'=')
            .add(b'+')
            .add(b'%');

        let mut encoded = String::new();
        for (i, (key, val)) in params.iter().enumerate() {
            if i > 0 {
                encoded.push('&');
            }
            let k = utf8_percent_encode(key, FORM_ENCODE);
            let v = utf8_percent_encode(val, FORM_ENCODE);
            let _ = write!(encoded, "{k}={v}");
        }
        let encoded = encoded.replace("%20", "+");
        self.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        self.body = Some(RequestBody::Buffered(encoded.into()));
        self
    }

    #[cfg(feature = "json")]
    /// Set a URL-encoded form body from a serializable value.
    ///
    /// If another body-setter method is called after this, the body will be
    /// silently replaced.
    pub fn form_serde(mut self, value: &impl serde::Serialize) -> Result<Self, AioductError> {
        let encoded =
            serde_urlencoded::to_string(value).map_err(|e| AioductError::Other(Box::new(e)))?;
        self.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        self.body = Some(RequestBody::Buffered(encoded.into()));
        Ok(self)
    }

    /// Set a multipart/form-data body.
    ///
    /// If another body-setter method is called after this, the body will be
    /// silently replaced.
    pub fn multipart(mut self, multipart: crate::multipart::Multipart) -> Self {
        if let Err(err) = multipart.validate() {
            BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_header(err.to_string()),
            );
            return self;
        }
        let ct = multipart.content_type();
        // Content-type is constructed from valid parts
        let Ok(value) = HeaderValue::from_str(&ct) else {
            BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_header("invalid multipart content-type header value"),
            );
            return self;
        };
        self.headers.insert(http::header::CONTENT_TYPE, value);
        if multipart.has_streaming_parts() {
            self.body = Some(RequestBody::Streaming(multipart.into_streaming_body()));
        } else {
            self.body = Some(RequestBody::Buffered(multipart.into_bytes()));
        }
        self
    }

    /// Force a specific HTTP version.
    ///
    /// On an HTTP/3-enabled client, `Version::HTTP_3` uses an eligible
    /// Alt-Svc endpoint or dials the HTTPS origin over QUIC. DNS and QUIC
    /// setup errors propagate to the caller for that attempt.
    pub fn version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    /// Returns the request method.
    pub fn method_ref(&self) -> &Method {
        &self.method
    }

    /// Returns the request URL, after any base-URL resolution.
    pub fn url(&self) -> &Uri {
        &self.uri
    }

    /// Returns the headers configured on this builder so far.
    ///
    /// This reflects headers added via [`header`](Self::header) and friends, not
    /// the client's default headers (those are merged at send time).
    pub fn headers_ref(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the request body configured on this builder, if any.
    ///
    /// Returns `None` if no body-setter method has been called.
    pub fn body_ref(&self) -> Option<&RequestBody> {
        self.body.as_ref()
    }

    /// Set a timeout for this request, overriding the client default.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Set a timeout for establishing this request's connection.
    ///
    /// This overrides the client's default connect timeout. The request or
    /// client overall timeout still bounds the whole request.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Set a timeout for writing (uploading) the request body.
    ///
    /// This overrides the client's default write timeout.
    pub fn write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = Some(timeout);
        self
    }

    /// Set a timeout for gaps between response body data chunks.
    ///
    /// This overrides the client's default read timeout for this request only.
    /// It applies to response body reads, not to waiting for response headers.
    /// If no body data arrives within this duration the request fails with
    /// [`AioductError::ReadTimeout`](crate::AioductError::ReadTimeout).
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = Some(timeout);
        self
    }

    /// Disable automatic response decompression for this request.
    ///
    /// Overrides the client default: the `Accept-Encoding` request header is not
    /// added and the response body is returned exactly as received (no gzip /
    /// brotli / zstd / deflate decoding). Useful for proxying or inspecting raw
    /// compressed bytes.
    pub fn no_decompression(mut self) -> Self {
        self.no_decompression = true;
        self
    }

    pub(crate) fn max_download_bytes(mut self, limit: u64) -> Self {
        self.max_download_bytes = Some(limit);
        self
    }

    pub(crate) fn bypass_cache(mut self) -> Self {
        self.bypass_cache = true;
        self
    }

    /// Disable the overall request timeout for this specific request.
    ///
    /// Use when the client has a default timeout but this request
    /// (e.g., a long-running upload) should not be bounded.
    pub fn no_timeout(mut self) -> Self {
        self.force_no_timeout = true;
        self
    }

    /// Force this request to connect to a specific address, bypassing DNS
    /// resolution and Happy Eyeballs.
    ///
    /// The `Host` header and TLS server name are still taken from the request
    /// URL. When a proxy route is selected, the proxy hops are resolved
    /// normally and this address overrides only the final tunnel destination.
    /// With client-side load balancing configured, a cross-origin redirect
    /// clears the override and a proxy route to a named origin is unsupported.
    /// Use this with [`HttpEngineSend::resolve_all`] to implement custom
    /// load-balancing:
    ///
    /// ```ignore
    /// let addrs = client.resolve_all("my-svc.local", 8080).await?;
    /// let chosen = my_selector.select(&addrs);
    /// let resp = client.get("http://my-svc.local/api")
    ///     .force_addr(chosen)
    ///     .send().await?;
    /// ```
    pub fn force_addr(mut self, addr: std::net::SocketAddr) -> Self {
        self.force_addr = Some(addr);
        self
    }

    /// Use HTTP/2 prior knowledge (h2c) for this request.
    pub fn h2c_prior_knowledge(mut self) -> Self {
        self.protocol_hint = ProtocolHint::H2c;
        self
    }

    /// Set a retry configuration for this request.
    pub fn retry(mut self, config: RetryConfig) -> Self {
        self.retry = Some(config);
        self
    }

    /// Set upgrade headers for a WebSocket handshake.
    ///
    /// This sets `Connection: Upgrade`, `Upgrade: websocket`,
    /// `Sec-WebSocket-Version: 13`, a random `Sec-WebSocket-Key`, and forces HTTP/1.1.
    /// After calling `send()`, check for status 101 and call `response.upgrade()`.
    pub fn upgrade(mut self) -> Self {
        self.headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
        self.headers
            .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        self.headers.insert(
            http::header::SEC_WEBSOCKET_VERSION,
            HeaderValue::from_static("13"),
        );
        let key = super::generate_websocket_key();
        match HeaderValue::from_str(&key) {
            Ok(val) => {
                self.headers.insert(http::header::SEC_WEBSOCKET_KEY, val);
            }
            Err(e) => BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_header(format!("invalid websocket key header value: {e}")),
            ),
        }
        self.version = Some(Version::HTTP_11);
        self
    }

    /// Build the request without sending it.
    ///
    /// Returns the configured `http::Request` for inspection or manual sending.
    pub fn build(mut self) -> Result<http::Request<RequestBody>, AioductError> {
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error());
        }
        let body = self
            .body
            .take()
            .unwrap_or(RequestBody::Buffered(Bytes::new()));
        let mut builder = http::Request::builder().method(self.method).uri(self.uri);
        if let Some(ver) = self.version {
            builder = builder.version(ver);
        }
        for (name, value) in &self.headers {
            builder = builder.header(name, value);
        }
        let mut req = builder.body(body).map_err(AioductError::Http)?;
        if self.protocol_hint != ProtocolHint::Auto {
            req.extensions_mut().insert(self.protocol_hint);
        }
        Ok(req)
    }

    /// Clone this request builder if the body is cloneable (buffered).
    /// Returns `None` if the body is a non-cloneable stream.
    pub fn try_clone(&self) -> Option<Self>
    where
        O::Context: Clone,
    {
        let cloned_body = match &self.body {
            Some(b) => Some(b.try_clone()?),
            None => None,
        };
        Some(Self {
            client: self.client.try_clone_for_lifetime(),
            observation_disabled: self.observation_disabled,
            observation_context: self.observation_context.clone(),
            method: self.method.clone(),
            uri: self.uri.clone(),
            headers: self.headers.clone(),
            body: cloned_body,
            version: self.version,
            timeout: self.timeout,
            connect_timeout: self.connect_timeout,
            read_timeout: self.read_timeout,
            write_timeout: self.write_timeout,
            no_decompression: self.no_decompression,
            bypass_cache: self.bypass_cache,
            max_download_bytes: self.max_download_bytes,
            force_no_timeout: self.force_no_timeout,
            retry: self.retry.clone(),
            force_addr: self.force_addr,
            protocol_hint: self.protocol_hint,
            automatic_content_digest: self.automatic_content_digest,
            builder_error: self.builder_error.clone(),
            fragment: self.fragment.clone(),
            _runtime: PhantomData,
        })
    }

    /// Send the request and return the response.
    ///
    /// On failure, returns [`AioductError`] with the URL that was being
    /// requested. Read it with [`AioductError::url()`], or call classifiers
    /// such as [`AioductError::is_timeout()`] directly.
    pub fn send(self) -> impl Future<Output = Result<Response, AioductError>> {
        // Return the dispatch future directly so an outer async block does
        // not retain another builder-sized slot in every request future.
        self.send_inner(None)
    }

    // Download GETs carry one attempt count through dispatch, authentication,
    // prefix continuation and body retries. Only the download knows when
    // the body has succeeded and can credit the shared retry budget.
    pub(crate) async fn send_inner(
        self,
        part_attempt: Option<&mut u32>,
    ) -> Result<Response, AioductError> {
        let mut this = self;
        let url = this.uri.clone();
        if let Some(error) = this.builder_error.take() {
            return Err(error.into_error().with_url(url));
        }
        let client = this.client.try_clone_for_lifetime();
        let mut observation = if this.observation_disabled {
            None
        } else {
            crate::observer::SendRequestObservationHandle::new(
                &*client.observer,
                crate::observer::RequestInfo {
                    method: &this.method,
                    initial_uri: &this.uri,
                },
                this.observation_context.take(),
            )
        };
        let self_ = this;
        let max_download_bytes = self_.max_download_bytes;
        let effective_retry = self_
            .retry
            .as_ref()
            .or(self_.client.default_retry())
            .cloned();

        // Keep the public send future small even as the internal dispatch
        // state machine grows. Callers commonly join many requests on one
        // executor stack, so embedding either complete path here can exhaust
        // that stack before any I/O is polled.
        let counter = observation
            .as_ref()
            .and_then(|observation| observation.attempt_counter());
        let attempt_observer = observation
            .as_ref()
            .and_then(|observation| observation.attempt_observer());
        let result = match effective_retry {
            Some(config) => {
                Box::pin(self_.send_with_retry(config, counter, attempt_observer, part_attempt))
                    .await
            }
            None => Box::pin(self_.send_once(counter, attempt_observer)).await,
        };

        // The retry layer has selected the final response. Body processing is
        // deliberately outside it: cache pre-reading must not broaden retry
        // compared with consuming the same response without a cache.
        let result = match result {
            Ok(mut pending) => {
                if let Some(observation) = &observation {
                    observation.observe_headers(pending.info());
                }
                if let Some(observation) = &observation {
                    pending.response = observation.count_original_data(pending.response);
                }
                let completion_timeout = pending.processing_timeout;
                let awaiting_handoff = pending.awaiting_handoff;
                let complete = async {
                    match pending.processing {
                        Some(processing) => {
                            client
                                .finalize_response_send(
                                    pending.response,
                                    *processing,
                                    max_download_bytes,
                                )
                                .await
                        }
                        None => Ok((pending.response, false)),
                    }
                };
                let completed = match completion_timeout {
                    Some(duration) => {
                        Timeout::WithTimeout {
                            future: complete,
                            sleep: R::sleep(duration),
                        }
                        .await
                    }
                    None => complete.await,
                };
                match completed {
                    Ok((mut response, buffered)) => {
                        if let Some(observation) = &mut observation {
                            if buffered {
                                observation.finish_ended();
                            }
                            // A completed HTTP body may still carry an independent
                            // SSE receiver through the buffered replay conversion.
                            observation.attach_to_send_response(&mut response, awaiting_handoff);
                        }
                        Ok(response)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        if let (Err(error), Some(observation)) = (&result, &mut observation) {
            observation.finish_failed(error);
        }
        result.map_err(|error| error.with_url(url))
    }

    async fn send_once(
        self,
        counter: Option<crate::observer::RequestAttemptCounter>,
        attempt_observer: Option<crate::observer::SendAttemptObserver>,
    ) -> Result<crate::client::PendingResponse, AioductError> {
        let effective_timeout = if self.force_no_timeout {
            None
        } else {
            self.timeout.or(self.client.default_timeout())
        };
        let effective_connect_timeout = self
            .connect_timeout
            .or(self.client.default_connect_timeout());
        let effective_write_timeout = self.write_timeout.or(self.client.default_write_timeout());
        let effective_read_timeout = self.read_timeout.or(self.client.default_read_timeout());
        let automatic_content_digest = self
            .automatic_content_digest
            .unwrap_or(self.client.core.automatic_content_digest);
        let timeouts = AttemptTimeouts::new(effective_connect_timeout, effective_timeout);
        let execute_fut = self.client.execute_send(
            self.method,
            self.uri,
            self.headers,
            self.body,
            self.version,
            timeouts,
            effective_write_timeout,
            effective_read_timeout,
            self.no_decompression,
            self.bypass_cache,
            self.force_addr,
            self.protocol_hint,
            automatic_content_digest,
            self.fragment,
            None,
            counter.as_ref(),
            attempt_observer.as_ref(),
        );

        let result = match effective_timeout {
            Some(duration) => {
                Timeout::WithTimeout {
                    future: execute_fut,
                    sleep: R::sleep(duration),
                }
                .await
            }
            None => execute_fut.await,
        };
        if let (Err(error), Some(observer)) = (&result, &attempt_observer) {
            observer.failed(
                counter
                    .as_ref()
                    .map_or(0, crate::observer::RequestAttemptCounter::current),
                error,
            );
        }
        result.map(|pending| pending.with_remaining_timeout(timeouts))
    }

    async fn send_with_retry(
        self,
        config: RetryConfig,
        counter: Option<crate::observer::RequestAttemptCounter>,
        attempt_observer: Option<crate::observer::SendAttemptObserver>,
        mut part_attempt: Option<&mut u32>,
    ) -> Result<crate::client::PendingResponse, AioductError> {
        let effective_timeout = if self.force_no_timeout {
            None
        } else {
            self.timeout.or(self.client.default_timeout())
        };
        let effective_connect_timeout = self
            .connect_timeout
            .or(self.client.default_connect_timeout());
        let effective_write_timeout = self.write_timeout.or(self.client.default_write_timeout());
        let effective_read_timeout = self.read_timeout.or(self.client.default_read_timeout());
        let automatic_content_digest = self
            .automatic_content_digest
            .unwrap_or(self.client.core.automatic_content_digest);
        let body_replayability = match self.body.as_ref() {
            Some(RequestBody::Buffered(_)) => BodyReplayability::Replayable,
            Some(RequestBody::Streaming(_)) => BodyReplayability::OneShot,
            None => BodyReplayability::Empty,
        };
        let mut body = self.body;
        let mut retry_after_delay: Option<Duration> = None;
        let first_attempt = part_attempt.as_deref().copied().unwrap_or(0);
        let finalized_request = std::sync::Mutex::new(
            FinalizedRequestState::new(
                self.method.clone(),
                body_replayability,
                config.max_retries,
                config.budget.clone(),
            )
            .with_retry_attempt(first_attempt),
        );
        let mut attempt = first_attempt;
        // A coalesced 421 recovery keeps the first attempt's absolute timeout,
        // including backoff. Other configured retries retain their per-attempt timeout.
        let mut recovery_timeouts: Option<AttemptTimeouts> = None;

        loop {
            if attempt > first_attempt {
                let delay = retry_after_delay
                    .take()
                    .unwrap_or_else(|| config.delay_for_attempt(attempt - 1));
                let backoff = attempt_observer
                    .as_ref()
                    .and_then(|observer| observer.backoff(delay));
                if let Some(remaining) =
                    recovery_timeouts.and_then(AttemptTimeouts::request_remaining)
                    && delay >= remaining
                {
                    R::sleep(remaining).await;
                    return Err(AioductError::Timeout);
                }
                R::sleep(delay).await;
                if let Some(backoff) = backoff {
                    backoff.complete();
                }
            }

            let body_for_attempt = match &mut body {
                Some(RequestBody::Buffered(b)) => Some(RequestBody::Buffered(b.clone())),
                Some(RequestBody::Streaming(_)) => body.take(),
                None => None,
            };

            let recovering = recovery_timeouts.is_some();
            let timeouts = recovery_timeouts.take().unwrap_or_else(|| {
                AttemptTimeouts::new(effective_connect_timeout, effective_timeout)
            });
            let attempt_timeout = timeouts.request_remaining();
            if recovering && attempt_timeout == Some(Duration::ZERO) {
                return Err(AioductError::Timeout);
            }
            let execute_fut = self.client.execute_send(
                self.method.clone(),
                self.uri.clone(),
                self.headers.clone(),
                body_for_attempt,
                self.version,
                timeouts,
                effective_write_timeout,
                effective_read_timeout,
                self.no_decompression,
                self.bypass_cache,
                self.force_addr,
                self.protocol_hint,
                automatic_content_digest,
                self.fragment.clone(),
                Some(&finalized_request),
                counter.as_ref(),
                attempt_observer.as_ref(),
            );

            let result = match attempt_timeout {
                Some(duration) => crate::timeout::race_deadline(execute_fut, R::sleep(duration))
                    .await
                    .unwrap_or(Err(AioductError::Timeout)),
                None => execute_fut.await,
            };
            // The inherited deadline ends a 421 recovery even when the queue
            // reports it before the outer timer gets polled.
            if recovering
                && result
                    .as_ref()
                    .is_err_and(|error| timeouts.request_timed_out(error))
            {
                if let Some(observer) = &attempt_observer {
                    observer.failed(
                        counter
                            .as_ref()
                            .map_or(0, crate::observer::RequestAttemptCounter::current),
                        &AioductError::Timeout,
                    );
                }
                return Err(AioductError::Timeout);
            }
            let (wire_method, replay_policy, has_replay_snapshot, current_attempt, recovered_421) = {
                let finalized_request = finalized_request
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                (
                    finalized_request.method().clone(),
                    RequestReplayPolicy::new(finalized_request.method(), finalized_request.body()),
                    finalized_request.has_replay_snapshot(),
                    finalized_request.retry_attempt(),
                    finalized_request.rejected_alias.is_some(),
                )
            };
            attempt = current_attempt;
            if let Some(spent) = part_attempt.as_deref_mut() {
                *spent = attempt;
            }

            let result = result.map(|pending| pending.with_remaining_timeout(timeouts));
            match result {
                Ok(mut resp) => {
                    let rejected = resp
                        .response
                        .extensions()
                        .get::<std::sync::Arc<crate::pool::RejectedAlias>>();
                    if recovered_421 && resp.status() == http::StatusCode::MISDIRECTED_REQUEST {
                        return Ok(resp);
                    }
                    let default_should_retry = config.retry_on_status
                        && (rejected.is_some()
                            || (crate::retry::is_retryable_status(resp.status())
                                && crate::retry::is_idempotent(&wire_method)));
                    let should_retry =
                        match config.classify_status(resp.status(), &wire_method, attempt) {
                            crate::retry::RetryDecision::Retry => true,
                            crate::retry::RetryDecision::DoNotRetry => false,
                            crate::retry::RetryDecision::UseDefault => default_should_retry,
                        };
                    let can_retry = has_replay_snapshot
                        && replay_policy.permits(ReplayReason::Configured {
                            method_authorized: should_retry,
                        });
                    let next_attempt = if can_retry {
                        let mut state = finalized_request
                            .lock()
                            .unwrap_or_else(|error| error.into_inner());
                        let next = state.try_start_configured_retry();
                        if let (Some(attempt), Some(alias)) = (next, rejected) {
                            state.rejected_alias = Some((attempt, alias.clone()));
                            recovery_timeouts = Some(timeouts);
                        }
                        next
                    } else {
                        None
                    };
                    if let Some(next_attempt) = next_attempt {
                        retry_after_delay = crate::retry::parse_retry_after(resp.headers());
                        if let Some(observer) = &attempt_observer {
                            let attempt = counter
                                .as_ref()
                                .map_or(0, crate::observer::RequestAttemptCounter::current);
                            observer.response_disposition(
                                attempt,
                                crate::observer::ResponseInfo {
                                    status: resp.status(),
                                    version: Some(resp.response.version()),
                                    source: crate::observer::ResponseSource::Transport,
                                },
                                crate::observer::ResponseDisposition::Retry,
                            );
                            observer.retry_scheduled(
                                attempt,
                                attempt.saturating_add(1),
                                crate::observer::RetryReason::ResponseStatus(resp.status()),
                            );
                        }

                        let cleanup = attempt_observer.as_ref().and_then(|observer| {
                            observer.cleanup(
                                counter
                                    .as_ref()
                                    .map_or(0, crate::observer::RequestAttemptCounter::current),
                            )
                        });
                        if rejected.is_some() {
                            let (result, bytes) = discard_ready_frames(&mut resp.response);
                            if let Some(cleanup) = cleanup {
                                use crate::observer::CleanupState;
                                let state = match &result {
                                    Ok(true) => CleanupState::Drained,
                                    Ok(false) => CleanupState::Stopped,
                                    Err(error) => CleanupState::Failed { error },
                                };
                                cleanup.finish(state, Some(bytes));
                            }
                        } else if let Some(cleanup) = cleanup {
                            cleanup.finish(crate::observer::CleanupState::Stopped, None);
                        }
                        drop(resp);
                        attempt = next_attempt;
                        continue;
                    }
                    if finalized_request
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .retry_budget_denied()
                    {
                        return Ok(resp);
                    }
                    if part_attempt.is_none()
                        && let Some(ref budget) = config.budget
                    {
                        budget.deposit();
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    let default_should_retry = crate::retry::is_retryable_error(&e)
                        && crate::retry::is_idempotent(&wire_method);
                    let should_retry = match config.classify_error(&e, &wire_method, attempt) {
                        crate::retry::RetryDecision::Retry => true,
                        crate::retry::RetryDecision::DoNotRetry => false,
                        crate::retry::RetryDecision::UseDefault => default_should_retry,
                    };
                    let can_retry = has_replay_snapshot
                        && replay_policy.permits(ReplayReason::Configured {
                            method_authorized: should_retry,
                        });
                    let next_attempt = if can_retry {
                        finalized_request
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .try_start_configured_retry()
                    } else {
                        None
                    };
                    if let Some(next_attempt) = next_attempt {
                        if let Some(observer) = &attempt_observer {
                            let attempt = counter
                                .as_ref()
                                .map_or(0, crate::observer::RequestAttemptCounter::current);
                            observer.failed(attempt, &e);
                            observer.retry_scheduled(
                                attempt,
                                attempt.saturating_add(1),
                                crate::observer::RetryReason::Error { error: &e },
                            );
                        }

                        attempt = next_attempt;
                        continue;
                    }
                    if let Some(observer) = &attempt_observer {
                        observer.failed(
                            counter
                                .as_ref()
                                .map_or(0, crate::observer::RequestAttemptCounter::current),
                            &e,
                        );
                    }
                    return Err(e);
                }
            }
        }
    }
}

#[cfg(all(test, feature = "tokio"))]
#[cfg(test)]
mod tests;
