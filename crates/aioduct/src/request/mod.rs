mod driver;
mod engine_ref;
pub(crate) mod retry_machine;

use std::fmt::Write as _;
use std::future::Future;
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Uri, Version};

use crate::body::{RequestBody, StreamingBody};
use crate::client::{HttpEngine, HttpEngineInner};
use crate::error::AioductError;
use crate::mode::{EngineMode, ExecutionMode, SendMode};
use crate::pool::ProtocolHint;
use crate::response::{Response, ResponseBody};
use crate::retry::RetryConfig;

use retry_machine::EffectiveRequestOptions;

pub(crate) use driver::RequestMode;
pub(crate) use engine_ref::EngineRef;
use engine_ref::ObserverRef;

fn encode_websocket_key(nonce: [u8; 16]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(nonce)
}

pub(super) struct RequestParts<'a, R, C, M: ExecutionMode = SendMode> {
    pub(super) client: EngineRef<'a, HttpEngineInner<R, C, M>>,
    pub(super) method: Method,
    pub(super) uri: Uri,
    pub(super) headers: HeaderMap,
    pub(super) body: Option<RequestBody<M>>,
    pub(super) version: Option<Version>,
    pub(super) timeout: Option<Duration>,
    pub(super) connect_timeout: Option<Duration>,
    pub(super) read_timeout: Option<Duration>,
    pub(super) write_timeout: Option<Duration>,
    pub(super) no_decompression: bool,
    pub(super) bypass_cache: bool,
    pub(super) max_download_bytes: Option<u64>,
    pub(super) force_no_timeout: bool,
    pub(super) retry: Option<RetryConfig>,
    pub(super) force_addr: Option<std::net::SocketAddr>,
    // None inherits the client preference; Some(Auto) explicitly opts out.
    pub(super) protocol_hint: Option<ProtocolHint>,
    pub(super) extended_connect_protocol: Option<crate::Protocol>,
    pub(super) automatic_content_digest: Option<bool>,
    pub(super) builder_error: Option<AioductError>,
    /// Original URL fragment from the user-provided URL string.
    /// Preserved across redirects per RFC 7231 Section 7.1.2.
    pub(super) fragment: Option<String>,
}

impl<'a, R, C, M: ExecutionMode> RequestParts<'a, R, C, M> {
    fn new(
        client: EngineRef<'a, HttpEngineInner<R, C, M>>,
        method: Method,
        uri: Uri,
        fragment: Option<String>,
    ) -> Self {
        Self {
            client,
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
            protocol_hint: None,
            extended_connect_protocol: None,
            automatic_content_digest: None,
            builder_error: None,
            fragment,
        }
    }

    fn build(mut self) -> Result<http::Request<RequestBody<M>>, AioductError> {
        if let Some(error) = self.builder_error.take() {
            return Err(error);
        }
        let body = self
            .body
            .take()
            .unwrap_or(RequestBody::Buffered(Bytes::new()));
        let mut req = http::Request::new(body);
        *req.method_mut() = self.method;
        *req.uri_mut() = self.uri;
        if let Some(ver) = self.version {
            *req.version_mut() = ver;
        }
        *req.headers_mut() = self.headers;
        if let Some(hint) = self.protocol_hint
            && hint != ProtocolHint::Auto
        {
            req.extensions_mut().insert(hint);
        }
        if let Some(protocol) = self.extended_connect_protocol {
            req.extensions_mut().insert(protocol);
        }
        Ok(req)
    }

    fn try_clone(&self) -> Option<Self> {
        let cloned_body = match &self.body {
            Some(b) => Some(b.try_clone()?),
            None => None,
        };
        Some(Self {
            client: self.client.try_clone_for_lifetime(),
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
            extended_connect_protocol: self.extended_connect_protocol.clone(),
            automatic_content_digest: self.automatic_content_digest,
            builder_error: self.builder_error.clone(),
            fragment: self.fragment.clone(),
        })
    }

    pub(in crate::request) fn effective_options(&self) -> EffectiveRequestOptions {
        EffectiveRequestOptions {
            timeout: if self.force_no_timeout {
                None
            } else {
                self.timeout.or(self.client.default_timeout())
            },
            connect_timeout: self
                .connect_timeout
                .or(self.client.default_connect_timeout()),
            write_timeout: self.write_timeout.or(self.client.default_write_timeout()),
            read_timeout: self.read_timeout.or(self.client.default_read_timeout()),
            protocol_hint: match self.protocol_hint {
                Some(hint) => hint,
                None if self.client.core.adaptive_h2c => ProtocolHint::AdaptiveH2c,
                None => ProtocolHint::Auto,
            },
            automatic_content_digest: self
                .automatic_content_digest
                .unwrap_or(self.client.core.automatic_content_digest),
        }
    }

    pub(in crate::request) fn effective_retry(&self) -> Option<RetryConfig> {
        self.retry.as_ref().or(self.client.default_retry()).cloned()
    }
}

/// Builder for configuring and sending an HTTP request.
///
/// Defaults to [`SendMode`] for poll-based runtimes (`tokio`, `smol`), and uses
/// [`LocalMode`](crate::LocalMode) for completion-based runtimes (`compio`).
#[must_use = "a RequestBuilder does nothing unless you call `.send()` or `.build()`"]
pub struct RequestBuilder<
    'a,
    R,
    C,
    O: crate::observer::Observer = crate::observer::NoopObserver,
    M: ExecutionMode = SendMode,
> {
    pub(in crate::request) inner: RequestParts<'a, R, C, M>,
    pub(in crate::request) observer: ObserverRef<'a, O>,
    pub(in crate::request) observation_disabled: bool,
    pub(in crate::request) observation_context: Option<O::Context>,
}

impl<R, C, O: crate::observer::Observer, M: ExecutionMode> std::fmt::Debug
    for RequestBuilder<'_, R, C, O, M>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestBuilder")
            .field("method", &self.inner.method)
            .field("uri", &self.inner.uri)
            .field("body", &self.inner.body)
            .finish()
    }
}

impl<'a, R, C, O: crate::observer::Observer, M: ExecutionMode> RequestBuilder<'a, R, C, O, M> {
    pub(crate) fn new(
        client: &'a HttpEngine<R, C, O, M>,
        method: Method,
        uri: Uri,
        fragment: Option<String>,
    ) -> Self {
        Self {
            inner: RequestParts::new(EngineRef::Borrowed(&client.inner), method, uri, fragment),
            observer: ObserverRef::Borrowed(&client.observer),
            observation_disabled: false,
            observation_context: None,
        }
    }

    pub(crate) fn new_owned(
        client: HttpEngine<R, C, O, M>,
        method: Method,
        uri: Uri,
        fragment: Option<String>,
    ) -> Self {
        let HttpEngine { inner, observer } = client;
        Self {
            inner: RequestParts::new(EngineRef::Owned(inner), method, uri, fragment),
            observer: ObserverRef::Owned(observer),
            observation_disabled: false,
            observation_context: None,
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
        self.inner.headers.insert(name, value);
        self
    }

    /// Add multiple headers to the request.
    pub fn headers(mut self, headers: HeaderMap) -> Self {
        self.inner.headers.extend(headers);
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
        self.inner.headers.insert(name, value);
        Ok(self)
    }

    /// Set a Bearer token Authorization header.
    ///
    /// If the token contains invalid header characters, the builder records an
    /// error returned by [`build`](Self::build) or [`send`](Self::send).
    pub fn bearer_auth(mut self, token: &str) -> Self {
        let Ok(value) = HeaderValue::from_str(&format!("Bearer {token}")) else {
            AioductError::set_once(
                &mut self.inner.builder_error,
                AioductError::InvalidHeader("invalid bearer token header value".into()),
            );
            return self;
        };
        self.inner.headers.insert(AUTHORIZATION, value);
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
            AioductError::set_once(
                &mut self.inner.builder_error,
                AioductError::InvalidHeader("invalid basic authorization header value".into()),
            );
            return self;
        };
        self.inner.headers.insert(AUTHORIZATION, value);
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

        let mut uri_str = self.inner.uri.to_string();
        let has_query = self.inner.uri.query().is_some();
        for (i, (key, val)) in params.iter().enumerate() {
            let sep = if i == 0 && !has_query { '?' } else { '&' };
            let key = utf8_percent_encode(key, QUERY_ENCODE);
            let val = utf8_percent_encode(val, QUERY_ENCODE);
            let _ = write!(uri_str, "{sep}{key}={val}");
        }
        match uri_str.parse() {
            Ok(new_uri) => self.inner.uri = new_uri,
            Err(e) => AioductError::set_once(
                &mut self.inner.builder_error,
                AioductError::InvalidUrl(format!("failed to append query parameters: {e}")),
            ),
        }
        self
    }

    #[cfg(feature = "json")]
    /// Append URL query parameters from a serializable value.
    pub fn query_serde(mut self, params: &impl serde::Serialize) -> Result<Self, AioductError> {
        let query_string =
            serde_urlencoded::to_string(params).map_err(|e| AioductError::BodyEncode {
                kind: crate::error::BodyEncodeKind::Query,
                message: e.to_string(),
            })?;
        if !query_string.is_empty() {
            let mut uri_str = self.inner.uri.to_string();
            let sep = if self.inner.uri.query().is_some() {
                '&'
            } else {
                '?'
            };
            let _ = write!(uri_str, "{sep}{query_string}");
            let new_uri = uri_str.parse().map_err(|e| {
                AioductError::InvalidUrl(format!("failed to append query parameters: {e}"))
            })?;
            self.inner.uri = new_uri;
        }
        Ok(self)
    }

    /// Set a buffered request body.
    ///
    /// If another body-setter method (`json()`, `form()`, `multipart()`, etc.)
    /// is called after this, the body will be silently replaced.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.inner.body = Some(RequestBody::Buffered(body.into()));
        self
    }

    /// Set a streaming request body.
    ///
    /// Accepts a [`StreamingBody<M>`](crate::body::StreamingBody) matching this builder's execution mode
    /// (and, in [`LocalMode`](crate::LocalMode), also accepts a
    /// [`StreamingBody<SendMode>`](crate::body::StreamingBody) via [`From`]).
    ///
    /// If another body-setter method (`body()`, `json()`, `form()`, etc.)
    /// is called after this, the body will be silently replaced.
    pub fn body_stream(mut self, body: impl Into<StreamingBody<M>>) -> Self {
        self.inner.body = Some(RequestBody::Streaming(body.into()));
        self
    }

    /// Override automatic `Content-Digest` generation for this request.
    ///
    /// When enabled, dispatch inserts a SHA-256 `Content-Digest` header for a
    /// buffered body that does not already have one. Streaming
    /// bodies are not buffered; set `Content-Digest`
    /// explicitly for those requests.
    pub fn automatic_content_digest(mut self, enable: bool) -> Self {
        self.inner.automatic_content_digest = Some(enable);
        self
    }

    #[cfg(feature = "json")]
    /// Serialize a value as JSON and set it as the request body.
    ///
    /// If another body-setter method is called after this, the body will be
    /// silently replaced.
    pub fn json(mut self, value: &impl serde::Serialize) -> Result<Self, AioductError> {
        let bytes = serde_json::to_vec(value)
            .map_err(|e| AioductError::from_serde_json_encode_error(&e))?;
        self.inner
            .headers
            .entry(http::header::CONTENT_TYPE)
            .or_insert_with(|| HeaderValue::from_static("application/json"));
        self.inner.body = Some(RequestBody::Buffered(bytes.into()));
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
        self.inner.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        self.inner.body = Some(RequestBody::Buffered(encoded.into()));
        self
    }

    #[cfg(feature = "json")]
    /// Set a URL-encoded form body from a serializable value.
    ///
    /// If another body-setter method is called after this, the body will be
    /// silently replaced.
    pub fn form_serde(mut self, value: &impl serde::Serialize) -> Result<Self, AioductError> {
        let encoded = serde_urlencoded::to_string(value).map_err(|e| AioductError::BodyEncode {
            kind: crate::error::BodyEncodeKind::Form,
            message: e.to_string(),
        })?;
        self.inner.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        self.inner.body = Some(RequestBody::Buffered(encoded.into()));
        Ok(self)
    }

    /// Set a multipart/form-data body.
    ///
    /// Accepts a [`Multipart<M>`](crate::Multipart) matching this builder's
    /// execution mode (and, in [`LocalMode`](crate::LocalMode), also accepts a
    /// [`Multipart<SendMode>`](crate::Multipart) via [`From`]).
    ///
    /// If another body-setter method is called after this, the body will be
    /// silently replaced.
    pub fn multipart(mut self, multipart: impl Into<crate::multipart::Multipart<M>>) -> Self {
        let multipart = multipart.into();
        if let Err(err) = multipart.validate() {
            AioductError::set_once(&mut self.inner.builder_error, err);
            return self;
        }
        let ct = multipart.content_type();
        // Content-type is constructed from valid parts
        let Ok(value) = HeaderValue::from_str(&ct) else {
            AioductError::set_once(
                &mut self.inner.builder_error,
                AioductError::InvalidHeader("invalid multipart content-type header value".into()),
            );
            return self;
        };
        self.inner.headers.insert(http::header::CONTENT_TYPE, value);
        if multipart.has_streaming_parts() {
            self.inner.body = Some(RequestBody::Streaming(multipart.into_streaming_body()));
        } else {
            self.inner.body = Some(RequestBody::Buffered(multipart.into_bytes()));
        }
        self
    }

    /// Force a specific HTTP version.
    ///
    /// Explicit HTTP/1.x and HTTP/2 requests use TCP even when the client
    /// prefers HTTP/3. On an HTTP/3-enabled client, `Version::HTTP_3` uses
    /// QUIC at the original HTTPS service for a load-balanced origin. Other
    /// direct HTTPS requests for HTTP/3 can use an eligible Alt-Svc endpoint.
    /// DNS and QUIC setup errors propagate to the caller for that attempt.
    pub fn version(mut self, version: Version) -> Self {
        self.inner.version = Some(version);
        self
    }

    /// Returns the request method.
    pub fn method_ref(&self) -> &Method {
        &self.inner.method
    }

    /// Returns the request URL, after any base-URL resolution.
    pub fn url(&self) -> &Uri {
        &self.inner.uri
    }

    /// Returns the headers configured on this builder so far.
    ///
    /// This reflects headers added via [`header`](Self::header) and friends, not
    /// the client's default headers (those are merged at send time).
    pub fn headers_ref(&self) -> &HeaderMap {
        &self.inner.headers
    }

    /// Returns the request body configured on this builder, if any.
    ///
    /// Returns `None` if no body-setter method has been called.
    pub fn body_ref(&self) -> Option<&RequestBody<M>> {
        self.inner.body.as_ref()
    }

    /// Set a timeout for this request, overriding the client default.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.inner.timeout = Some(timeout);
        self
    }

    /// Set a timeout for establishing this request's connection.
    ///
    /// This overrides the client's default connect timeout and includes adaptive
    /// h2c SETTINGS confirmation on a pool hit. The request or client overall
    /// timeout still bounds the whole request.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.inner.connect_timeout = Some(timeout);
        self
    }

    /// Set a timeout for writing (uploading) the request body.
    ///
    /// This overrides the client's default write timeout.
    pub fn write_timeout(mut self, timeout: Duration) -> Self {
        self.inner.write_timeout = Some(timeout);
        self
    }

    /// Set a timeout for gaps between response body data chunks.
    ///
    /// This overrides the client's default read timeout for this request only.
    /// It applies to response body reads, not to waiting for response headers.
    /// If no body data arrives within this duration the request fails with
    /// [`AioductError::ReadTimeout`].
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.inner.read_timeout = Some(timeout);
        self
    }

    /// Disable automatic response decompression for this request.
    ///
    /// Overrides the client default: the `Accept-Encoding` request header is not
    /// added and the response body is returned exactly as received (no gzip /
    /// brotli / zstd / deflate decoding). Useful for proxying or inspecting raw
    /// compressed bytes.
    pub fn no_decompression(mut self) -> Self {
        self.inner.no_decompression = true;
        self
    }

    pub(crate) fn max_download_bytes(mut self, limit: u64) -> Self {
        self.inner.max_download_bytes = Some(limit);
        self
    }

    pub(crate) fn bypass_cache(mut self) -> Self {
        self.inner.bypass_cache = true;
        self
    }

    /// Disable the overall request timeout for this specific request.
    ///
    /// Use when the client has a default timeout but this request
    /// (e.g., a long-running upload) should not be bounded.
    pub fn no_timeout(mut self) -> Self {
        self.inner.force_no_timeout = true;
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
    /// Use this with [`HttpEngine::resolve_all`] to implement custom
    /// load-balancing:
    ///
    /// ```ignore
    /// let addrs = client.resolve_all("my-svc.local", 8080).await?;
    /// let chosen = my_selector.select(&addrs);
    /// let resp = client.get("http://my-svc.local/api")?
    ///     .force_addr(chosen)
    ///     .send().await?;
    /// ```
    pub fn force_addr(mut self, addr: std::net::SocketAddr) -> Self {
        self.inner.force_addr = Some(addr);
        self
    }

    /// Override the client's adaptive h2c preference for the whole logical request.
    ///
    /// Both values apply across retries and redirects, even to another origin.
    /// Only the preference carries over, not the previous endpoint's probe result.
    /// Enable this only with out-of-band knowledge of HTTP/2 support for the
    /// eligible targets, including redirect destinations (RFC 9113 §3.3).
    ///
    /// `true` tries HTTP/2 on eligible cleartext TCP hops and redials HTTP/1.1
    /// on probe rejection. A fresh probe waits up to 200 ms for peer SETTINGS.
    /// A reused connection waits under the original acquisition deadline
    /// without the probe timer. Use [`Self::connect_timeout`] to bound either
    /// path, including any redial. `false` disables probing without pinning HTTPS to
    /// HTTP/1.1. Explicit versions, [`Self::h2c_prior_knowledge`], CONNECT,
    /// Upgrade and HTTP/1.1 selected by auto-tuning take precedence.
    /// An adaptive probe over a Unix socket returns [`AioductError::Unsupported`].
    pub fn adaptive_h2c(mut self, enabled: bool) -> Self {
        if self.inner.protocol_hint != Some(ProtocolHint::H2c) {
            self.inner.protocol_hint = Some(if enabled {
                ProtocolHint::AdaptiveH2c
            } else {
                ProtocolHint::Auto
            });
        }
        self
    }

    /// Require HTTP/2 prior knowledge (h2c) without adaptive fallback.
    pub fn h2c_prior_knowledge(mut self) -> Self {
        self.inner.protocol_hint = Some(ProtocolHint::H2c);
        self
    }

    /// Set a retry configuration for this request.
    pub fn retry(mut self, config: RetryConfig) -> Self {
        self.inner.retry = Some(config);
        self
    }

    /// Set the `:protocol` pseudo-header for HTTP/2 (RFC 8441) or HTTP/3
    /// (RFC 9220) Extended `CONNECT`.
    ///
    /// Requires the `CONNECT` method and a non-empty HTTP token (for example,
    /// `"websocket"`). Calling this on a non-`CONNECT` request or combining it
    /// with [`Self::upgrade`] records [`AioductError::Unsupported`]; supplying
    /// an invalid HTTP token records [`AioductError::InvalidHeader`]. Recorded
    /// errors are returned by [`Self::build`] or [`Self::send`].
    ///
    /// After sending the request, check `response.status().is_success()` and
    /// call [`Response::upgrade`](crate::Response::upgrade) to obtain the
    /// bidirectional tunnel stream.
    //= references/rfc/rfc8441.txt#section-4
    //# o  A new pseudo-header field :protocol MAY be included on request
    //#    HEADERS indicating the desired protocol to be spoken on the tunnel
    //#    created by CONNECT.  The pseudo-header field is single valued and
    //#    contains a value from the "Hypertext Transfer Protocol (HTTP)
    //#    Upgrade Token Registry" located at
    //#    <https://www.iana.org/assignments/http-upgrade-tokens/>
    //
    //= references/rfc/rfc9220.txt#section-3
    //# The semantics of the pseudo-header fields and setting are identical
    //# to those in HTTP/2 as defined in [RFC8441].
    pub fn protocol(mut self, protocol: impl Into<crate::Protocol>) -> Self {
        let protocol = protocol.into();
        if self.inner.method != Method::CONNECT {
            AioductError::set_once(
                &mut self.inner.builder_error,
                AioductError::Unsupported(
                    "extended CONNECT :protocol requires the CONNECT method".to_owned(),
                ),
            );
            return self;
        }
        if self.inner.headers.contains_key(http::header::UPGRADE)
            && self.inner.version == Some(Version::HTTP_11)
        {
            AioductError::set_once(
                &mut self.inner.builder_error,
                AioductError::Unsupported(
                    "HTTP/1.1 .upgrade() cannot be combined with extended CONNECT .protocol()"
                        .to_owned(),
                ),
            );
            return self;
        }
        if !crate::http_field::is_token(protocol.as_str()) {
            AioductError::set_once(
                &mut self.inner.builder_error,
                AioductError::InvalidHeader(
                    "extended CONNECT :protocol must be a non-empty HTTP token".to_owned(),
                ),
            );
            return self;
        }
        self.inner.extended_connect_protocol = Some(protocol);
        self
    }

    /// Set upgrade headers for a WebSocket handshake.
    ///
    /// This sets `Connection: Upgrade`, `Upgrade: websocket`,
    /// `Sec-WebSocket-Version: 13`, a cryptographically random 16-byte
    /// `Sec-WebSocket-Key` sampled from OS entropy, and forces HTTP/1.1.
    /// If the OS entropy source fails, the error is recorded on the builder
    /// and returned as [`AioductError::Entropy`] from [`Self::build`] or
    /// [`Self::send`] without emitting a fallback key.
    /// After calling `send()`, check for status 101 and call `response.upgrade()`.
    //= references/rfc/rfc9110.txt#section-7.8
    //# A client MAY send a list of protocol names in the Upgrade header
    //# field of a request to invite the server to switch to one or more of
    //# the named protocols, in order of descending preference, before
    //# sending the final response.  A server MAY ignore a received Upgrade
    //# header field if it wishes to continue using the current protocol on
    //# that connection.  Upgrade cannot be used to insist on a protocol
    //# change.
    //
    //= references/rfc/rfc9110.txt#section-7.8
    //# A sender of Upgrade MUST also send an "Upgrade" connection option in
    //# the Connection header field (Section 7.6.1) to inform intermediaries
    //# not to forward this field.
    //
    //= references/rfc/rfc6455.txt#section-4.1
    //# 5.   The request MUST contain an |Upgrade| header field whose value
    //#      MUST include the "websocket" keyword.
    //
    //= references/rfc/rfc6455.txt#section-4.1
    //# 6.   The request MUST contain a |Connection| header field whose value
    //#      MUST include the "Upgrade" token.
    //
    //= references/rfc/rfc6455.txt#section-4.1
    //# 7.   The request MUST include a header field with the name
    //#      |Sec-WebSocket-Key|.  The value of this header field MUST be a
    //#      nonce consisting of a randomly selected 16-byte value that has
    //#      been base64-encoded (see Section 4 of [RFC4648]).  The nonce
    //#      MUST be selected randomly for each connection.
    //
    //= references/rfc/rfc6455.txt#section-4.1
    //# 9.   The request MUST include a header field with the name
    //#      |Sec-WebSocket-Version|.  The value of this header field MUST be
    //#      13.
    pub fn upgrade(mut self) -> Self {
        if self.inner.extended_connect_protocol.is_some() {
            AioductError::set_once(
                &mut self.inner.builder_error,
                AioductError::Unsupported(
                    "HTTP/1.1 .upgrade() cannot be combined with extended CONNECT .protocol()"
                        .to_owned(),
                ),
            );
            return self;
        }
        self.inner.headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
        self.inner
            .headers
            .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        self.inner.headers.insert(
            http::header::SEC_WEBSOCKET_VERSION,
            HeaderValue::from_static("13"),
        );
        if self.inner.builder_error.is_none() {
            match crate::entropy::fill_array_with::<16>(self.inner.client.core.fill_random) {
                Ok(nonce) => {
                    let key = encode_websocket_key(nonce);
                    match HeaderValue::from_str(&key) {
                        Ok(val) => {
                            self.inner
                                .headers
                                .insert(http::header::SEC_WEBSOCKET_KEY, val);
                        }
                        Err(e) => AioductError::set_once(
                            &mut self.inner.builder_error,
                            AioductError::InvalidHeader(format!(
                                "invalid websocket key header value: {e}"
                            )),
                        ),
                    }
                }
                Err(err) => AioductError::set_once(&mut self.inner.builder_error, err),
            }
        }
        self.inner.version = Some(Version::HTTP_11);
        self
    }

    /// Build the request without sending it.
    ///
    /// Returns the configured `http::Request` for inspection or manual sending.
    pub fn build(self) -> Result<http::Request<RequestBody<M>>, AioductError> {
        self.inner.build()
    }

    /// Clone this request builder if the body is cloneable (buffered).
    /// Returns `None` if the body is a non-cloneable stream.
    pub fn try_clone(&self) -> Option<Self>
    where
        O::Context: Clone,
    {
        Some(Self {
            inner: self.inner.try_clone()?,
            observer: self.observer.clone(),
            observation_disabled: self.observation_disabled,
            observation_context: self.observation_context.clone(),
        })
    }

    /// Send the request and return the response.
    ///
    /// On failure, returns [`AioductError`] with the URL that was being
    /// requested. Read it with [`AioductError::url()`], or call classifiers
    /// such as [`AioductError::is_timeout()`] directly.
    pub fn send(self) -> impl Future<Output = Result<Response<ResponseBody<M>>, AioductError>>
    where
        M: EngineMode<R, C, O>,
    {
        // Return the dispatch future directly so an outer async block does
        // not retain another builder-sized slot in every request future.
        M::send_request(self)
    }

    #[cfg(test)]
    fn effective_options(&self) -> EffectiveRequestOptions {
        self.inner.effective_options()
    }
}

#[cfg(test)]
mod builder_error_tests {
    use super::*;
    use crate::runtime::fake::{FakeRuntime, NoopSendConnector};
    use crate::{HttpEngine, Multipart, Part};

    type TestClient = HttpEngine<FakeRuntime, NoopSendConnector>;

    #[test]
    fn adaptive_h2c_is_opt_in_and_never_relaxes_prior_knowledge() {
        let client = TestClient::builder()
            .h2c_probe_ttl(Duration::from_secs(10))
            .build()
            .unwrap();
        let get = || client.get("http://example.test/").unwrap();
        assert_eq!(get().effective_options().protocol_hint, ProtocolHint::Auto);
        let enabled = get().adaptive_h2c(true).build().unwrap();
        assert_eq!(
            enabled.extensions().get::<ProtocolHint>(),
            Some(&ProtocolHint::AdaptiveH2c)
        );
        let disabled = get().adaptive_h2c(false).build().unwrap();
        assert!(disabled.extensions().get::<ProtocolHint>().is_none());
        for request in [
            get().adaptive_h2c(true).h2c_prior_knowledge(),
            get().h2c_prior_knowledge().adaptive_h2c(true),
            get().h2c_prior_knowledge().adaptive_h2c(false),
        ] {
            assert_eq!(request.effective_options().protocol_hint, ProtocolHint::H2c);
        }
    }

    #[test]
    fn request_builder_multipart_validation_preserves_invalid_header() {
        let client = TestClient::new();

        let multipart_err = client
            .post("http://example.test/")
            .unwrap()
            .multipart(
                Multipart::<SendMode>::new()
                    .part(Part::text("k", "v").header("bad\r\nname", "val")),
            )
            .build()
            .unwrap_err();
        assert!(matches!(multipart_err, AioductError::InvalidHeader(_)));
        assert!(
            !multipart_err
                .to_string()
                .contains("invalid header: invalid header:"),
            "multipart error must not double-wrap InvalidHeader: {multipart_err}"
        );
    }

    #[cfg(feature = "json")]
    #[test]
    fn request_builder_encode_errors_preserve_typed_variants() {
        use crate::BodyEncodeKind;

        struct AlwaysFailSerialize;

        impl serde::Serialize for AlwaysFailSerialize {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("cannot serialize"))
            }
        }

        let client = TestClient::new();

        let json_err = client
            .post("http://example.test/")
            .unwrap()
            .json(&AlwaysFailSerialize)
            .unwrap_err();
        assert!(matches!(
            json_err,
            AioductError::BodyEncode {
                kind: BodyEncodeKind::Json,
                ..
            }
        ));

        let form_err = client
            .post("http://example.test/")
            .unwrap()
            .form_serde(&AlwaysFailSerialize)
            .unwrap_err();
        assert!(matches!(
            form_err,
            AioductError::BodyEncode {
                kind: BodyEncodeKind::Form,
                ..
            }
        ));

        let query_err = client
            .get("http://example.test/")
            .unwrap()
            .query_serde(&AlwaysFailSerialize)
            .unwrap_err();
        assert!(matches!(
            query_err,
            AioductError::BodyEncode {
                kind: BodyEncodeKind::Query,
                ..
            }
        ));
    }
    #[test]
    fn request_builder_protocol_validates_method_token_and_preserves_on_clone() {
        let client = TestClient::new();

        let builder = client
            .request(Method::CONNECT, "https://example.test/ws")
            .unwrap()
            .protocol("websocket");
        let cloned = builder.try_clone().expect("buffered CONNECT clones");
        let built = builder.build().unwrap();
        assert_eq!(
            built
                .extensions()
                .get::<crate::Protocol>()
                .map(crate::Protocol::as_str),
            Some("websocket")
        );
        let built_clone = cloned.build().unwrap();
        assert_eq!(
            built_clone
                .extensions()
                .get::<crate::Protocol>()
                .map(crate::Protocol::as_str),
            Some("websocket")
        );

        let wrong_method = client
            .get("https://example.test/ws")
            .unwrap()
            .protocol("websocket")
            .build()
            .unwrap_err();
        assert!(matches!(wrong_method, AioductError::Unsupported(_)));

        for bad_token in ["", "two words", "proto/1"] {
            let err = client
                .request(Method::CONNECT, "https://example.test/ws")
                .unwrap()
                .protocol(bad_token)
                .build()
                .unwrap_err();
            assert!(
                matches!(err, AioductError::InvalidHeader(_)),
                "invalid token `{bad_token}` produced {err:?}"
            );
        }

        // `.upgrade()` is HTTP/1.1-only and cannot be combined with `.protocol()` in either order.
        let proto_then_upgrade = client
            .request(Method::CONNECT, "https://example.test/ws")
            .unwrap()
            .protocol("websocket")
            .upgrade()
            .build()
            .unwrap_err();
        assert!(matches!(proto_then_upgrade, AioductError::Unsupported(_)));

        let upgrade_then_proto = client
            .request(Method::CONNECT, "https://example.test/ws")
            .unwrap()
            .upgrade()
            .protocol("websocket")
            .build()
            .unwrap_err();
        assert!(matches!(upgrade_then_proto, AioductError::Unsupported(_)));

        // `OwnedRequestBuilder::protocol` mirrors `RequestBuilder::protocol`.
        let owned_built =
            crate::traits::HttpClient::request(&client, Method::CONNECT, "https://example.test/ws")
                .unwrap()
                .protocol("websocket")
                .build()
                .unwrap();
        assert_eq!(
            owned_built
                .extensions()
                .get::<crate::Protocol>()
                .map(crate::Protocol::as_str),
            Some("websocket")
        );
    }
}
