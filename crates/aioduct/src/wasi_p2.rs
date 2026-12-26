//! WASI Preview 2 HTTP client using `wasi:http/outgoing-handler`.
//!
//! This module provides a synchronous HTTP client for the `wasm32-wasip2` target.
//! TLS, connection pooling, and DNS resolution are handled transparently by the
//! WASI runtime (e.g., wasmtime).

#[cfg(feature = "charset")]
use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{HeaderName, HeaderValue, SET_COOKIE, TE};
use http::{HeaderMap, Method, StatusCode, Uri};

use crate::client_side_load_balancing::ClientSideLoadBalancingConfig;
use crate::content_range::ContentRange;
use crate::error::{AioductError, EndpointDiscoveryErrorKind, IoError};
use crate::h2_h3_field_policy::has_only_te_trailers;
use crate::message_framing;
use crate::observer::{HostRequestObservation, NoopObserver, Observer};
use crate::proxy_credential::basic_auth_header_value;
use crate::sse::{SseDecoder, SseEvent};

/// Maximum payload bytes permitted in a single WASI Preview 2
/// `wasi:io/streams::OutputStream::blocking-write-and-flush` call.
const WASI_BLOCKING_WRITE_CHUNK_BYTES: usize = 4096;

/// Header names forbidden in WASI Preview 2 outgoing request fields
/// (RFC 9110 §7.6.1 hop-by-hop fields, `Host`, and `HTTP2-Settings`).
const WASI_FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "host",
    "http2-settings",
];

/// WASI Preview 2 `RequestOptions` field that the host rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WasiRequestOption {
    /// `set-connect-timeout` on `wasi:http/types::request-options`.
    ConnectTimeout,
    /// `set-first-byte-timeout` on `wasi:http/types::request-options`.
    FirstByteTimeout,
    /// `set-between-bytes-timeout` on `wasi:http/types::request-options`.
    BetweenBytesTimeout,
}

impl std::fmt::Display for WasiRequestOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ConnectTimeout => "connect timeout",
            Self::FirstByteTimeout => "first-byte timeout",
            Self::BetweenBytesTimeout => "between-bytes timeout",
        })
    }
}

/// WASI Preview 2 HTTP resource handle operation that failed unexpectedly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WasiResourceOperation {
    /// Taking the outgoing request body handle (`OutgoingRequest::body`).
    TakeOutgoingBody,
    /// Opening the write stream for an outgoing body (`OutgoingBody::write`).
    OpenBodyWriteStream,
    /// Taking the resolved response from `FutureIncomingResponse::get`.
    TakeFutureResponse,
    /// Consuming the incoming response body (`IncomingResponse::consume`).
    ConsumeIncomingBody,
    /// Opening the read stream for an incoming body (`IncomingBody::stream`).
    OpenBodyReadStream,
}

impl std::fmt::Display for WasiResourceOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TakeOutgoingBody => "get outgoing body",
            Self::OpenBodyWriteStream => "get body write stream",
            Self::TakeFutureResponse => "take future response",
            Self::ConsumeIncomingBody => "consume response body",
            Self::OpenBodyReadStream => "get body read stream",
        })
    }
}

/// Structured, value-typed WASI Preview 2 HTTP guest-side errors.
///
/// Cross-platform failures (`Timeout`, `Io`, `Tls`, `HttpProtocol`,
/// `InvalidUrl`, `InvalidMethod`, `EndpointDiscovery`, `DownloadTooLarge`) are
/// mapped directly onto top-level [`AioductError`] variants; this sub-enum
/// carries WASI-native `wasi:http/types::error-code` cases and guest resource
/// handle / request-option failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WasiError {
    /// The host reported `destination-unavailable`.
    #[error("WASI HTTP destination unavailable")]
    DestinationUnavailable,

    /// The host reported `connection-limit-reached`.
    #[error("WASI HTTP connection limit reached")]
    ConnectionLimitReached,

    /// The host denied the outgoing request (`HTTP-request-denied`).
    #[error("WASI HTTP request denied")]
    RequestDenied,

    /// The host required a `Content-Length` header (`HTTP-request-length-required`).
    #[error("WASI HTTP request Content-Length required")]
    RequestLengthRequired,

    /// The outgoing request body exceeded the host limit (`HTTP-request-body-size`).
    #[error("{}", wasi_request_body_size_message(*.limit_bytes))]
    RequestBodySizeExceeded {
        /// Configured byte limit reported by the host, if known.
        limit_bytes: Option<u64>,
    },

    /// The incoming response body exceeded a host limit without reporting a byte count
    /// (`HTTP-response-body-size(none)`).
    #[error("WASI HTTP response body size exceeded")]
    ResponseBodySizeExceeded,

    /// The host detected a forwarding loop (`loop-detected`).
    #[error("WASI HTTP loop detected")]
    LoopDetected,

    /// The host reported a configuration error (`configuration-error`).
    #[error("WASI HTTP configuration error")]
    ConfigurationError,

    /// The host reported an unstructured `internal-error`.
    #[error("{}", wasi_internal_error_message(.message.as_deref()))]
    InternalError {
        /// Optional diagnostic detail from the host.
        message: Option<String>,
    },

    /// The host rejected a WASI `RequestOptions` timeout setting.
    #[error("failed to set WASI {option}")]
    RequestOptionUnsupported {
        /// The option rejected by the host.
        option: WasiRequestOption,
    },

    /// A WASI HTTP resource handle operation failed (e.g., already consumed).
    #[error("WASI HTTP resource operation failed: {operation}")]
    ResourceHandle {
        /// The resource operation that failed.
        operation: WasiResourceOperation,
    },
}

impl WasiError {
    /// Returns `true` if this WASI failure represents an endpoint/network connectivity failure.
    pub fn is_connection_failure(&self) -> bool {
        matches!(self, Self::DestinationUnavailable)
    }
}

fn wasi_request_body_size_message(limit_bytes: Option<u64>) -> String {
    match limit_bytes {
        Some(limit) => format!("WASI HTTP request body size exceeded limit of {limit} bytes"),
        None => "WASI HTTP request body size exceeded".to_owned(),
    }
}

fn wasi_internal_error_message(message: Option<&str>) -> String {
    match message {
        Some(detail) if !detail.is_empty() => format!("WASI HTTP internal error: {detail}"),
        _ => "WASI HTTP internal error".to_owned(),
    }
}

/// HTTP client for WASI Preview 2 environments.
///
/// Uses `wasi:http/outgoing-handler` to make requests. The WASI runtime handles
/// TLS, connection pooling, and DNS resolution transparently.
pub struct WasiClient<O = NoopObserver> {
    default_headers: HeaderMap,
    observer: Rc<O>,
    timing_precision: crate::observer::TimingPrecision,
}

/// Builder for configuring a [`WasiClient`].
#[derive(Clone)]
#[must_use = "call .build() to create the client"]
pub struct WasiClientBuilder<O = NoopObserver> {
    default_headers: HeaderMap,
    builder_error: Option<AioductError>,
    observer: O,
}

impl<O> std::fmt::Debug for WasiClientBuilder<O> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasiClientBuilder")
            .field("default_header_count", &self.default_headers.len())
            .field("has_builder_error", &self.builder_error.is_some())
            .finish_non_exhaustive()
    }
}

impl<O> WasiClientBuilder<O> {
    /// Configure client-side load balancing.
    ///
    /// The WASI HTTP host owns DNS and connections,
    /// so `build()` returns [`AioductError::Unsupported`].
    #[must_use = "call .build() to check whether the host supports client-side load balancing"]
    pub fn client_side_load_balancing(mut self, _config: ClientSideLoadBalancingConfig) -> Self {
        AioductError::set_once(
            &mut self.builder_error,
            AioductError::Unsupported(
                "client-side load balancing is unavailable with host-managed WASI HTTP".into(),
            ),
        );
        self
    }

    /// Configure the backend-neutral request observer.
    pub fn observer<O2>(self, observer: O2) -> WasiClientBuilder<O2> {
        WasiClientBuilder {
            default_headers: self.default_headers,
            builder_error: self.builder_error,
            observer,
        }
    }

    /// Set a default User-Agent header.
    pub fn user_agent(mut self, value: impl AsRef<str>) -> Self {
        match HeaderValue::from_str(value.as_ref()) {
            Ok(val) => {
                self.default_headers.insert(http::header::USER_AGENT, val);
            }
            Err(e) => AioductError::set_once(
                &mut self.builder_error,
                AioductError::InvalidHeader(format!("invalid user-agent header value: {e}")),
            ),
        }
        self
    }

    /// Add a default header applied to every request.
    pub fn default_header(mut self, name: http::header::HeaderName, value: HeaderValue) -> Self {
        self.default_headers.insert(name, value);
        self
    }

    /// Build the client.
    pub fn build(mut self) -> Result<WasiClient<O>, crate::error::AioductError>
    where
        O: Observer,
    {
        if let Some(error) = self.builder_error.take() {
            return Err(error);
        }
        let timing_precision = self.observer.timing_precision();
        Ok(WasiClient {
            default_headers: self.default_headers,
            observer: Rc::new(self.observer),
            timing_precision,
        })
    }
}

impl WasiClient<NoopObserver> {
    /// Create a new client with default settings.
    #[allow(clippy::expect_used)]
    pub fn new() -> Self {
        Self::builder().build().expect("default build")
    }

    /// Create a builder for configuring the client.
    pub fn builder() -> WasiClientBuilder<NoopObserver> {
        let mut default_headers = HeaderMap::new();
        let ua = concat!("aioduct/", env!("CARGO_PKG_VERSION"));
        if let Ok(val) = HeaderValue::from_str(ua) {
            default_headers.insert(http::header::USER_AGENT, val);
        }
        WasiClientBuilder {
            default_headers,
            builder_error: None,
            observer: NoopObserver,
        }
    }
}

impl<O: Observer> WasiClient<O> {
    /// Start a GET request.
    pub fn get(&self, uri: &str) -> Result<WasiRequestBuilder<'_, O>, AioductError> {
        self.request(Method::GET, uri)
    }

    /// Start a HEAD request.
    pub fn head(&self, uri: &str) -> Result<WasiRequestBuilder<'_, O>, AioductError> {
        self.request(Method::HEAD, uri)
    }

    /// Start a POST request.
    pub fn post(&self, uri: &str) -> Result<WasiRequestBuilder<'_, O>, AioductError> {
        self.request(Method::POST, uri)
    }

    /// Start a PUT request.
    pub fn put(&self, uri: &str) -> Result<WasiRequestBuilder<'_, O>, AioductError> {
        self.request(Method::PUT, uri)
    }

    /// Start a PATCH request.
    pub fn patch(&self, uri: &str) -> Result<WasiRequestBuilder<'_, O>, AioductError> {
        self.request(Method::PATCH, uri)
    }

    /// Start a DELETE request.
    pub fn delete(&self, uri: &str) -> Result<WasiRequestBuilder<'_, O>, AioductError> {
        self.request(Method::DELETE, uri)
    }

    /// Start a request with a custom method.
    pub fn request(
        &self,
        method: Method,
        uri: &str,
    ) -> Result<WasiRequestBuilder<'_, O>, AioductError> {
        let uri: Uri = uri
            .parse()
            .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
        Ok(WasiRequestBuilder {
            client: WasiClientRef::Borrowed(self),
            method,
            uri,
            headers: HeaderMap::new(),
            body: None,
            timeout: None,
            connect_timeout: None,
            read_timeout: None,
            no_decompression: false,
            builder_error: None,
            observation_context: None,
            observation_disabled: false,
        })
    }
}

impl Default for WasiClient<NoopObserver> {
    fn default() -> Self {
        Self::new()
    }
}

impl<O> std::fmt::Debug for WasiClient<O> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasiClient")
            .field("default_header_count", &self.default_headers.len())
            .finish_non_exhaustive()
    }
}

impl<O> Clone for WasiClient<O> {
    fn clone(&self) -> Self {
        Self {
            default_headers: self.default_headers.clone(),
            observer: self.observer.clone(),
            timing_precision: self.timing_precision,
        }
    }
}

/// A request being built before sending.
#[must_use = "call .send() to send the request"]
pub struct WasiRequestBuilder<'a, O = NoopObserver>
where
    O: Observer,
{
    client: WasiClientRef<'a, O>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Option<Bytes>,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    no_decompression: bool,
    builder_error: Option<AioductError>,
    observation_context: Option<O::Context>,
    observation_disabled: bool,
}

impl<O: Observer> std::fmt::Debug for WasiRequestBuilder<'_, O> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasiRequestBuilder")
            .field("method", &self.method)
            .field("uri", &self.uri)
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("no_decompression", &self.no_decompression)
            .finish_non_exhaustive()
    }
}

enum WasiClientRef<'a, O> {
    Borrowed(&'a WasiClient<O>),
    Owned(WasiClient<O>),
}

impl<O> std::ops::Deref for WasiClientRef<'_, O> {
    type Target = WasiClient<O>;
    fn deref(&self) -> &WasiClient<O> {
        match self {
            WasiClientRef::Borrowed(r) => r,
            WasiClientRef::Owned(o) => o,
        }
    }
}

impl<'a, O: Observer> WasiRequestBuilder<'a, O> {
    pub(crate) fn new_owned(
        client: WasiClient<O>,
        method: Method,
        uri: Uri,
    ) -> WasiRequestBuilder<'static, O> {
        WasiRequestBuilder {
            client: WasiClientRef::Owned(client),
            method,
            uri,
            headers: HeaderMap::new(),
            body: None,
            timeout: None,
            connect_timeout: None,
            read_timeout: None,
            no_decompression: false,
            builder_error: None,
            observation_context: None,
            observation_disabled: false,
        }
    }

    /// Skip observation for this logical request.
    pub fn disable_observation(mut self) -> Self {
        self.observation_disabled = true;
        self.observation_context = None;
        self
    }

    /// Supply request-scoped context to the configured observer.
    pub fn observation_context(mut self, context: O::Context) -> Self {
        self.observation_context = Some(context);
        self.observation_disabled = false;
        self
    }

    pub(crate) fn uri(&self) -> &Uri {
        &self.uri
    }

    /// Set a request header.
    pub fn header(mut self, name: http::header::HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// Set multiple headers at once.
    pub fn headers(mut self, headers: HeaderMap) -> Self {
        self.headers.extend(headers);
        self
    }

    /// Set the request body.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Set a JSON request body.
    #[cfg(feature = "json")]
    pub fn json(mut self, value: &impl serde::Serialize) -> Result<Self, AioductError> {
        let data = serde_json::to_vec(value)
            .map_err(|e| AioductError::from_serde_json_encode_error(&e))?;
        self.headers
            .entry(http::header::CONTENT_TYPE)
            .or_insert_with(|| HeaderValue::from_static("application/json"));
        self.body = Some(Bytes::from(data));
        Ok(self)
    }

    /// Set a bearer authentication token.
    ///
    /// If the token is empty, starts or ends with whitespace, or contains
    /// invalid header or control characters, the builder records an error
    /// returned by [`send`](Self::send).
    pub fn bearer_auth(mut self, token: &str) -> Self {
        if token.is_empty()
            || token.bytes().any(|byte| byte.is_ascii_control())
            || matches!(token.as_bytes().first(), Some(b' '))
            || matches!(token.as_bytes().last(), Some(b' '))
        {
            AioductError::set_once(
                &mut self.builder_error,
                AioductError::InvalidHeader("invalid bearer token header value".into()),
            );
            return self;
        }
        match HeaderValue::from_str(&format!("Bearer {token}")) {
            Ok(mut val) => {
                val.set_sensitive(true);
                self.headers.insert(http::header::AUTHORIZATION, val);
            }
            Err(_) => AioductError::set_once(
                &mut self.builder_error,
                AioductError::InvalidHeader("invalid bearer token header value".into()),
            ),
        }
        self
    }

    /// Set a request timeout.
    pub fn timeout(mut self, duration: Duration) -> Self {
        self.timeout = Some(duration);
        self
    }

    /// Set a timeout for establishing this request's connection.
    pub fn connect_timeout(mut self, duration: Duration) -> Self {
        self.connect_timeout = Some(duration);
        self
    }

    /// Set a timeout for gaps between response body data chunks.
    pub fn read_timeout(mut self, duration: Duration) -> Self {
        self.read_timeout = Some(duration);
        self
    }

    /// Disable automatic response decompression for this request.
    pub fn no_decompression(mut self) -> Self {
        self.no_decompression = true;
        self
    }

    /// Set a Basic Authorization header (RFC 7617 §2).
    ///
    /// Rejects colons in `username` and any RFC 5234 control character
    /// (`0x00..=0x1F` or `0x7F`) in either `username` or `password` without
    /// echoing credential bytes. Invalid credentials record an error returned
    /// by [`send`](Self::send).
    pub fn basic_auth(mut self, username: &str, password: Option<&str>) -> Self {
        match basic_auth_header_value(username, password.unwrap_or("")) {
            Ok(value) => {
                self.headers.insert(http::header::AUTHORIZATION, value);
            }
            Err(err) => {
                AioductError::set_once(&mut self.builder_error, err);
            }
        }
        self
    }

    /// Append URL query parameters from string pairs.
    pub fn query(mut self, params: &[(&str, &str)]) -> Self {
        use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
        use std::fmt::Write;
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
            Err(e) => AioductError::set_once(
                &mut self.builder_error,
                AioductError::InvalidUrl(format!("failed to append query parameters: {e}")),
            ),
        }
        self
    }

    /// Force a specific HTTP version.
    ///
    /// WASI HTTP negotiates protocol versions through the host runtime.
    pub fn version(mut self, _version: http::Version) -> Self {
        AioductError::set_once(
            &mut self.builder_error,
            AioductError::Unsupported("version is not supported by the WASI HTTP runtime".into()),
        );
        self
    }

    /// Set a URL-encoded form body from string pairs.
    pub fn form(mut self, params: &[(&str, &str)]) -> Self {
        use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
        use std::fmt::Write;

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
            let key = utf8_percent_encode(key, FORM_ENCODE);
            let val = utf8_percent_encode(val, FORM_ENCODE);
            let _ = write!(encoded, "{key}={val}");
        }
        let encoded = encoded.replace("%20", "+");
        self.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        self.body = Some(Bytes::from(encoded));
        self
    }

    /// Send the request and return the response.
    pub fn send(mut self) -> Result<WasiResponse, AioductError> {
        if let Some(error) = self.builder_error.take() {
            return Err(error);
        }
        let observation = (!self.observation_disabled).then(|| {
            HostRequestObservation::begin_with_precision(
                self.client.observer.as_ref(),
                self.client.timing_precision,
                &self.method,
                &self.uri,
                self.observation_context.take(),
            )
        });
        let mut observation = observation.flatten();
        match self.send_inner(&mut observation) {
            Ok(response) => Ok(response),
            Err(error) => {
                if let Some(observation) = observation {
                    observation.execution_failed(&error);
                }
                Err(error)
            }
        }
    }

    fn send_inner(
        self,
        observation: &mut Option<HostRequestObservation>,
    ) -> Result<WasiResponse, AioductError> {
        use wasi::http::outgoing_handler;
        use wasi::http::types::{Fields, OutgoingBody, OutgoingRequest, RequestOptions};

        let _raw_response_requested = self.no_decompression;
        let prepared = prepare_wasi_request(
            &self.method,
            &self.uri,
            &self.client.default_headers,
            &self.headers,
            self.body.as_deref(),
        )?;

        let fields = Fields::new();
        for (name, value) in &prepared.headers {
            fields
                .append(name.as_str(), value.as_bytes())
                .map_err(|e| {
                    AioductError::InvalidHeader(format!(
                        "failed to append request header `{}`: {e:?}",
                        name.as_str(),
                    ))
                })?;
        }

        let request = OutgoingRequest::new(fields);

        let method = map_wasi_method(&self.method);
        request.set_method(&method).map_err(|()| {
            AioductError::InvalidMethod("failed to set WASI request method".into())
        })?;

        let scheme = prepared.scheme.into_wasi();
        request
            .set_scheme(Some(&scheme))
            .map_err(|()| AioductError::InvalidUrl("failed to set request scheme".into()))?;

        request
            .set_authority(Some(&prepared.authority))
            .map_err(|()| AioductError::InvalidUrl("failed to set request authority".into()))?;

        request
            .set_path_with_query(Some(&prepared.path_and_query))
            .map_err(|()| AioductError::InvalidUrl("failed to set request path".into()))?;

        let outgoing_body = request.body().map_err(|()| {
            AioductError::Wasi(WasiError::ResourceHandle {
                operation: WasiResourceOperation::TakeOutgoingBody,
            })
        })?;
        if let Some(body_bytes) = &self.body
            && !body_bytes.is_empty()
        {
            let stream = outgoing_body.write().map_err(|()| {
                AioductError::Wasi(WasiError::ResourceHandle {
                    operation: WasiResourceOperation::OpenBodyWriteStream,
                })
            })?;
            for chunk in body_write_chunks(body_bytes) {
                stream.blocking_write_and_flush(chunk).map_err(|e| {
                    AioductError::Io(IoError::new(std::io::ErrorKind::Other, format!("{e:?}")))
                })?;
            }
            drop(stream);
        }
        OutgoingBody::finish(outgoing_body, None).map_err(map_wasi_http_error)?;

        let options = RequestOptions::new();
        if let Some(t) = self.timeout {
            let nanos = u64::try_from(t.as_nanos()).unwrap_or(u64::MAX);
            options.set_connect_timeout(Some(nanos)).map_err(|()| {
                AioductError::Wasi(WasiError::RequestOptionUnsupported {
                    option: WasiRequestOption::ConnectTimeout,
                })
            })?;
            options.set_first_byte_timeout(Some(nanos)).map_err(|()| {
                AioductError::Wasi(WasiError::RequestOptionUnsupported {
                    option: WasiRequestOption::FirstByteTimeout,
                })
            })?;
            options
                .set_between_bytes_timeout(Some(nanos))
                .map_err(|()| {
                    AioductError::Wasi(WasiError::RequestOptionUnsupported {
                        option: WasiRequestOption::BetweenBytesTimeout,
                    })
                })?;
        }
        if let Some(t) = self.connect_timeout {
            let nanos = u64::try_from(t.as_nanos()).unwrap_or(u64::MAX);
            options.set_connect_timeout(Some(nanos)).map_err(|()| {
                AioductError::Wasi(WasiError::RequestOptionUnsupported {
                    option: WasiRequestOption::ConnectTimeout,
                })
            })?;
        }
        if let Some(t) = self.read_timeout {
            let nanos = u64::try_from(t.as_nanos()).unwrap_or(u64::MAX);
            options
                .set_between_bytes_timeout(Some(nanos))
                .map_err(|()| {
                    AioductError::Wasi(WasiError::RequestOptionUnsupported {
                        option: WasiRequestOption::BetweenBytesTimeout,
                    })
                })?;
        }

        if let Some(observation) = observation.as_ref() {
            observation.attempt_started();
        }
        let future_resp =
            outgoing_handler::handle(request, Some(options)).map_err(map_wasi_http_error)?;

        let incoming_resp = loop {
            match future_resp.get() {
                Some(result) => {
                    break result
                        .map_err(|()| {
                            AioductError::Wasi(WasiError::ResourceHandle {
                                operation: WasiResourceOperation::TakeFutureResponse,
                            })
                        })?
                        .map_err(map_wasi_http_error)?;
                }
                None => {
                    future_resp.subscribe().block();
                }
            }
        };

        let status = StatusCode::from_u16(incoming_resp.status()).map_err(|e| {
            AioductError::HttpProtocol(crate::HttpProtocolError::Parse {
                message: format!("invalid WASI response status code: {e}"),
            })
        })?;

        if let Some(observation) = observation.as_ref() {
            observation.observe_headers(status);
        }

        let resp_headers = incoming_resp.headers();
        let headers = ingest_wasi_response_headers(&self.method, status, resp_headers.entries())?;

        let incoming_body = incoming_resp.consume().map_err(|()| {
            AioductError::Wasi(WasiError::ResourceHandle {
                operation: WasiResourceOperation::ConsumeIncomingBody,
            })
        })?;
        let body_stream = incoming_body.stream().map_err(|()| {
            AioductError::Wasi(WasiError::ResourceHandle {
                operation: WasiResourceOperation::OpenBodyReadStream,
            })
        })?;

        Ok(WasiResponse {
            status,
            headers,
            body: WasiBody::Stream {
                incoming_body,
                stream: body_stream,
            },
            url: self.uri,
            observation: observation.take(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WasiScheme {
    Http,
    Https,
}

impl WasiScheme {
    fn into_wasi(self) -> wasi::http::types::Scheme {
        match self {
            Self::Http => wasi::http::types::Scheme::Http,
            Self::Https => wasi::http::types::Scheme::Https,
        }
    }
}

#[derive(Debug)]
struct PreparedWasiRequest {
    scheme: WasiScheme,
    authority: String,
    path_and_query: String,
    headers: HeaderMap,
}

fn is_wasi_forbidden_request_header(name: &HeaderName) -> bool {
    WASI_FORBIDDEN_REQUEST_HEADERS
        .iter()
        .any(|forbidden| name.as_str().eq_ignore_ascii_case(forbidden))
}

fn map_wasi_method(method: &Method) -> wasi::http::types::Method {
    match method.as_str() {
        "GET" => wasi::http::types::Method::Get,
        "HEAD" => wasi::http::types::Method::Head,
        "POST" => wasi::http::types::Method::Post,
        "PUT" => wasi::http::types::Method::Put,
        "DELETE" => wasi::http::types::Method::Delete,
        "CONNECT" => wasi::http::types::Method::Connect,
        "OPTIONS" => wasi::http::types::Method::Options,
        "TRACE" => wasi::http::types::Method::Trace,
        "PATCH" => wasi::http::types::Method::Patch,
        other => wasi::http::types::Method::Other(other.to_owned()),
    }
}

fn body_write_chunks(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    body.chunks(WASI_BLOCKING_WRITE_CHUNK_BYTES)
}

fn prepare_wasi_request(
    method: &Method,
    uri: &Uri,
    default_headers: &HeaderMap,
    request_headers: &HeaderMap,
    body: Option<&[u8]>,
) -> Result<PreparedWasiRequest, AioductError> {
    let raw_scheme = uri.scheme_str().ok_or_else(|| {
        AioductError::InvalidUrl("request URL must include an http or https scheme".into())
    })?;
    let scheme = if raw_scheme.eq_ignore_ascii_case("https") {
        WasiScheme::Https
    } else if raw_scheme.eq_ignore_ascii_case("http") {
        WasiScheme::Http
    } else {
        return Err(AioductError::InvalidUrl(format!(
            "request URL scheme must be http or https, got `{raw_scheme}`"
        )));
    };

    let authority = uri
        .authority()
        .ok_or_else(|| AioductError::InvalidUrl("request URL must include a host".into()))?;
    // RFC 9110 §4.2.4 / RFC 9113 §8.3.1: never emit userinfo in :authority / Host.
    if authority.as_str().contains('@') {
        return Err(AioductError::InvalidUrl(
            "request authority must not contain userinfo".into(),
        ));
    }
    let raw_host = authority.host();
    if raw_host.is_empty() {
        return Err(AioductError::InvalidUrl(
            "request URL must include a host".into(),
        ));
    }
    let normalized_authority = match authority.port_u16() {
        Some(port) => format!("{}:{port}", raw_host.to_ascii_lowercase()),
        None if authority.as_str() == raw_host => raw_host.to_ascii_lowercase(),
        None => {
            return Err(AioductError::InvalidUrl(
                "request URL contains an invalid port".into(),
            ));
        }
    };

    let path_and_query = if *method == Method::OPTIONS
        && uri.path_and_query().is_some_and(|pq| pq.as_str() == "*")
    {
        "*".to_owned()
    } else {
        uri.path_and_query()
            .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned())
    };

    let mut headers = HeaderMap::with_capacity(default_headers.len() + request_headers.len());
    for (name, value) in default_headers {
        if !request_headers.contains_key(name) {
            headers.append(name.clone(), value.clone());
        }
    }
    for (name, value) in request_headers {
        headers.append(name.clone(), value.clone());
    }

    for (name, value) in &headers {
        if is_wasi_forbidden_request_header(name) {
            return Err(AioductError::InvalidHeader(format!(
                "WASI request header `{}` is forbidden",
                name.as_str()
            )));
        }
        if matches!(value.as_bytes().first(), Some(b' ' | b'\t'))
            || matches!(value.as_bytes().last(), Some(b' ' | b'\t'))
        {
            return Err(AioductError::InvalidHeader(format!(
                "WASI request header `{}` has leading or trailing whitespace",
                name.as_str()
            )));
        }
    }

    if headers.contains_key(TE) && !has_only_te_trailers(headers.get_all(TE).iter()) {
        return Err(AioductError::InvalidHeader(
            "WASI request TE header may contain only `trailers`".into(),
        ));
    }

    if let Some(declared_len) =
        message_framing::normalize_content_length(&mut headers, "WASI request")?
    {
        let expected_len = body.map_or(0, |b| b.len() as u64);
        if declared_len != expected_len {
            return Err(AioductError::InvalidHeader(format!(
                "WASI request Content-Length {declared_len} does not match body length {expected_len}"
            )));
        }
    }

    Ok(PreparedWasiRequest {
        scheme,
        authority: normalized_authority,
        path_and_query,
        headers,
    })
}

fn ingest_wasi_response_headers(
    request_method: &Method,
    status: StatusCode,
    entries: Vec<(String, Vec<u8>)>,
) -> Result<HeaderMap, AioductError> {
    let mut headers = HeaderMap::with_capacity(entries.len());
    for (name, value) in entries {
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
            AioductError::InvalidHeader(format!("invalid WASI response header name: {e}"))
        })?;
        let header_value = HeaderValue::from_bytes(&value).map_err(|e| {
            AioductError::InvalidHeader(format!(
                "invalid WASI response header `{}` value: {e}",
                header_name.as_str()
            ))
        })?;
        headers.append(header_name, header_value);
    }
    message_framing::validate_response_content_length(
        request_method,
        status,
        &mut headers,
        "WASI response",
    )?;
    Ok(headers)
}

fn format_wasi_dns_error(payload: &wasi::http::types::DnsErrorPayload) -> String {
    match (&payload.rcode, payload.info_code) {
        (Some(rcode), Some(info)) => {
            format!("WASI DNS error (rcode: {rcode}, info_code: {info})")
        }
        (Some(rcode), None) => format!("WASI DNS error (rcode: {rcode})"),
        (None, Some(info)) => format!("WASI DNS error (info_code: {info})"),
        (None, None) => "WASI DNS error".to_owned(),
    }
}

fn map_wasi_http_error(code: wasi::http::types::ErrorCode) -> AioductError {
    use wasi::http::types::ErrorCode;

    match code {
        ErrorCode::ConnectionTimeout => AioductError::ConnectTimeout,
        ErrorCode::ConnectionReadTimeout => AioductError::ReadTimeout,
        ErrorCode::ConnectionWriteTimeout => AioductError::WriteTimeout,
        ErrorCode::HttpResponseTimeout => AioductError::Timeout,
        ErrorCode::DnsTimeout => AioductError::EndpointDiscovery {
            kind: EndpointDiscoveryErrorKind::Timeout,
            message: "WASI DNS lookup timed out".to_owned(),
        },
        ErrorCode::DnsError(payload) => {
            let kind = if payload
                .rcode
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("SERVFAIL"))
            {
                EndpointDiscoveryErrorKind::ServFail
            } else {
                EndpointDiscoveryErrorKind::Permanent
            };
            AioductError::EndpointDiscovery {
                kind,
                message: format_wasi_dns_error(&payload),
            }
        }
        ErrorCode::DestinationNotFound => AioductError::Io(IoError::new(
            std::io::ErrorKind::NotFound,
            "WASI destination not found",
        )),
        ErrorCode::DestinationIpProhibited => AioductError::Io(IoError::new(
            std::io::ErrorKind::PermissionDenied,
            "WASI destination IP prohibited",
        )),
        ErrorCode::DestinationIpUnroutable => AioductError::Io(IoError::new(
            std::io::ErrorKind::HostUnreachable,
            "WASI destination IP unroutable",
        )),
        ErrorCode::ConnectionRefused => AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionRefused,
            "WASI connection refused",
        )),
        ErrorCode::ConnectionTerminated => AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionReset,
            "WASI connection terminated",
        )),
        ErrorCode::HttpResponseIncomplete => {
            AioductError::HttpProtocol(crate::HttpProtocolError::IncompleteMessage {
                message: "WASI HTTP response incomplete".to_owned(),
            })
        }
        ErrorCode::TlsProtocolError => AioductError::Tls(crate::tls::TlsError::Handshake {
            message: "WASI TLS protocol error".to_owned(),
        }),
        ErrorCode::TlsCertificateError => AioductError::Tls(crate::tls::TlsError::Certificate {
            message: "WASI TLS certificate error".to_owned(),
        }),
        ErrorCode::TlsAlertReceived(payload) => {
            AioductError::Tls(crate::tls::TlsError::PeerAlert {
                alert_id: payload.alert_id,
                message: payload.alert_message.unwrap_or_default(),
            })
        }
        ErrorCode::HttpRequestMethodInvalid => {
            AioductError::InvalidMethod("WASI rejected request method".to_owned())
        }
        ErrorCode::HttpRequestUriInvalid | ErrorCode::HttpRequestUriTooLong => {
            AioductError::InvalidUrl(format!("WASI rejected request URI: {code:?}"))
        }
        ErrorCode::HttpResponseBodySize(Some(limit)) => AioductError::DownloadTooLarge {
            limit_bytes: limit,
            actual_bytes: None,
        },
        ErrorCode::HttpResponseBodySize(None) => {
            AioductError::Wasi(WasiError::ResponseBodySizeExceeded)
        }
        ErrorCode::HttpRequestHeaderSectionSize(_)
        | ErrorCode::HttpRequestHeaderSize(_)
        | ErrorCode::HttpResponseHeaderSectionSize(_)
        | ErrorCode::HttpResponseHeaderSize(_)
        | ErrorCode::HttpRequestTrailerSectionSize(_)
        | ErrorCode::HttpRequestTrailerSize(_)
        | ErrorCode::HttpResponseTrailerSectionSize(_)
        | ErrorCode::HttpResponseTrailerSize(_) => {
            AioductError::HttpProtocol(crate::HttpProtocolError::HeaderTooLarge {
                version: None,
                message: format!("WASI HTTP header size limit exceeded: {code:?}"),
            })
        }
        ErrorCode::HttpProtocolError => {
            AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
                version: None,
                message: "WASI HTTP protocol error".to_owned(),
            })
        }
        ErrorCode::HttpUpgradeFailed => {
            AioductError::HttpProtocol(crate::HttpProtocolError::UpgradeUnavailable {
                message: "WASI HTTP upgrade failed".to_owned(),
            })
        }
        ErrorCode::HttpResponseTransferCoding(_) | ErrorCode::HttpResponseContentCoding(_) => {
            AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
                version: None,
                message: format!("WASI HTTP coding error: {code:?}"),
            })
        }
        ErrorCode::DestinationUnavailable => AioductError::Wasi(WasiError::DestinationUnavailable),
        ErrorCode::ConnectionLimitReached => AioductError::Wasi(WasiError::ConnectionLimitReached),
        ErrorCode::HttpRequestDenied => AioductError::Wasi(WasiError::RequestDenied),
        ErrorCode::HttpRequestLengthRequired => {
            AioductError::Wasi(WasiError::RequestLengthRequired)
        }
        ErrorCode::HttpRequestBodySize(limit_bytes) => {
            AioductError::Wasi(WasiError::RequestBodySizeExceeded { limit_bytes })
        }
        ErrorCode::LoopDetected => AioductError::Wasi(WasiError::LoopDetected),
        ErrorCode::ConfigurationError => AioductError::Wasi(WasiError::ConfigurationError),
        ErrorCode::InternalError(message) => {
            AioductError::Wasi(WasiError::InternalError { message })
        }
    }
}

/// HTTP response from a WASI-P2 request.
pub struct WasiResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: WasiBody,
    url: Uri,
    observation: Option<HostRequestObservation>,
}

impl std::fmt::Debug for WasiResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasiResponse")
            .field("status", &self.status)
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl Drop for WasiResponse {
    fn drop(&mut self) {
        if let Some(observation) = self.observation.take() {
            observation.body_abandoned();
        }
        if let WasiBody::Stream {
            incoming_body,
            stream,
        } = std::mem::replace(&mut self.body, WasiBody::Consumed)
        {
            drop(stream);
            wasi::http::types::IncomingBody::finish(incoming_body);
        }
    }
}

enum WasiBody {
    Stream {
        incoming_body: wasi::http::types::IncomingBody,
        stream: wasi::io::streams::InputStream,
    },
    #[cfg(test)]
    Buffered(Vec<Bytes>),
    Consumed,
}

impl WasiResponse {
    /// Returns the HTTP status code.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the response headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the request URL.
    pub fn url(&self) -> &Uri {
        &self.url
    }

    /// Returns the parsed `Content-Length` header value, if present and unambiguous.
    ///
    /// Follows RFC 9110 §8.6 (`1*DIGIT`) and RFC 9112 §6.3: trims optional
    /// whitespace (SP/HTAB), accepts identical duplicate or comma-separated
    /// values, and returns `None` when `Transfer-Encoding` is present or when
    /// `Content-Length` is missing, malformed, overflowing, or conflicting.
    pub fn content_length(&self) -> Option<u64> {
        message_framing::response_content_length(&self.headers)
    }

    /// Parse the `Content-Range` header from the response (RFC 9110 §§14.4,
    /// 15.3.7, 15.5.17).
    ///
    /// Returns `None` unless the response is a single-part `206 Partial Content`
    /// with a satisfied byte range or a `416 Range Not Satisfiable` with an
    /// unsatisfied byte range (`bytes */complete-length`).
    pub fn content_range(&self) -> Option<ContentRange> {
        ContentRange::from_response(self.status, &self.headers)
    }

    /// Parse all `Link` headers from the response (RFC 8288).
    pub fn links(&self) -> Vec<crate::link::Link> {
        crate::link::parse_link_headers(&self.headers)
    }

    /// Parse all `Set-Cookie` response headers and return the cookies.
    ///
    /// Samples `std::time::SystemTime::now()` to evaluate `Max-Age` and
    /// `Expires` attributes.
    pub fn cookies(&self) -> Vec<crate::Cookie> {
        let domain = self.url.host().unwrap_or("");
        let path = self.url.path();
        let now =
            crate::core::time::UnixTime::from_system_time_saturating(std::time::SystemTime::now());
        self.headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|val| {
                val.to_str()
                    .ok()
                    .and_then(|s| crate::cookie::parse_set_cookie_at(s, domain, path, now))
            })
            .collect()
    }

    /// Consume the response and return the body bytes.
    pub fn bytes(mut self) -> Result<Bytes, AioductError> {
        let observation = self.observation.take();
        let result = match std::mem::replace(&mut self.body, WasiBody::Consumed) {
            WasiBody::Stream {
                incoming_body,
                stream,
            } => {
                let mut buf = Vec::new();
                let mut read_error = None;
                loop {
                    match stream.blocking_read(64 * 1024) {
                        Ok(chunk) => buf.extend_from_slice(&chunk),
                        Err(wasi::io::streams::StreamError::Closed) => break,
                        Err(e) => {
                            read_error = Some(AioductError::Io(IoError::new(
                                std::io::ErrorKind::Other,
                                format!("body read: {e:?}"),
                            )));
                            break;
                        }
                    }
                }
                drop(stream);
                wasi::http::types::IncomingBody::finish(incoming_body);
                match read_error {
                    Some(error) => Err(error),
                    None => Ok(Bytes::from(buf)),
                }
            }
            #[cfg(test)]
            WasiBody::Buffered(chunks) => {
                let mut buf = BytesMut::new();
                for chunk in chunks {
                    buf.extend_from_slice(&chunk);
                }
                Ok(buf.freeze())
            }
            WasiBody::Consumed => Ok(Bytes::new()),
        };
        if let Some(observation) = observation {
            match &result {
                Ok(_) => observation.body_ended(),
                Err(error) => observation.body_failed(error),
            }
        }
        result
    }

    /// Consume the response and return the body as text.
    ///
    /// When the `charset` feature is enabled, decodes using the `charset`
    /// parameter from `Content-Type` (RFC 9110 §8.3.1 / §8.3.2), falling back
    /// to UTF-8. Without `charset`, validates the body as strict UTF-8.
    pub fn text(self) -> Result<String, AioductError> {
        #[cfg(feature = "charset")]
        {
            self.text_with_charset("utf-8")
        }
        #[cfg(not(feature = "charset"))]
        {
            let b = self.bytes()?;
            String::from_utf8(Vec::from(b))
                .map_err(|e| AioductError::from_utf8_decode_error(&e.utf8_error()))
        }
    }

    /// Consume the response body and decode it using the `charset` parameter
    /// from `Content-Type` (RFC 9110 §8.3.1 / §8.3.2), falling back to
    /// `default_encoding`.
    #[cfg(feature = "charset")]
    pub fn text_with_charset(self, default_encoding: &str) -> Result<String, AioductError> {
        let mut content_types = self.headers.get_all(http::header::CONTENT_TYPE).iter();
        let content_type = match (content_types.next(), content_types.next()) {
            (Some(value), None) => value.to_str().ok(),
            _ => None,
        };
        let encoding = resolve_text_encoding(content_type, default_encoding);
        let bytes = self.bytes()?;
        if encoding == encoding_rs::UTF_8 {
            return Ok(decode_utf8_bytes(bytes));
        }
        let (text, _, _) = encoding.decode(&bytes);
        Ok(text.into_owned())
    }

    /// Deserialize the response body as JSON.
    #[cfg(feature = "json")]
    pub fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, AioductError> {
        let b = self.bytes()?;
        serde_json::from_slice(&b).map_err(|e| AioductError::from_serde_json_decode_error(&e))
    }

    /// Consume the response body and deserialize it as RFC 9457 Problem Details.
    ///
    /// Checks that a single `Content-Type` header identifies
    /// `application/problem+json` (RFC 9457 §3, RFC 9110 §8.3.1) before
    /// attempting to parse. Returns `None` if `Content-Type` is missing,
    /// duplicated, malformed, or does not match.
    #[cfg(feature = "json")]
    pub fn problem_details(self) -> Option<Result<crate::problem::ProblemDetails, AioductError>> {
        let mut content_types = self.headers.get_all(http::header::CONTENT_TYPE).iter();
        let is_problem = match (content_types.next(), content_types.next()) {
            (Some(value), None) => value
                .to_str()
                .ok()
                .is_some_and(crate::problem::is_problem_json_content_type),
            _ => false,
        };
        if !is_problem {
            return None;
        }
        Some(self.json())
    }

    /// Convert the response into a streaming byte reader.
    pub fn into_bytes_stream(mut self) -> WasiBodyStream {
        let observation = self.observation.take();
        match std::mem::replace(&mut self.body, WasiBody::Consumed) {
            WasiBody::Stream {
                incoming_body,
                stream,
            } => WasiBodyStream {
                stream: Some(stream),
                incoming_body: Some(incoming_body),
                #[cfg(test)]
                buffered: std::collections::VecDeque::new(),
                done: false,
                observation,
            },
            #[cfg(test)]
            WasiBody::Buffered(chunks) => WasiBodyStream {
                stream: None,
                incoming_body: None,
                buffered: chunks.into(),
                done: false,
                observation,
            },
            WasiBody::Consumed => WasiBodyStream {
                stream: None,
                incoming_body: None,
                #[cfg(test)]
                buffered: std::collections::VecDeque::new(),
                done: true,
                observation,
            },
        }
    }

    /// Convert the response into a streaming Server-Sent Events reader.
    pub fn into_sse_stream(self) -> WasiSseStream {
        let mut body = self.into_bytes_stream();
        let observation = body.take_observation();
        if let Some(observation) = observation.as_ref() {
            observation.sse_started();
        }
        WasiSseStream {
            body,
            buf: BytesMut::new(),
            decoder: SseDecoder::new(),
            done: false,
            observation,
        }
    }

    /// Returns an error if the status code is 4xx or 5xx.
    pub fn error_for_status(self) -> Result<Self, AioductError> {
        let status = self.status;
        if status.is_client_error() || status.is_server_error() {
            Err(AioductError::Status(status))
        } else {
            Ok(self)
        }
    }

    /// Returns an error reference if the status is 4xx or 5xx, without consuming the response.
    pub fn error_for_status_ref(&self) -> Result<&Self, AioductError> {
        let status = self.status;
        if status.is_client_error() || status.is_server_error() {
            Err(AioductError::Status(status))
        } else {
            Ok(self)
        }
    }
}

#[cfg(feature = "charset")]
fn extract_media_type_charset(content_type: &str) -> Option<Cow<'_, str>> {
    use crate::http_field::{is_token, parse_quoted_string_strict};

    let trimmed = content_type.trim_matches([' ', '\t']);
    let (essence_raw, mut rest) = match trimmed.find(';') {
        Some(idx) => (&trimmed[..idx], &trimmed[idx..]),
        None => (trimmed, ""),
    };
    let essence = essence_raw.trim_end_matches([' ', '\t']);
    let (media_type, media_subtype) = essence.split_once('/')?;
    if !is_token(media_type) || !is_token(media_subtype) {
        return None;
    }

    let mut charset: Option<Cow<'_, str>> = None;
    while !rest.is_empty() {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            break;
        }
        rest = rest.strip_prefix(';')?;
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with(';') {
            continue;
        }

        let (name, after_eq) = rest.split_once('=')?;
        if !is_token(name) || after_eq.is_empty() {
            return None;
        }

        let value = if after_eq.starts_with('"') {
            let (unescaped, remaining) = parse_quoted_string_strict(after_eq)?;
            rest = remaining;
            Cow::Owned(unescaped)
        } else {
            let val_len = after_eq.find([';', ' ', '\t']).unwrap_or(after_eq.len());
            let token_val = &after_eq[..val_len];
            if !is_token(token_val) {
                return None;
            }
            rest = &after_eq[val_len..];
            Cow::Borrowed(token_val)
        };

        if charset.is_none() && name.eq_ignore_ascii_case("charset") {
            charset = Some(value);
        }
    }

    charset
}

#[cfg(feature = "charset")]
fn resolve_text_encoding(
    content_type: Option<&str>,
    default_encoding: &str,
) -> &'static encoding_rs::Encoding {
    if let Some(ct) = content_type
        && ct.as_bytes().contains(&b';')
        && let Some(charset) = extract_media_type_charset(ct)
        && let Some(encoding) = lookup_encoding(&charset)
    {
        return encoding;
    }
    lookup_encoding(default_encoding).unwrap_or(encoding_rs::UTF_8)
}

#[cfg(feature = "charset")]
fn lookup_encoding(label: &str) -> Option<&'static encoding_rs::Encoding> {
    if label.eq_ignore_ascii_case("utf-8") || label.eq_ignore_ascii_case("utf8") {
        return Some(encoding_rs::UTF_8);
    }
    encoding_rs::Encoding::for_label(label.as_bytes())
}

#[cfg(feature = "charset")]
fn decode_utf8_bytes(bytes: Bytes) -> String {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF])
        || bytes.starts_with(&[0xFF, 0xFE])
        || bytes.starts_with(&[0xFE, 0xFF])
    {
        return encoding_rs::UTF_8.decode(&bytes).0.into_owned();
    }
    match String::from_utf8(Vec::from(bytes)) {
        Ok(text) => text,
        Err(err) => encoding_rs::UTF_8.decode(err.as_bytes()).0.into_owned(),
    }
}

/// Byte stream over a WASI-P2 response body.
pub struct WasiBodyStream {
    stream: Option<wasi::io::streams::InputStream>,
    incoming_body: Option<wasi::http::types::IncomingBody>,
    #[cfg(test)]
    buffered: std::collections::VecDeque<Bytes>,
    done: bool,
    observation: Option<HostRequestObservation>,
}

/// Synchronous Server-Sent Events stream for WASI Preview 2.
pub struct WasiSseStream {
    body: WasiBodyStream,
    buf: BytesMut,
    decoder: SseDecoder,
    done: bool,
    observation: Option<HostRequestObservation>,
}

/// Future adapting the existing synchronous WASI SSE read to `SseStreamExt`.
/// Polling still performs a blocking host read; no nonblocking behavior is implied.
#[must_use = "futures do nothing unless polled or awaited"]
pub struct WasiSseNext<'a> {
    stream: &'a mut WasiSseStream,
}

impl<'a> WasiSseNext<'a> {
    pub(crate) fn new(stream: &'a mut WasiSseStream) -> Self {
        Self { stream }
    }
}

impl std::fmt::Debug for WasiSseNext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasiSseNext").finish_non_exhaustive()
    }
}

impl Future for WasiSseNext<'_> {
    type Output = Option<Result<SseEvent, AioductError>>;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(self.get_mut().stream.next())
    }
}

impl std::fmt::Debug for WasiSseStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasiSseStream").finish()
    }
}

impl WasiSseStream {
    /// Set the maximum payload size for each event. Pass `0` to disable it.
    pub fn with_max_payload_size(mut self, max: usize) -> Self {
        self.decoder.set_max_payload_size(max);
        self
    }

    /// Returns the next SSE event, or `None` when the stream ends.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Result<SseEvent, AioductError>> {
        loop {
            if let Some(event) = self.decoder.decode(&mut self.buf) {
                if let Some(observation) = self.observation.as_ref() {
                    observation.sse_buffered(self.buf.len());
                }
                if let Err(error) = &event
                    && let Some(observation) = self.observation.as_ref()
                {
                    observation.sse_error(error);
                }
                if let Some(observation) = self.observation.as_ref()
                    && let Ok(event) = &event
                {
                    observation.sse_event_delivered(event);
                }
                return Some(event);
            }
            if self.done {
                if let Some(observation) = self.observation.take() {
                    observation.sse_ended();
                }
                return None;
            }
            match self.body.next() {
                Some(Ok(chunk)) => {
                    self.buf.extend_from_slice(&chunk);
                    if let Some(observation) = self.observation.as_ref() {
                        observation.sse_buffered(self.buf.len());
                    }
                }
                Some(Err(error)) => {
                    self.done = true;
                    if let Some(observation) = self.observation.take() {
                        observation.sse_failed(&error);
                    }
                    return Some(Err(error));
                }
                None => {
                    self.done = true;
                    if let Some(event) = self.decoder.decode(&mut self.buf) {
                        if let Some(observation) = self.observation.as_ref() {
                            observation.sse_buffered(self.buf.len());
                        }
                        if let Err(error) = &event
                            && let Some(observation) = self.observation.as_ref()
                        {
                            observation.sse_error(error);
                        }
                        if let Some(observation) = self.observation.as_ref()
                            && let Ok(event) = &event
                        {
                            observation.sse_event_delivered(event);
                        }
                        return Some(event);
                    }
                    if let Some(observation) = self.observation.take() {
                        observation.sse_ended();
                    }
                    return None;
                }
            }
        }
    }
}

impl std::fmt::Debug for WasiBodyStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasiBodyStream")
            .field("done", &self.done)
            .finish()
    }
}

/// Future used by [`ByteStreamExt::next`](crate::traits::ByteStreamExt::next)
/// for a WASI response body.
///
/// Polling performs the existing synchronous host read; it does not make that
/// read nonblocking. Its fields and representation are implementation details.
#[must_use = "futures do nothing unless polled or awaited"]
pub struct WasiBodyNext<'a> {
    stream: &'a mut WasiBodyStream,
}

impl<'a> WasiBodyNext<'a> {
    pub(crate) fn new(stream: &'a mut WasiBodyStream) -> Self {
        Self { stream }
    }
}

impl std::fmt::Debug for WasiBodyNext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasiBodyNext").finish_non_exhaustive()
    }
}

impl Future for WasiBodyNext<'_> {
    type Output = Option<Result<Bytes, AioductError>>;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(self.get_mut().stream.next())
    }
}

impl WasiBodyStream {
    fn take_observation(&mut self) -> Option<HostRequestObservation> {
        self.observation.take()
    }

    fn observation_ended(&mut self) {
        if let Some(observation) = self.observation.take() {
            observation.body_ended();
        }
    }

    fn observation_failed(&mut self, error: &AioductError) {
        if let Some(observation) = self.observation.take() {
            observation.body_failed(error);
        }
    }

    /// Returns the next chunk of body data, or `None` when complete.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Result<Bytes, AioductError>> {
        if self.done {
            self.observation_ended();
            return None;
        }

        #[cfg(test)]
        while let Some(chunk) = self.buffered.pop_front() {
            if !chunk.is_empty() {
                return Some(Ok(chunk));
            }
        }

        let stream = match &self.stream {
            Some(s) => s,
            None => {
                self.done = true;
                self.observation_ended();
                return None;
            }
        };

        // WASI Preview 2 `wasi:io/streams`: an empty `Ok` read is not EOF;
        // only `StreamError::Closed` terminates the stream.
        loop {
            match stream.blocking_read(64 * 1024) {
                Ok(chunk) if chunk.is_empty() => continue,
                Ok(chunk) => return Some(Ok(Bytes::from(chunk))),
                Err(wasi::io::streams::StreamError::Closed) => {
                    self.done = true;
                    self.finish();
                    self.observation_ended();
                    return None;
                }
                Err(e) => {
                    self.done = true;
                    self.finish();
                    let error = AioductError::Io(IoError::new(
                        std::io::ErrorKind::Other,
                        format!("body read: {e:?}"),
                    ));
                    self.observation_failed(&error);
                    return Some(Err(error));
                }
            }
        }
    }

    fn finish(&mut self) {
        drop(self.stream.take());
        if let Some(body) = self.incoming_body.take() {
            wasi::http::types::IncomingBody::finish(body);
        }
    }
}

impl Drop for WasiBodyStream {
    fn drop(&mut self) {
        if let Some(observation) = self.observation.take() {
            observation.body_abandoned();
        }
        self.finish();
    }
}

impl Drop for WasiSseStream {
    fn drop(&mut self) {
        if let Some(observation) = self.observation.take() {
            observation.sse_abandoned();
        }
    }
}

#[cfg(test)]
mod tests {
    use http::header::{CONTENT_RANGE, CONTENT_TYPE};

    use super::*;
    use crate::traits::ResponseExt;

    #[test]
    fn new_client_has_user_agent() {
        let client = WasiClient::new();
        assert!(
            client
                .default_headers
                .contains_key(http::header::USER_AGENT)
        );
        let ua = client
            .default_headers
            .get(http::header::USER_AGENT)
            .unwrap();
        assert!(ua.to_str().unwrap().starts_with("aioduct/"));
    }

    #[test]
    fn builder_sets_user_agent() {
        let client = WasiClient::builder()
            .user_agent("custom/1.0")
            .build()
            .unwrap();
        let ua = client
            .default_headers
            .get(http::header::USER_AGENT)
            .unwrap();
        assert_eq!(ua, "custom/1.0");
    }

    #[test]
    fn builder_invalid_user_agent_errors() {
        let err = WasiClient::builder()
            .user_agent("bad\x00agent")
            .build()
            .unwrap_err();
        assert!(matches!(err, AioductError::InvalidHeader(_)));
    }

    #[test]
    fn method_helpers_build_correctly() {
        let client = WasiClient::new();
        assert!(client.get("https://example.com").is_ok());
        assert!(client.head("https://example.com").is_ok());
        assert!(client.post("https://example.com").is_ok());
        assert!(client.put("https://example.com").is_ok());
        assert!(client.patch("https://example.com").is_ok());
        assert!(client.delete("https://example.com").is_ok());
        assert!(
            client
                .request(Method::OPTIONS, "https://example.com")
                .is_ok()
        );
    }

    #[test]
    fn method_helpers_reject_invalid_urls() {
        let client = WasiClient::new();
        assert!(client.get("not a url").is_err());
        assert!(client.post("htt p://bad url").is_err());
    }

    #[test]
    fn request_builder_sets_header() {
        let client = WasiClient::new();
        let req = client
            .get("https://example.com")
            .unwrap()
            .header(http::header::ACCEPT, HeaderValue::from_static("text/html"));
        assert_eq!(req.headers.get(http::header::ACCEPT).unwrap(), "text/html");
    }

    #[test]
    fn request_builder_sets_body() {
        let client = WasiClient::new();
        let req = client.post("https://example.com").unwrap().body("hello");
        assert_eq!(req.body.as_ref().unwrap(), &Bytes::from("hello"));
    }

    #[test]
    fn request_builder_bearer_auth() {
        let client = WasiClient::new();
        let req = client
            .get("https://example.com")
            .unwrap()
            .bearer_auth("token123");
        assert_eq!(
            req.headers.get(http::header::AUTHORIZATION).unwrap(),
            "Bearer token123"
        );
    }

    #[test]
    fn request_builder_timeout() {
        let client = WasiClient::new();
        let req = client
            .get("https://example.com")
            .unwrap()
            .timeout(Duration::from_secs(30));
        assert_eq!(req.timeout, Some(Duration::from_secs(30)));
    }

    #[test]
    fn request_builder_timeout_controls_are_explicit() {
        let client = WasiClient::new();
        let req = client
            .get("https://example.com")
            .unwrap()
            .connect_timeout(Duration::from_secs(1))
            .read_timeout(Duration::from_secs(2))
            .no_decompression();
        assert_eq!(req.connect_timeout, Some(Duration::from_secs(1)));
        assert_eq!(req.read_timeout, Some(Duration::from_secs(2)));
        assert!(req.no_decompression);
    }

    #[test]
    fn request_builder_version_errors() {
        let client = WasiClient::new();
        let req = client
            .get("https://example.com")
            .unwrap()
            .version(http::Version::HTTP_11);
        assert!(req.builder_error.is_some());
    }

    #[test]
    fn request_builder_basic_auth_with_password() {
        let client = WasiClient::new();
        let req = client
            .get("https://example.com")
            .unwrap()
            .basic_auth("user", Some("pass"));
        let auth = req
            .headers
            .get(http::header::AUTHORIZATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth.starts_with("Basic "));
        use base64::engine::{Engine, general_purpose::STANDARD};
        let decoded = STANDARD.decode(&auth[6..]).unwrap();
        assert_eq!(decoded, b"user:pass");
    }

    #[test]
    fn request_builder_basic_auth_without_password() {
        let client = WasiClient::new();
        let req = client
            .get("https://example.com")
            .unwrap()
            .basic_auth("user", None);
        let auth = req
            .headers
            .get(http::header::AUTHORIZATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth.starts_with("Basic "));
        use base64::engine::{Engine, general_purpose::STANDARD};
        let decoded = STANDARD.decode(&auth[6..]).unwrap();
        assert_eq!(decoded, b"user:");
    }

    #[test]
    fn request_builder_query_appends_params() {
        let client = WasiClient::new();
        let req = client
            .get("https://example.com/path")
            .unwrap()
            .query(&[("key", "value"), ("foo", "bar")]);
        let uri = req.uri.to_string();
        assert!(uri.contains("?key=value"));
        assert!(uri.contains("&foo=bar"));
    }

    #[test]
    fn request_builder_query_appends_to_existing() {
        let client = WasiClient::new();
        let req = client
            .get("https://example.com/path?a=1")
            .unwrap()
            .query(&[("b", "2")]);
        let uri = req.uri.to_string();
        assert!(uri.contains("a=1"));
        assert!(uri.contains("b=2"));
    }

    #[test]
    fn request_builder_form_sets_content_type_and_body() {
        let client = WasiClient::new();
        let req = client
            .post("https://example.com/path")
            .unwrap()
            .form(&[("name", "hello world"), ("tag", "a&b=c")]);

        assert_eq!(
            req.headers.get(http::header::CONTENT_TYPE).unwrap(),
            "application/x-www-form-urlencoded"
        );
        assert_eq!(
            req.body.as_ref().unwrap().as_ref(),
            b"name=hello+world&tag=a%26b%3Dc"
        );
    }

    #[test]
    fn default_impl() {
        let client = WasiClient::default();
        assert!(
            client
                .default_headers
                .contains_key(http::header::USER_AGENT)
        );
    }

    #[test]
    fn named_body_next_is_lazy_and_keeps_sync_inherent_next() {
        use crate::traits::ByteStreamExt;
        let mut stream = WasiBodyStream {
            stream: None,
            incoming_body: None,
            buffered: std::collections::VecDeque::new(),
            done: false,
            observation: None,
        };
        drop(ByteStreamExt::next(&mut stream));
        assert!(!stream.done);
        {
            let mut next = std::pin::pin!(ByteStreamExt::next(&mut stream));
            assert!(matches!(
                next.as_mut()
                    .poll(&mut Context::from_waker(std::task::Waker::noop())),
                Poll::Ready(None)
            ));
        }
        assert!(stream.done);
        assert!(WasiBodyStream::next(&mut stream).is_none());
    }

    #[test]
    fn wasi_response_content_range_semantics() {
        let make_resp = |status: StatusCode, headers: HeaderMap| WasiResponse {
            status,
            headers,
            body: WasiBody::Consumed,
            url: "https://example.com/".parse().unwrap(),
            observation: None,
        };

        let mut satisfied = HeaderMap::new();
        satisfied.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 0-3/12"));
        let partial = make_resp(StatusCode::PARTIAL_CONTENT, satisfied.clone());
        let range = partial.content_range().unwrap();
        assert_eq!(range.byte_range(), Some((0, 3)));
        assert_eq!(range.complete_length(), Some(12));
        assert_eq!(ResponseExt::content_range(&partial), Some(range));

        let ok = make_resp(StatusCode::OK, satisfied.clone());
        assert_eq!(ok.content_range(), None);

        let mut multipart = satisfied;
        multipart.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("multipart/byteranges; boundary=abc"),
        );
        assert_eq!(
            make_resp(StatusCode::PARTIAL_CONTENT, multipart).content_range(),
            None
        );

        let mut unsatisfied = HeaderMap::new();
        unsatisfied.insert(CONTENT_RANGE, HeaderValue::from_static("bytes */12"));
        let rns = make_resp(StatusCode::RANGE_NOT_SATISFIABLE, unsatisfied);
        let rns_range = rns.content_range().unwrap();
        assert!(rns_range.is_unsatisfied());
        assert_eq!(rns_range.complete_length(), Some(12));
        assert_eq!(ResponseExt::content_range(&rns), Some(rns_range));
    }

    #[test]
    fn debug_formats_wasi_builders_and_stream_futures_without_leaking_headers() {
        use crate::traits::{ByteStreamExt, HttpClient, SseStreamExt};

        let client = WasiClient::new();
        let builder = client.get("https://example.com/resource").unwrap().header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wasi-secret"),
        );
        let builder_dbg = format!("{builder:?}");
        assert!(builder_dbg.contains("WasiRequestBuilder"), "{builder_dbg}");
        assert!(!builder_dbg.contains("wasi-secret"), "{builder_dbg}");

        let owned = HttpClient::get(&client, "https://example.com/owned").unwrap();
        let owned_dbg = format!("{owned:?}");
        assert!(owned_dbg.contains("OwnedWasiRequestBuilder"), "{owned_dbg}");

        let mut body_stream = WasiBodyStream {
            stream: None,
            incoming_body: None,
            buffered: std::collections::VecDeque::new(),
            done: true,
            observation: None,
        };
        let body_next = ByteStreamExt::next(&mut body_stream);
        assert!(format!("{body_next:?}").contains("WasiBodyNext"));
        drop(body_next);

        let mut sse_stream = WasiSseStream {
            body: body_stream,
            buf: BytesMut::new(),
            decoder: SseDecoder::new(),
            done: true,
            observation: None,
        };
        let sse_next = SseStreamExt::next(&mut sse_stream);
        assert!(format!("{sse_next:?}").contains("WasiSseNext"));

        // Client builder, client, and response Debug impls must not leak credentials or cookies.
        let secret_builder = WasiClient::builder().default_header(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer default-secret"),
        );
        let secret_builder_dbg = format!("{secret_builder:?}");
        assert!(secret_builder_dbg.contains("WasiClientBuilder"));
        assert!(!secret_builder_dbg.contains("default-secret"));

        let secret_client = secret_builder.build().unwrap();
        let secret_client_dbg = format!("{secret_client:?}");
        assert!(secret_client_dbg.contains("WasiClient"));
        assert!(!secret_client_dbg.contains("default-secret"));

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(SET_COOKIE, HeaderValue::from_static("sid=top-secret"));
        let resp = WasiResponse {
            status: StatusCode::OK,
            headers: resp_headers,
            body: WasiBody::Consumed,
            url: "https://example.com/".parse().unwrap(),
            observation: None,
        };
        let resp_dbg = format!("{resp:?}");
        assert!(resp_dbg.contains("WasiResponse"));
        assert!(!resp_dbg.contains("top-secret"));
    }

    fn make_buffered_response(
        status: StatusCode,
        headers: HeaderMap,
        chunks: Vec<Bytes>,
    ) -> WasiResponse {
        WasiResponse {
            status,
            headers,
            body: WasiBody::Buffered(chunks),
            url: "https://example.com/dir/resource".parse().unwrap(),
            observation: None,
        }
    }

    fn runtime_value(bytes: &[u8]) -> String {
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[test]
    fn request_builder_basic_auth_enforces_rfc7617_and_marks_sensitive() {
        let client = WasiClient::new();

        // RFC 7617 §2 ASCII vector ("Aladdin" / "open sesame") and sensitivity flag.
        let aladdin_pass = runtime_value(b"open sesame");
        let aladdin = client
            .get("https://example.com")
            .unwrap()
            .basic_auth("Aladdin", Some(&aladdin_pass));
        let header = aladdin.headers.get(http::header::AUTHORIZATION).unwrap();
        assert_eq!(
            header.to_str().unwrap(),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert!(header.is_sensitive());

        // RFC 7617 §2.1 UTF-8 vector ("test" / "123£").
        let utf8_pass = runtime_value(b"123\xC2\xA3");
        let utf8 = client
            .get("https://example.com")
            .unwrap()
            .basic_auth("test", Some(&utf8_pass));
        assert_eq!(
            utf8.headers
                .get(http::header::AUTHORIZATION)
                .unwrap()
                .to_str()
                .unwrap(),
            "Basic dGVzdDoxMjPCow=="
        );

        // Colon in password is allowed, colon in username is rejected without echoing credentials.
        let colon_secret = runtime_value(b"a:b:c");
        let colon_pw = client
            .get("https://example.com")
            .unwrap()
            .basic_auth("alice", Some(&colon_secret));
        assert!(colon_pw.builder_error.is_none());

        let redacted_secret = runtime_value(b"redacted-fixture");
        let colon_user_err = client
            .get("https://example.com")
            .unwrap()
            .basic_auth("bad:user", Some(&redacted_secret))
            .send()
            .unwrap_err();
        assert!(matches!(colon_user_err, AioductError::InvalidHeader(_)));
        assert!(!colon_user_err.to_string().contains("bad:user"));
        assert!(!colon_user_err.to_string().contains(&redacted_secret));

        // Every RFC 5234 CTL byte (0x00..=0x1F and 0x7F) is rejected in both username and password.
        let valid_secret = runtime_value(b"valid");
        for ctl in (0x00u8..=0x1Fu8).chain(std::iter::once(0x7Fu8)) {
            let bad = String::from_utf8(vec![b'x', ctl, b'y']).unwrap();
            let user_err = client
                .get("https://example.com")
                .unwrap()
                .basic_auth(&bad, Some(&valid_secret))
                .send()
                .unwrap_err();
            assert!(
                matches!(user_err, AioductError::InvalidHeader(_)),
                "expected CTL 0x{ctl:02x} in username to fail"
            );
            let pass_err = client
                .get("https://example.com")
                .unwrap()
                .basic_auth("alice", Some(&bad))
                .send()
                .unwrap_err();
            assert!(
                matches!(pass_err, AioductError::InvalidHeader(_)),
                "expected CTL 0x{ctl:02x} in password to fail"
            );
            assert!(!pass_err.to_string().contains(&bad));
        }
    }

    #[test]
    fn request_builder_bearer_auth_marks_sensitive_and_rejects_invalid_tokens() {
        let client = WasiClient::new();
        let token = runtime_value(b"tok_abc.123");
        let req = client
            .get("https://example.com")
            .unwrap()
            .bearer_auth(&token);
        let auth = req.headers.get(http::header::AUTHORIZATION).unwrap();
        assert_eq!(auth.to_str().unwrap(), format!("Bearer {token}"));
        assert!(auth.is_sensitive());

        for bad in [
            "",
            " leading",
            "trailing ",
            "has\ttab",
            "has\r\ncrlf",
            "has\x00nul",
            "has\x7fdel",
        ] {
            let err = client
                .get("https://example.com")
                .unwrap()
                .bearer_auth(bad)
                .send()
                .unwrap_err();
            assert!(
                matches!(err, AioductError::InvalidHeader(_)),
                "expected invalid bearer token {bad:?} to fail"
            );
            if !bad.is_empty() {
                assert!(!err.to_string().contains(bad));
            }
        }
    }

    #[test]
    fn prepare_wasi_request_validates_and_normalizes_uris() {
        let empty = HeaderMap::new();

        // Case-insensitive scheme, host lowercasing, and leading-zero port normalization.
        let uri: Uri = "HTTP://EXAMPLE.COM:0080/a/b?x=1".parse().unwrap();
        let prep = prepare_wasi_request(&Method::GET, &uri, &empty, &empty, None).unwrap();
        assert_eq!(prep.scheme, WasiScheme::Http);
        assert_eq!(prep.authority, "example.com:80");
        assert_eq!(prep.path_and_query, "/a/b?x=1");

        let https_uri: Uri = "HtTpS://[2001:DB8::1]:8443".parse().unwrap();
        let prep_https =
            prepare_wasi_request(&Method::GET, &https_uri, &empty, &empty, None).unwrap();
        assert_eq!(prep_https.scheme, WasiScheme::Https);
        assert_eq!(prep_https.authority, "[2001:db8::1]:8443");
        assert_eq!(prep_https.path_and_query, "/");

        // OPTIONS * preserves asterisk-form request target (RFC 9112 §3.2.4).
        let options_uri: Uri = "https://example.com".parse().unwrap();
        let prep_opt =
            prepare_wasi_request(&Method::OPTIONS, &options_uri, &empty, &empty, None).unwrap();
        assert_eq!(prep_opt.path_and_query, "/");

        // Missing scheme, non-http(s) scheme, missing host, userinfo, and invalid ports fail.
        let secret_marker = runtime_value(b"userinfo-marker");
        let userinfo_uri = format!("https://user:{secret_marker}@example.com/path");
        for bad in [
            "/relative/path",
            "ftp://example.com/file",
            "ws://example.com/socket",
            "http:no-authority",
            userinfo_uri.as_str(),
            "https://@example.com/path",
            "http://example.com:99999/path",
            "http://example.com:/path",
        ] {
            let bad_uri: Uri = bad.parse().unwrap();
            let err =
                prepare_wasi_request(&Method::GET, &bad_uri, &empty, &empty, None).unwrap_err();
            assert!(
                matches!(err, AioductError::InvalidUrl(_)),
                "expected InvalidUrl for `{bad}`, got {err:?}"
            );
            assert!(
                !err.to_string().contains(&secret_marker),
                "error leaked userinfo secret: {err}"
            );
        }
    }

    #[test]
    fn map_wasi_method_covers_all_standard_and_custom_methods() {
        assert!(matches!(
            map_wasi_method(&Method::GET),
            wasi::http::types::Method::Get
        ));
        assert!(matches!(
            map_wasi_method(&Method::HEAD),
            wasi::http::types::Method::Head
        ));
        assert!(matches!(
            map_wasi_method(&Method::POST),
            wasi::http::types::Method::Post
        ));
        assert!(matches!(
            map_wasi_method(&Method::PUT),
            wasi::http::types::Method::Put
        ));
        assert!(matches!(
            map_wasi_method(&Method::DELETE),
            wasi::http::types::Method::Delete
        ));
        assert!(matches!(
            map_wasi_method(&Method::CONNECT),
            wasi::http::types::Method::Connect
        ));
        assert!(matches!(
            map_wasi_method(&Method::OPTIONS),
            wasi::http::types::Method::Options
        ));
        assert!(matches!(
            map_wasi_method(&Method::TRACE),
            wasi::http::types::Method::Trace
        ));
        assert!(matches!(
            map_wasi_method(&Method::PATCH),
            wasi::http::types::Method::Patch
        ));
        let custom = Method::from_bytes(b"PROPFIND").unwrap();
        assert!(matches!(
            map_wasi_method(&custom),
            wasi::http::types::Method::Other(ref s) if s == "PROPFIND"
        ));
    }

    #[test]
    fn prepare_wasi_request_validates_headers_and_content_length() {
        let uri: Uri = "https://example.com/upload".parse().unwrap();
        let mut defaults = HeaderMap::new();
        defaults.insert(http::header::USER_AGENT, HeaderValue::from_static("ua/1"));
        defaults.insert("x-obs", HeaderValue::from_bytes(b"caf\xe9").unwrap());

        let mut req_headers = HeaderMap::new();
        req_headers.insert(TE, HeaderValue::from_static("trailers"));
        req_headers.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        req_headers.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("05"));

        let prep =
            prepare_wasi_request(&Method::POST, &uri, &defaults, &req_headers, Some(b"hello"))
                .unwrap();
        assert_eq!(prep.headers.get(http::header::USER_AGENT).unwrap(), "ua/1");
        assert_eq!(prep.headers.get("x-obs").unwrap().as_bytes(), b"caf\xe9");
        assert_eq!(prep.headers.get(http::header::CONTENT_LENGTH).unwrap(), "5");
        assert_eq!(
            prep.headers
                .get_all(http::header::CONTENT_LENGTH)
                .iter()
                .count(),
            1
        );

        // Forbidden WASI/hop-by-hop headers are rejected.
        for forbidden in WASI_FORBIDDEN_REQUEST_HEADERS {
            let mut h = HeaderMap::new();
            h.insert(
                HeaderName::from_static(forbidden),
                HeaderValue::from_static("val"),
            );
            let err =
                prepare_wasi_request(&Method::GET, &uri, &HeaderMap::new(), &h, None).unwrap_err();
            assert!(
                matches!(err, AioductError::InvalidHeader(_)),
                "expected forbidden header `{forbidden}` to fail"
            );
        }

        // Non-trailers TE is rejected.
        let mut bad_te = HeaderMap::new();
        bad_te.insert(TE, HeaderValue::from_static("gzip"));
        assert!(matches!(
            prepare_wasi_request(&Method::GET, &uri, &HeaderMap::new(), &bad_te, None).unwrap_err(),
            AioductError::InvalidHeader(_)
        ));

        // Leading/trailing OWS in request header value is rejected.
        for padded in [" leading", "\tleading", "trailing ", "trailing\t"] {
            let mut h = HeaderMap::new();
            h.insert("x-pad", HeaderValue::from_str(padded).unwrap());
            assert!(matches!(
                prepare_wasi_request(&Method::GET, &uri, &HeaderMap::new(), &h, None).unwrap_err(),
                AioductError::InvalidHeader(_)
            ));
        }

        // Mismatched or conflicting Content-Length is rejected.
        let mut wrong_cl = HeaderMap::new();
        wrong_cl.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        assert!(matches!(
            prepare_wasi_request(
                &Method::POST,
                &uri,
                &HeaderMap::new(),
                &wrong_cl,
                Some(b"hi")
            )
            .unwrap_err(),
            AioductError::InvalidHeader(_)
        ));

        let mut conflict_cl = HeaderMap::new();
        conflict_cl.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("2"));
        conflict_cl.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("3"));
        assert!(matches!(
            prepare_wasi_request(
                &Method::POST,
                &uri,
                &HeaderMap::new(),
                &conflict_cl,
                Some(b"hi")
            )
            .unwrap_err(),
            AioductError::InvalidHeader(_)
        ));
    }

    #[test]
    fn body_write_chunks_respects_wasi_4096_byte_limit() {
        assert_eq!(body_write_chunks(b"").count(), 0);
        let exact = vec![0xAB; 4096];
        let exact_chunks: Vec<_> = body_write_chunks(&exact).collect();
        assert_eq!(exact_chunks.len(), 1);
        assert_eq!(exact_chunks[0].len(), 4096);

        let large: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        let chunks: Vec<_> = body_write_chunks(&large).collect();
        assert_eq!(
            chunks.iter().map(|c| c.len()).collect::<Vec<_>>(),
            vec![4096, 4096, 1808]
        );
        let reassembled: Vec<u8> = chunks.into_iter().flatten().copied().collect();
        assert_eq!(reassembled, large);
    }

    #[test]
    fn map_wasi_http_error_preserves_structured_error_classes() {
        use wasi::http::types::{ErrorCode, TlsAlertReceivedPayload};

        assert!(matches!(
            map_wasi_http_error(ErrorCode::ConnectionTimeout),
            AioductError::ConnectTimeout
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::ConnectionReadTimeout),
            AioductError::ReadTimeout
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::ConnectionWriteTimeout),
            AioductError::WriteTimeout
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::HttpResponseTimeout),
            AioductError::Timeout
        ));
        let dns_timeout = map_wasi_http_error(ErrorCode::DnsTimeout);
        assert!(matches!(
            dns_timeout,
            AioductError::EndpointDiscovery {
                kind: EndpointDiscoveryErrorKind::Timeout,
                ..
            }
        ));
        assert!(dns_timeout.is_dns());
        assert!(dns_timeout.is_timeout());

        let dns_servfail =
            map_wasi_http_error(ErrorCode::DnsError(wasi::http::types::DnsErrorPayload {
                rcode: Some("SERVFAIL".to_owned()),
                info_code: Some(2),
            }));
        assert!(matches!(
            dns_servfail,
            AioductError::EndpointDiscovery {
                kind: EndpointDiscoveryErrorKind::ServFail,
                ..
            }
        ));
        assert!(dns_servfail.is_dns());

        let dns_nxdomain =
            map_wasi_http_error(ErrorCode::DnsError(wasi::http::types::DnsErrorPayload {
                rcode: Some("NXDOMAIN".to_owned()),
                info_code: None,
            }));
        assert!(matches!(
            dns_nxdomain,
            AioductError::EndpointDiscovery {
                kind: EndpointDiscoveryErrorKind::Permanent,
                ..
            }
        ));
        assert!(dns_nxdomain.is_dns());

        assert!(matches!(
            map_wasi_http_error(ErrorCode::DestinationNotFound),
            AioductError::Io(ref e) if e.kind() == std::io::ErrorKind::NotFound
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::DestinationIpProhibited),
            AioductError::Io(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::DestinationIpUnroutable),
            AioductError::Io(ref e) if e.kind() == std::io::ErrorKind::HostUnreachable
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::HttpRequestMethodInvalid),
            AioductError::InvalidMethod(_)
        ));
        let dest_unavail = map_wasi_http_error(ErrorCode::DestinationUnavailable);
        assert_eq!(
            dest_unavail.wasi(),
            Some(&WasiError::DestinationUnavailable)
        );
        assert!(dest_unavail.is_connect());

        let resp_size_unknown = map_wasi_http_error(ErrorCode::HttpResponseBodySize(None));
        assert_eq!(
            resp_size_unknown.wasi(),
            Some(&WasiError::ResponseBodySizeExceeded)
        );
        assert!(resp_size_unknown.is_download_too_large());

        assert_eq!(
            map_wasi_http_error(ErrorCode::ConnectionLimitReached).wasi(),
            Some(&WasiError::ConnectionLimitReached)
        );
        assert_eq!(
            map_wasi_http_error(ErrorCode::HttpRequestDenied).wasi(),
            Some(&WasiError::RequestDenied)
        );
        assert_eq!(
            map_wasi_http_error(ErrorCode::HttpRequestLengthRequired).wasi(),
            Some(&WasiError::RequestLengthRequired)
        );
        assert_eq!(
            map_wasi_http_error(ErrorCode::HttpRequestBodySize(Some(64))).wasi(),
            Some(&WasiError::RequestBodySizeExceeded {
                limit_bytes: Some(64),
            })
        );
        assert_eq!(
            map_wasi_http_error(ErrorCode::LoopDetected).wasi(),
            Some(&WasiError::LoopDetected)
        );
        assert_eq!(
            map_wasi_http_error(ErrorCode::ConfigurationError).wasi(),
            Some(&WasiError::ConfigurationError)
        );
        assert_eq!(
            map_wasi_http_error(ErrorCode::InternalError(Some("boom".to_owned()))).wasi(),
            Some(&WasiError::InternalError {
                message: Some("boom".to_owned()),
            })
        );
        assert!(matches!(
            map_wasi_http_error(ErrorCode::ConnectionRefused),
            AioductError::Io(ref e) if e.kind() == std::io::ErrorKind::ConnectionRefused
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::ConnectionTerminated),
            AioductError::Io(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset
        ));
        let incomplete = map_wasi_http_error(ErrorCode::HttpResponseIncomplete);
        assert!(matches!(
            incomplete,
            AioductError::HttpProtocol(crate::HttpProtocolError::IncompleteMessage { .. })
        ));
        assert!(incomplete.is_http_protocol());
        assert!(incomplete.is_closed());
        assert!(!incomplete.is_connect());
        assert!(matches!(
            map_wasi_http_error(ErrorCode::TlsCertificateError),
            AioductError::Tls(crate::tls::TlsError::Certificate { .. })
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::TlsAlertReceived(TlsAlertReceivedPayload {
                alert_id: Some(42),
                alert_message: None,
            })),
            AioductError::Tls(crate::tls::TlsError::PeerAlert {
                alert_id: Some(42),
                ..
            })
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::TlsProtocolError),
            AioductError::Tls(crate::tls::TlsError::Handshake { .. })
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::HttpRequestUriInvalid),
            AioductError::InvalidUrl(_)
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::HttpResponseBodySize(Some(1024))),
            AioductError::DownloadTooLarge {
                limit_bytes: 1024,
                actual_bytes: None
            }
        ));
        let header_too_large =
            map_wasi_http_error(ErrorCode::HttpResponseHeaderSectionSize(Some(8192)));
        assert!(matches!(
            header_too_large,
            AioductError::HttpProtocol(crate::HttpProtocolError::HeaderTooLarge {
                version: None,
                ..
            })
        ));
        assert!(header_too_large.is_http_protocol());
        assert!(matches!(
            map_wasi_http_error(ErrorCode::HttpProtocolError),
            AioductError::HttpProtocol(crate::HttpProtocolError::Protocol { version: None, .. })
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::HttpUpgradeFailed),
            AioductError::HttpProtocol(crate::HttpProtocolError::UpgradeUnavailable { .. })
        ));
        assert!(matches!(
            map_wasi_http_error(ErrorCode::HttpResponseTransferCoding(Some(
                "chunked".to_owned()
            ))),
            AioductError::HttpProtocol(crate::HttpProtocolError::Protocol { version: None, .. })
        ));
    }

    #[test]
    fn ingest_wasi_response_headers_and_content_length_match_rfc9112() {
        // Malformed header names or values fail explicitly instead of being silently dropped.
        assert!(matches!(
            ingest_wasi_response_headers(
                &Method::GET,
                StatusCode::OK,
                vec![("bad header".to_owned(), b"val".to_vec())],
            )
            .unwrap_err(),
            AioductError::InvalidHeader(_)
        ));
        assert!(matches!(
            ingest_wasi_response_headers(
                &Method::GET,
                StatusCode::OK,
                vec![("x-bad".to_owned(), b"line1\r\nline2".to_vec())],
            )
            .unwrap_err(),
            AioductError::InvalidHeader(_)
        ));

        // Identical duplicate Content-Length is normalized; HEAD and 304 preserve valid Content-Length.
        let head_headers = ingest_wasi_response_headers(
            &Method::HEAD,
            StatusCode::OK,
            vec![
                ("content-length".to_owned(), b" 42 , 042 ".to_vec()),
                ("content-length".to_owned(), b"42".to_vec()),
            ],
        )
        .unwrap();
        let head_resp = make_buffered_response(StatusCode::OK, head_headers, vec![]);
        assert_eq!(head_resp.content_length(), Some(42));

        // 204 and 1xx responses reject Content-Length; 205 rejects non-zero Content-Length.
        for status in [StatusCode::CONTINUE, StatusCode::NO_CONTENT] {
            assert!(matches!(
                ingest_wasi_response_headers(
                    &Method::GET,
                    status,
                    vec![("content-length".to_owned(), b"0".to_vec())],
                )
                .unwrap_err(),
                AioductError::InvalidHeader(_)
            ));
        }
        assert!(matches!(
            ingest_wasi_response_headers(
                &Method::GET,
                StatusCode::RESET_CONTENT,
                vec![("content-length".to_owned(), b"1".to_vec())],
            )
            .unwrap_err(),
            AioductError::InvalidHeader(_)
        ));

        // CONNECT 2xx ignores and strips both Content-Length and Transfer-Encoding.
        let connect_headers = ingest_wasi_response_headers(
            &Method::CONNECT,
            StatusCode::OK,
            vec![
                ("content-length".to_owned(), b"invalid".to_vec()),
                ("transfer-encoding".to_owned(), b"chunked".to_vec()),
            ],
        )
        .unwrap();
        assert!(!connect_headers.contains_key(http::header::CONTENT_LENGTH));
        assert!(!connect_headers.contains_key(http::header::TRANSFER_ENCODING));

        // Conflicting Content-Length fails ingestion.
        assert!(matches!(
            ingest_wasi_response_headers(
                &Method::GET,
                StatusCode::OK,
                vec![
                    ("content-length".to_owned(), b"10".to_vec()),
                    ("content-length".to_owned(), b"11".to_vec()),
                ],
            )
            .unwrap_err(),
            AioductError::InvalidHeader(_)
        ));

        // Transfer-Encoding overrides Content-Length in WasiResponse::content_length().
        let mut te_cl = HeaderMap::new();
        te_cl.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        te_cl.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("42"));
        assert_eq!(
            make_buffered_response(StatusCode::OK, te_cl, vec![]).content_length(),
            None
        );
    }

    #[cfg(feature = "charset")]
    #[test]
    fn wasi_response_text_with_charset_matches_rfc9110_media_type_rules() {
        // Latin-1 byte 0xE9 decodes to 'é' under iso-8859-1.
        let latin1_cafe = Bytes::from_static(&[0x63, 0x61, 0x66, 0xE9]);

        for ct in [
            "text/plain; charset=iso-8859-1",
            "text/plain; charset=\"iso-8859-1\"",
            "Text/Plain;\tCHARSET=\"ISO-8859-1\"",
            " \ttext/plain \t;\t charset=\"iso\\-8859\\-1\" \t ",
            "text/plain; ; a=\"x;charset=utf-8\"; charset=\"iso-8859-1\";",
        ] {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
            let resp = make_buffered_response(StatusCode::OK, h, vec![latin1_cafe.clone()]);
            assert_eq!(
                resp.text().unwrap(),
                "caf\u{e9}",
                "failed to honor charset from `{ct}`"
            );
        }

        // Unknown charset, malformed parameters, and duplicate Content-Type fall back to default_encoding.
        for bad_ct in [
            "text/plain; charset=made-up-encoding",
            "text / plain; charset=utf-8",
            "text/plain; charset = utf-8",
            "text/plain; charset=\"unterminated",
            "text/plain; foo",
        ] {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_TYPE, HeaderValue::from_str(bad_ct).unwrap());
            let resp = make_buffered_response(StatusCode::OK, h, vec![latin1_cafe.clone()]);
            assert_eq!(
                resp.text_with_charset("iso-8859-1").unwrap(),
                "caf\u{e9}",
                "failed default_encoding fallback for `{bad_ct}`"
            );
        }

        let mut dup_ct = HeaderMap::new();
        dup_ct.append(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        dup_ct.append(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        let resp = make_buffered_response(StatusCode::OK, dup_ct, vec![latin1_cafe.clone()]);
        assert_eq!(resp.text_with_charset("iso-8859-1").unwrap(), "caf\u{e9}");

        // BOM sniffing and lossy UTF-8 decoding match encoding_rs::UTF_8.
        for raw in [
            b"\xEF\xBB\xBFhello".as_slice(),
            b"\xFF\xFEh\x00i\x00",
            b"\xFE\xFF\x00h\x00i",
            b"\xF0\x90\x80bad",
        ] {
            let expected = encoding_rs::UTF_8.decode(raw).0.into_owned();
            let resp = make_buffered_response(
                StatusCode::OK,
                HeaderMap::new(),
                vec![Bytes::copy_from_slice(raw)],
            );
            assert_eq!(resp.text().unwrap(), expected);
        }
    }

    #[cfg(feature = "json")]
    #[test]
    fn wasi_response_problem_details_and_json_preserve_rfc9457_semantics() {
        let body = Bytes::from_static(
            br#"{"type":"https://example.com/err","title":"Conflict","status":409,"extra":1}"#,
        );

        // Valid application/problem+json (case-insensitive, valid quoted/escaped params).
        for ct in [
            "application/problem+json",
            "APPLICATION/PROBLEM+JSON; charset=\"utf\\-8\"",
            " \tapplication/problem+json ; ; lang=\"en;us\"",
        ] {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
            let pd = make_buffered_response(StatusCode::CONFLICT, h, vec![body.clone()])
                .problem_details()
                .unwrap()
                .unwrap();
            assert_eq!(pd.title.as_deref(), Some("Conflict"));
            assert_eq!(pd.status, Some(409));
        }

        // Wrong media type, malformed parameters, or duplicate Content-Type return None.
        for bad_ct in [
            "application/json",
            "application/problem+json; charset = utf-8",
            "application/problem+json, text/plain",
        ] {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_TYPE, HeaderValue::from_str(bad_ct).unwrap());
            assert!(
                make_buffered_response(StatusCode::BAD_REQUEST, h, vec![body.clone()])
                    .problem_details()
                    .is_none(),
                "expected None for `{bad_ct}`"
            );
        }

        let mut dup = HeaderMap::new();
        dup.append(
            CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        dup.append(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(
            make_buffered_response(StatusCode::BAD_REQUEST, dup, vec![body])
                .problem_details()
                .is_none()
        );

        // Non-object JSON body yields Some(Err(BodyDecode(Json { Data }))) without boxed source.
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        let err =
            make_buffered_response(StatusCode::BAD_REQUEST, h, vec![Bytes::from_static(b"[]")])
                .problem_details()
                .unwrap()
                .unwrap_err();
        assert!(matches!(
            err,
            AioductError::BodyDecode {
                kind: crate::error::BodyDecodeKind::Json {
                    category: crate::error::JsonErrorCategory::Data,
                    ..
                },
                ..
            }
        ));
        assert!(std::error::Error::source(&err).is_none());
    }

    #[test]
    fn wasi_response_links_cookies_error_for_status_ref_and_empty_chunk_skipping() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::LINK,
            HeaderValue::from_static("<https://example.com/next>; rel=\"next\""),
        );
        headers.insert(SET_COOKIE, HeaderValue::from_static("session=abc; Path=/"));

        let ok = make_buffered_response(
            StatusCode::OK,
            headers,
            vec![
                Bytes::new(),
                Bytes::from_static(b"part1"),
                Bytes::new(),
                Bytes::from_static(b"part2"),
            ],
        );
        assert!(ok.error_for_status_ref().is_ok());
        let links = ok.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].uri(), "https://example.com/next");
        let cookies = ok.cookies();
        assert_eq!(cookies.len(), 1);
        assert_eq!(cookies[0].name(), "session");
        assert_eq!(cookies[0].value(), "abc");

        // WasiBodyStream::next() must skip empty chunks rather than prematurely terminating.
        let mut stream = ok.into_bytes_stream();
        assert_eq!(
            stream.next().unwrap().unwrap(),
            Bytes::from_static(b"part1")
        );
        assert_eq!(
            stream.next().unwrap().unwrap(),
            Bytes::from_static(b"part2")
        );
        assert!(stream.next().is_none());

        let bad = make_buffered_response(StatusCode::NOT_FOUND, HeaderMap::new(), vec![]);
        assert!(matches!(
            bad.error_for_status_ref().unwrap_err(),
            AioductError::Status(StatusCode::NOT_FOUND)
        ));
    }

    #[test]
    fn wasi_error_value_semantics_display_and_no_source() {
        use std::error::Error as StdError;

        let variants = vec![
            WasiError::DestinationUnavailable,
            WasiError::ConnectionLimitReached,
            WasiError::RequestDenied,
            WasiError::RequestLengthRequired,
            WasiError::RequestBodySizeExceeded {
                limit_bytes: Some(128),
            },
            WasiError::RequestBodySizeExceeded { limit_bytes: None },
            WasiError::ResponseBodySizeExceeded,
            WasiError::LoopDetected,
            WasiError::ConfigurationError,
            WasiError::InternalError {
                message: Some("detail".to_owned()),
            },
            WasiError::InternalError { message: None },
            WasiError::RequestOptionUnsupported {
                option: WasiRequestOption::ConnectTimeout,
            },
            WasiError::RequestOptionUnsupported {
                option: WasiRequestOption::FirstByteTimeout,
            },
            WasiError::RequestOptionUnsupported {
                option: WasiRequestOption::BetweenBytesTimeout,
            },
            WasiError::ResourceHandle {
                operation: WasiResourceOperation::TakeOutgoingBody,
            },
            WasiError::ResourceHandle {
                operation: WasiResourceOperation::OpenBodyWriteStream,
            },
            WasiError::ResourceHandle {
                operation: WasiResourceOperation::TakeFutureResponse,
            },
            WasiError::ResourceHandle {
                operation: WasiResourceOperation::ConsumeIncomingBody,
            },
            WasiError::ResourceHandle {
                operation: WasiResourceOperation::OpenBodyReadStream,
            },
        ];

        for (i, err) in variants.iter().enumerate() {
            assert_eq!(err.clone(), *err);
            assert!(!err.to_string().is_empty());
            assert!(err.source().is_none());
            for (j, other) in variants.iter().enumerate() {
                assert_eq!(i == j, err == other);
            }
            let wrapped = AioductError::from(err.clone());
            assert_eq!(wrapped.wasi(), Some(err));
            assert!(wrapped.source().is_none());
        }
    }

    #[test]
    fn wasi_client_builder_caches_observer_timing_precision_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        use crate::observer::{
            Interest, NoopConnectionObservation, RequestFinish, RequestInfo, RequestObservation,
            RequestStart, TimingPrecision,
        };

        #[derive(Clone)]
        struct CountingPrecisionObserver {
            precision: TimingPrecision,
            calls: Arc<AtomicUsize>,
            seen: Arc<Mutex<Vec<TimingPrecision>>>,
        }

        impl Observer for CountingPrecisionObserver {
            type Context = ();
            type Observation = Self;
            type ConnectionObservation = NoopConnectionObservation;

            fn timing_precision(&self) -> TimingPrecision {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.precision
            }

            fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
                (
                    Interest::REQUEST_START | Interest::REQUEST_FINISH,
                    self.clone(),
                )
            }

            fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
                (Interest::EMPTY, NoopConnectionObservation)
            }
        }

        impl RequestObservation for CountingPrecisionObserver {
            fn on_request_start(&self, event: &RequestStart<'_>) {
                self.seen.lock().unwrap().push(event.at.precision());
            }

            fn on_request_finish(&self, event: &RequestFinish<'_>) {
                self.seen.lock().unwrap().push(event.at.precision());
            }
        }

        for precision in [TimingPrecision::Coarse, TimingPrecision::Precise] {
            let calls = Arc::new(AtomicUsize::new(0));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let client = WasiClient::builder()
                .observer(CountingPrecisionObserver {
                    precision,
                    calls: Arc::clone(&calls),
                    seen: Arc::clone(&seen),
                })
                .build()
                .expect("build WasiClient");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(client.timing_precision, precision);

            let cloned = client.clone();
            assert_eq!(cloned.timing_precision, precision);
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            // A request rejected by `prepare_wasi_request` (forbidden hop-by-hop
            // header) exercises `WasiRequestBuilder::send` -> `HostRequestObservation`
            // end-to-end without invoking host WASI HTTP ABI imports.
            let err = cloned
                .get("https://example.com/")
                .expect("valid uri")
                .header(http::header::CONNECTION, HeaderValue::from_static("close"))
                .send()
                .unwrap_err();
            assert!(matches!(err, AioductError::InvalidHeader(_)));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(*seen.lock().unwrap(), vec![precision, precision]);
        }
    }
}
