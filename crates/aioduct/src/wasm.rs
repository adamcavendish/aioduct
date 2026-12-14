use std::time::Duration;
use std::{
    future::Future,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use wasm_bindgen::{JsCast, JsValue, closure::Closure, prelude::wasm_bindgen};
use wasm_bindgen_futures::JsFuture;

use crate::client_side_load_balancing::ClientSideLoadBalancingConfig;
use crate::content_range::ContentRange;
use crate::error::{AioductError, BuilderError};
use crate::observer::{HostRequestObservation, NoopObserver, Observer};
use crate::sse::{SseDecoder, SseEvent};

#[wasm_bindgen]
extern "C" {
    type GlobalScope;

    #[wasm_bindgen(method, structural, catch, js_name = fetch)]
    fn fetch_with_request(
        this: &GlobalScope,
        request: &web_sys::Request,
    ) -> Result<js_sys::Promise, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = setTimeout)]
    fn set_timeout(
        this: &GlobalScope,
        callback: &js_sys::Function,
        milliseconds: i32,
    ) -> Result<i32, JsValue>;

    #[wasm_bindgen(method, structural, catch, js_name = clearTimeout)]
    fn clear_timeout(this: &GlobalScope, handle: i32) -> Result<(), JsValue>;
}

fn js_error_message(value: &JsValue) -> String {
    if let Some(message) = value.as_string() {
        return message;
    }

    if let Ok(message) = js_sys::Reflect::get(value, &JsValue::from_str("message"))
        && let Some(message) = message.as_string()
    {
        return message;
    }

    js_sys::JSON::stringify(value)
        .map(String::from)
        .unwrap_or_else(|_| format!("{value:?}"))
}

struct TimeoutRegistration<'a> {
    global: &'a GlobalScope,
    handle: i32,
    _callback: Closure<dyn FnMut()>,
    active: bool,
}

impl TimeoutRegistration<'_> {
    fn clear(mut self) -> Result<(), JsValue> {
        let result = self.global.clear_timeout(self.handle);
        self.active = false;
        result
    }
}

impl Drop for TimeoutRegistration<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.global.clear_timeout(self.handle);
        }
    }
}

/// An HTTP client using the host-managed Fetch API.
///
/// This client is only available on `wasm32` targets with the `wasm` feature.
/// It delegates networking to the Fetch API supplied by a compatible browser
/// or worker runtime.
pub struct WasmClient<O = NoopObserver> {
    default_headers: HeaderMap,
    timeout: Option<Duration>,
    observer: Rc<O>,
}

impl WasmClient<NoopObserver> {
    /// Create a new WASM client with default settings.
    #[allow(clippy::expect_used)]
    pub fn new() -> Self {
        Self::builder().build().expect("default build")
    }

    /// Create a new builder for configuring the WASM client.
    pub fn builder() -> WasmClientBuilder<NoopObserver> {
        WasmClientBuilder {
            default_headers: HeaderMap::new(),
            timeout: None,
            builder_error: None,
            observer: NoopObserver,
        }
    }
}

impl<O: Observer> WasmClient<O> {
    /// Start a GET request.
    pub fn get(&self, uri: &str) -> Result<WasmRequestBuilder<'_, O>, AioductError> {
        let uri: Uri = uri
            .parse()
            .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
        Ok(WasmRequestBuilder::new(self, Method::GET, uri))
    }

    /// Start a HEAD request.
    pub fn head(&self, uri: &str) -> Result<WasmRequestBuilder<'_, O>, AioductError> {
        let uri: Uri = uri
            .parse()
            .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
        Ok(WasmRequestBuilder::new(self, Method::HEAD, uri))
    }

    /// Start a POST request.
    pub fn post(&self, uri: &str) -> Result<WasmRequestBuilder<'_, O>, AioductError> {
        let uri: Uri = uri
            .parse()
            .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
        Ok(WasmRequestBuilder::new(self, Method::POST, uri))
    }

    /// Start a PUT request.
    pub fn put(&self, uri: &str) -> Result<WasmRequestBuilder<'_, O>, AioductError> {
        let uri: Uri = uri
            .parse()
            .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
        Ok(WasmRequestBuilder::new(self, Method::PUT, uri))
    }

    /// Start a PATCH request.
    pub fn patch(&self, uri: &str) -> Result<WasmRequestBuilder<'_, O>, AioductError> {
        let uri: Uri = uri
            .parse()
            .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
        Ok(WasmRequestBuilder::new(self, Method::PATCH, uri))
    }

    /// Start a DELETE request.
    pub fn delete(&self, uri: &str) -> Result<WasmRequestBuilder<'_, O>, AioductError> {
        let uri: Uri = uri
            .parse()
            .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
        Ok(WasmRequestBuilder::new(self, Method::DELETE, uri))
    }

    /// Start a request with a custom method.
    pub fn request(
        &self,
        method: Method,
        uri: &str,
    ) -> Result<WasmRequestBuilder<'_, O>, AioductError> {
        let uri: Uri = uri
            .parse()
            .map_err(|e| AioductError::InvalidUrl(format!("{e}")))?;
        Ok(WasmRequestBuilder::new(self, method, uri))
    }
}

impl Default for WasmClient<NoopObserver> {
    fn default() -> Self {
        Self::new()
    }
}

impl<O> std::fmt::Debug for WasmClient<O> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmClient")
            .field("default_headers", &self.default_headers)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl<O> Clone for WasmClient<O> {
    fn clone(&self) -> Self {
        Self {
            default_headers: self.default_headers.clone(),
            timeout: self.timeout,
            observer: self.observer.clone(),
        }
    }
}

/// Builder for configuring a [`WasmClient`].
#[must_use = "call .build() to create the client"]
pub struct WasmClientBuilder<O = NoopObserver> {
    default_headers: HeaderMap,
    timeout: Option<Duration>,
    builder_error: Option<BuilderError>,
    observer: O,
}

impl<O> WasmClientBuilder<O> {
    /// Configure client-side load balancing.
    ///
    /// The Fetch host owns DNS and connections,
    /// so `build()` returns [`AioductError::Unsupported`].
    #[must_use = "call .build() to check whether the host supports client-side load balancing"]
    pub fn client_side_load_balancing(mut self, _config: ClientSideLoadBalancingConfig) -> Self {
        BuilderError::set_once(
            &mut self.builder_error,
            BuilderError::Unsupported(
                "client-side load balancing is unavailable with host-managed Fetch".into(),
            ),
        );
        self
    }

    /// Configure the backend-neutral request observer.
    pub fn observer<O2>(self, observer: O2) -> WasmClientBuilder<O2> {
        WasmClientBuilder {
            default_headers: self.default_headers,
            timeout: self.timeout,
            builder_error: self.builder_error,
            observer,
        }
    }

    /// Set default headers for all requests.
    pub fn default_headers(mut self, headers: HeaderMap) -> Self {
        self.default_headers.extend(headers);
        self
    }

    /// Set a default User-Agent header.
    pub fn user_agent(mut self, value: impl AsRef<str>) -> Self {
        match HeaderValue::from_str(value.as_ref()) {
            Ok(val) => {
                self.default_headers.insert(http::header::USER_AGENT, val);
            }
            Err(e) => BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_header(format!("invalid user-agent header value: {e}")),
            ),
        }
        self
    }

    /// Set a default request timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Build the WASM client.
    pub fn build(mut self) -> Result<WasmClient<O>, crate::error::AioductError>
    where
        O: Observer,
    {
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error());
        }
        let mut default_headers = self.default_headers;
        if !default_headers.contains_key(http::header::USER_AGENT) {
            let ua = concat!("aioduct/", env!("CARGO_PKG_VERSION"));
            if let Ok(val) = HeaderValue::from_str(ua) {
                default_headers.insert(http::header::USER_AGENT, val);
            }
        }
        Ok(WasmClient {
            default_headers,
            timeout: self.timeout,
            observer: Rc::new(self.observer),
        })
    }
}

/// A request builder for the WASM client.
#[must_use = "call .send() to send the request"]
pub struct WasmRequestBuilder<'a, O = NoopObserver>
where
    O: Observer,
{
    client: WasmClientRef<'a, O>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Option<Bytes>,
    timeout: Option<Duration>,
    builder_error: Option<BuilderError>,
    observation_context: Option<O::Context>,
    observation_disabled: bool,
}

enum WasmClientRef<'a, O> {
    Borrowed(&'a WasmClient<O>),
    Owned(WasmClient<O>),
}

impl<O> std::ops::Deref for WasmClientRef<'_, O> {
    type Target = WasmClient<O>;
    fn deref(&self) -> &WasmClient<O> {
        match self {
            WasmClientRef::Borrowed(r) => r,
            WasmClientRef::Owned(o) => o,
        }
    }
}

impl<'a, O: Observer> WasmRequestBuilder<'a, O> {
    fn new(client: &'a WasmClient<O>, method: Method, uri: Uri) -> Self {
        Self {
            client: WasmClientRef::Borrowed(client),
            method,
            uri,
            headers: HeaderMap::new(),
            body: None,
            timeout: None,
            builder_error: None,
            observation_context: None,
            observation_disabled: false,
        }
    }

    pub(crate) fn new_owned(
        client: WasmClient<O>,
        method: Method,
        uri: Uri,
    ) -> WasmRequestBuilder<'static, O> {
        WasmRequestBuilder {
            client: WasmClientRef::Owned(client),
            method,
            uri,
            headers: HeaderMap::new(),
            body: None,
            timeout: None,
            builder_error: None,
            observation_context: None,
            observation_disabled: false,
        }
    }

    /// Skip request observation before `Observer::begin`.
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

    /// Set multiple request headers.
    pub fn headers(mut self, headers: HeaderMap) -> Self {
        self.headers.extend(headers);
        self
    }

    /// Set the request body.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Set a Bearer auth token.
    pub fn bearer_auth(mut self, token: &str) -> Self {
        match HeaderValue::from_str(&format!("Bearer {token}")) {
            Ok(val) => {
                self.headers.insert(http::header::AUTHORIZATION, val);
            }
            Err(e) => BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_header(format!("invalid bearer token header value: {e}")),
            ),
        }
        self
    }

    /// Set a per-request timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Set a per-request connect timeout.
    ///
    /// The host Fetch API does not expose connection-establishment timing controls.
    pub fn connect_timeout(mut self, _timeout: Duration) -> Self {
        BuilderError::set_once(
            &mut self.builder_error,
            BuilderError::Unsupported(
                "connect_timeout is not supported by the host fetch runtime".into(),
            ),
        );
        self
    }

    /// Set a per-request read timeout.
    ///
    /// The host Fetch API does not expose response-body read-gap timing controls.
    pub fn read_timeout(mut self, _timeout: Duration) -> Self {
        BuilderError::set_once(
            &mut self.builder_error,
            BuilderError::Unsupported(
                "read_timeout is not supported by the host fetch runtime".into(),
            ),
        );
        self
    }

    /// Disable automatic response decompression for this request.
    ///
    /// The host Fetch API manages decompression and does not expose raw compressed bytes.
    pub fn no_decompression(mut self) -> Self {
        BuilderError::set_once(
            &mut self.builder_error,
            BuilderError::Unsupported(
                "no_decompression is not supported by the host fetch runtime".into(),
            ),
        );
        self
    }

    /// Set a Basic Authorization header.
    ///
    /// If the username or password produce an invalid header value, the builder
    /// records an error returned by [`send`](Self::send).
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
        self.headers.insert(http::header::AUTHORIZATION, value);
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
            Err(e) => BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_url(format!("failed to append query parameters: {e}")),
            ),
        }
        self
    }

    /// Force a specific HTTP version.
    ///
    /// The host Fetch API negotiates protocol versions internally.
    pub fn version(mut self, _version: http::Version) -> Self {
        BuilderError::set_once(
            &mut self.builder_error,
            BuilderError::Unsupported("version is not supported by the host fetch runtime".into()),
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

    /// Set the body as JSON.
    #[cfg(feature = "json")]
    pub fn json<T: serde::Serialize>(mut self, value: &T) -> Result<Self, AioductError> {
        let json_bytes = serde_json::to_vec(value).map_err(|e| AioductError::Other(Box::new(e)))?;
        self.body = Some(Bytes::from(json_bytes));
        self.headers
            .entry(http::header::CONTENT_TYPE)
            .or_insert_with(|| HeaderValue::from_static("application/json"));
        Ok(self)
    }

    /// Send the request using the host runtime's Fetch API.
    pub async fn send(mut self) -> Result<WasmResponse, AioductError> {
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error());
        }

        let observation = (!self.observation_disabled).then(|| {
            HostRequestObservation::begin(
                self.client.observer.as_ref(),
                &self.method,
                &self.uri,
                self.observation_context.take(),
            )
        });
        let mut observation = observation.flatten();
        match self.send_inner(&mut observation).await {
            Ok(response) => Ok(response),
            Err(error) => {
                if let Some(observation) = observation {
                    observation.execution_failed(&error);
                }
                Err(error)
            }
        }
    }

    async fn send_inner(
        self,
        observation: &mut Option<HostRequestObservation>,
    ) -> Result<WasmResponse, AioductError> {
        let url = self.uri.to_string();

        let opts = web_sys::RequestInit::new();
        opts.set_method(self.method.as_str());

        let headers = web_sys::Headers::new()
            .map_err(|e| AioductError::Other(format!("Headers::new failed: {e:?}").into()))?;

        for (name, value) in &self.client.default_headers {
            if !self.headers.contains_key(name) {
                let v = value.to_str().map_err(|e| {
                    AioductError::InvalidHeader(format!(
                        "default header `{}` is not valid fetch text: {e}",
                        name.as_str()
                    ))
                })?;
                headers.set(name.as_str(), v).map_err(|e| {
                    AioductError::InvalidHeader(format!(
                        "failed to set default header `{}`: {e:?}",
                        name.as_str()
                    ))
                })?;
            }
        }
        for (name, value) in &self.headers {
            let v = value.to_str().map_err(|e| {
                AioductError::InvalidHeader(format!(
                    "request header `{}` is not valid fetch text: {e}",
                    name.as_str()
                ))
            })?;
            headers.set(name.as_str(), v).map_err(|e| {
                AioductError::InvalidHeader(format!(
                    "failed to set request header `{}`: {e:?}",
                    name.as_str()
                ))
            })?;
        }

        opts.set_headers(&headers);

        if let Some(body) = &self.body {
            let uint8_array = js_sys::Uint8Array::from(body.as_ref());
            opts.set_body(&uint8_array);
        }

        let timeout = self.timeout.or(self.client.timeout);
        let abort_controller = if timeout.is_some() {
            let controller = web_sys::AbortController::new().map_err(|e| {
                AioductError::Other(format!("AbortController::new failed: {e:?}").into())
            })?;
            opts.set_signal(Some(&controller.signal()));
            Some(controller)
        } else {
            None
        };

        let request = web_sys::Request::new_with_str_and_init(&url, &opts)
            .map_err(|e| AioductError::Other(format!("Request::new failed: {e:?}").into()))?;

        let global: GlobalScope = js_sys::global().unchecked_into();
        let timeout_registration =
            if let (Some(duration), Some(controller)) = (timeout, abort_controller.clone()) {
                let milliseconds = duration.as_millis().min(i32::MAX as u128) as i32;
                let callback = Closure::once(move || controller.abort());
                let handle = global
                    .set_timeout(callback.as_ref().unchecked_ref(), milliseconds)
                    .map_err(|error| {
                        AioductError::Other(
                            format!("setTimeout failed: {}", js_error_message(&error)).into(),
                        )
                    })?;
                Some(TimeoutRegistration {
                    global: &global,
                    handle,
                    _callback: callback,
                    active: true,
                })
            } else {
                None
            };

        if let Some(observation) = observation.as_ref() {
            observation.attempt_started();
        }
        let fetch_result = match global.fetch_with_request(&request) {
            Ok(response_promise) => JsFuture::from(response_promise).await.map_err(|error| {
                if abort_controller
                    .as_ref()
                    .is_some_and(|controller| controller.signal().aborted())
                {
                    AioductError::Timeout
                } else {
                    AioductError::Other(
                        format!("fetch failed: {}", js_error_message(&error)).into(),
                    )
                }
            }),
            Err(error) => Err(AioductError::Other(
                format!("fetch failed: {}", js_error_message(&error)).into(),
            )),
        };

        let cleanup_result = if let Some(registration) = timeout_registration {
            registration.clear().map_err(|error| {
                AioductError::Other(
                    format!("clearTimeout failed: {}", js_error_message(&error)).into(),
                )
            })
        } else {
            Ok(())
        };

        let resp_value = match (fetch_result, cleanup_result) {
            (Err(error), _) => return Err(error),
            (Ok(_), Err(error)) => return Err(error),
            (Ok(response), Ok(())) => response,
        };

        let resp: web_sys::Response = resp_value
            .dyn_into()
            .map_err(|_| AioductError::Other("fetch did not return a Response".into()))?;

        let status = StatusCode::from_u16(resp.status())
            .map_err(|e| AioductError::Other(format!("invalid status code: {e}").into()))?;

        if let Some(observation) = observation.as_ref() {
            observation.observe_headers(status);
        }

        let mut resp_headers = HeaderMap::new();
        let header_entries = resp.headers();
        let iterator = js_sys::try_iter(&header_entries)
            .map_err(|e| AioductError::Other(format!("headers iteration failed: {e:?}").into()))?;
        if let Some(iter) = iterator {
            for entry in iter {
                let entry = entry.map_err(|e| {
                    AioductError::Other(format!("header entry error: {e:?}").into())
                })?;
                let pair = js_sys::Array::from(&entry);
                if pair.length() == 2 {
                    let key: String = pair.get(0).as_string().unwrap_or_default();
                    let val: String = pair.get(1).as_string().unwrap_or_default();
                    if let (Ok(name), Ok(value)) = (
                        key.parse::<http::header::HeaderName>(),
                        val.parse::<HeaderValue>(),
                    ) {
                        resp_headers.append(name, value);
                    }
                }
            }
        }

        Ok(WasmResponse {
            status,
            headers: resp_headers,
            inner: resp,
            url: self.uri,
            observation: observation.take(),
        })
    }
}

/// An HTTP response from the WASM/Fetch client.
pub struct WasmResponse {
    status: StatusCode,
    headers: HeaderMap,
    inner: web_sys::Response,
    url: Uri,
    observation: Option<HostRequestObservation>,
}

impl std::fmt::Debug for WasmResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("url", &self.url)
            .finish()
    }
}

impl WasmResponse {
    /// The HTTP status code.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The response headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The request URL.
    pub fn url(&self) -> &Uri {
        &self.url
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

    /// Consume the response and return the body as bytes.
    pub async fn bytes(mut self) -> Result<Bytes, AioductError> {
        let observation = self.observation.take();
        let body_promise = match self.inner.array_buffer() {
            Ok(promise) => promise,
            Err(error) => {
                let error = AioductError::Other(format!("arrayBuffer() failed: {error:?}").into());
                if let Some(observation) = observation {
                    observation.body_failed(&error);
                }
                return Err(error);
            }
        };
        let body_value = match JsFuture::from(body_promise).await {
            Ok(value) => value,
            Err(error) => {
                let error = AioductError::Other(format!("body read failed: {error:?}").into());
                if let Some(observation) = observation {
                    observation.body_failed(&error);
                }
                return Err(error);
            }
        };
        let uint8_array = js_sys::Uint8Array::new(&body_value);
        let bytes = Bytes::from(uint8_array.to_vec());
        if let Some(observation) = observation {
            observation.body_ended();
        }
        Ok(bytes)
    }

    /// Consume the response and return the body as a string.
    pub async fn text(self) -> Result<String, AioductError> {
        let b = self.bytes().await?;
        String::from_utf8(b.to_vec())
            .map_err(|e| AioductError::Other(format!("invalid UTF-8 in response body: {e}").into()))
    }

    /// Deserialize the response body from JSON.
    #[cfg(feature = "json")]
    pub async fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, AioductError> {
        let b = self.bytes().await?;
        serde_json::from_slice(&b).map_err(|e| AioductError::Other(Box::new(e)))
    }

    /// Convert the response into a streaming byte reader.
    pub fn into_bytes_stream(mut self) -> WasmBodyStream {
        let reader = self.inner.body().and_then(|body| {
            body.get_reader()
                .dyn_into::<web_sys::ReadableStreamDefaultReader>()
                .ok()
        });
        WasmBodyStream {
            reader,
            done: false,
            observation: self.observation.take(),
        }
    }

    /// Convert the response into a streaming Server-Sent Events reader.
    pub fn into_sse_stream(self) -> WasmSseStream {
        let mut body = self.into_bytes_stream();
        let observation = body.take_observation();
        if let Some(observation) = observation.as_ref() {
            observation.sse_started();
        }
        WasmSseStream {
            body,
            buf: BytesMut::new(),
            decoder: SseDecoder::new(),
            done: false,
            observation,
        }
    }

    /// Return an error if the status code indicates failure (4xx or 5xx).
    pub fn error_for_status(self) -> Result<Self, AioductError> {
        let status = self.status;
        if status.is_client_error() || status.is_server_error() {
            Err(AioductError::Status(status))
        } else {
            Ok(self)
        }
    }
}

impl Drop for WasmResponse {
    fn drop(&mut self) {
        if let Some(observation) = self.observation.take() {
            observation.body_abandoned();
        }
    }
}

/// Async byte stream over a WASM `ReadableStream`.
pub struct WasmBodyStream {
    reader: Option<web_sys::ReadableStreamDefaultReader>,
    done: bool,
    observation: Option<HostRequestObservation>,
}

/// Async Server-Sent Events stream for browser and worker runtimes.
pub struct WasmSseStream {
    body: WasmBodyStream,
    buf: BytesMut,
    decoder: SseDecoder,
    done: bool,
    observation: Option<HostRequestObservation>,
}

/// Future returned by [`WasmSseStream::next`]. The pending JS read belongs to
/// this future; dropping it preserves the existing Promise cancellation behavior.
#[must_use = "futures do nothing unless polled or awaited"]
pub struct WasmSseNext<'a> {
    stream: &'a mut WasmSseStream,
    read: Option<JsFuture>,
}

impl std::fmt::Debug for WasmSseStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmSseStream").finish()
    }
}

impl WasmSseStream {
    /// Set the maximum payload size for each event. Pass `0` to disable it.
    pub fn with_max_payload_size(mut self, max: usize) -> Self {
        self.decoder.set_max_payload_size(max);
        self
    }

    /// Returns the next SSE event, or `None` when the stream ends.
    #[allow(clippy::should_implement_trait)] // Async protocol reading, not Iterator.
    pub fn next(&mut self) -> WasmSseNext<'_> {
        WasmSseNext {
            stream: self,
            read: None,
        }
    }
}

impl Future for WasmSseNext<'_> {
    type Output = Option<Result<SseEvent, AioductError>>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let stream = &mut *this.stream;
        loop {
            if let Some(event) = stream.decoder.decode(&mut stream.buf) {
                if let Some(observation) = stream.observation.as_ref() {
                    observation.sse_buffered(stream.buf.len());
                }
                if let Err(error) = &event
                    && let Some(observation) = stream.observation.as_ref()
                {
                    observation.sse_error(error);
                }
                if let Some(observation) = stream.observation.as_ref()
                    && let Ok(event) = &event
                {
                    observation.sse_event_delivered(event);
                }
                return Poll::Ready(Some(event));
            }
            if stream.done {
                if let Some(observation) = stream.observation.take() {
                    observation.sse_ended();
                }
                return Poll::Ready(None);
            }
            match std::task::ready!(stream.body.poll_chunk(cx, &mut this.read)) {
                Some(Ok(chunk)) => {
                    stream.buf.extend_from_slice(&chunk);
                    if let Some(observation) = stream.observation.as_ref() {
                        observation.sse_buffered(stream.buf.len());
                    }
                }
                Some(Err(error)) => {
                    if let Some(observation) = stream.observation.take() {
                        observation.sse_failed(&error);
                    }
                    return Poll::Ready(Some(Err(error)));
                }
                None => {
                    stream.done = true;
                }
            }
        }
    }
}

impl std::fmt::Debug for WasmBodyStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmBodyStream")
            .field("done", &self.done)
            .finish()
    }
}

/// Future returned by [`WasmBodyStream::next`].
///
/// The pending JavaScript read belongs to this future, preserving the existing
/// cancellation behavior: dropping it does not cancel the underlying Promise.
/// Its fields and representation are implementation details.
#[must_use = "futures do nothing unless polled or awaited"]
pub struct WasmBodyNext<'a> {
    stream: &'a mut WasmBodyStream,
    read: Option<JsFuture>,
}

#[cfg(all(test, target_arch = "wasm32"))]
mod body_next_tests;

impl WasmBodyStream {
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
    #[allow(clippy::should_implement_trait)] // Async reading, not Iterator::next.
    pub fn next(&mut self) -> WasmBodyNext<'_> {
        WasmBodyNext {
            stream: self,
            read: None,
        }
    }
}

impl Future for WasmBodyNext<'_> {
    type Output = Option<Result<Bytes, AioductError>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.stream.poll_chunk(cx, &mut this.read)
    }
}

impl WasmBodyStream {
    fn poll_chunk(
        &mut self,
        cx: &mut Context<'_>,
        read: &mut Option<JsFuture>,
    ) -> Poll<Option<Result<Bytes, AioductError>>> {
        let stream = self;
        if stream.done {
            stream.observation_ended();
            return Poll::Ready(None);
        }

        let reader = match &stream.reader {
            Some(r) => r,
            None => {
                stream.done = true;
                stream.observation_ended();
                return Poll::Ready(None);
            }
        };

        let future = read.get_or_insert_with(|| JsFuture::from(reader.read()));
        let Poll::Ready(result) = Pin::new(future).poll(cx) else {
            return Poll::Pending;
        };
        *read = None;
        let result = match result {
            Ok(val) => val,
            Err(e) => {
                stream.done = true;
                let error = AioductError::Other(format!("stream read failed: {e:?}").into());
                stream.observation_failed(&error);
                return Poll::Ready(Some(Err(error)));
            }
        };

        let done = js_sys::Reflect::get(&result, &"done".into())
            .ok()
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        if done {
            stream.done = true;
            stream.observation_ended();
            return Poll::Ready(None);
        }

        let value = match js_sys::Reflect::get(&result, &"value".into()) {
            Ok(v) => v,
            Err(e) => {
                stream.done = true;
                let error = AioductError::Other(format!("stream value read failed: {e:?}").into());
                stream.observation_failed(&error);
                return Poll::Ready(Some(Err(error)));
            }
        };

        let uint8_array = js_sys::Uint8Array::new(&value);
        Poll::Ready(Some(Ok(Bytes::from(uint8_array.to_vec()))))
    }
}

impl Drop for WasmBodyStream {
    fn drop(&mut self) {
        if let Some(observation) = self.observation.take() {
            observation.body_abandoned();
        }
    }
}

impl Drop for WasmSseStream {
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
        let client = WasmClient::new();
        assert!(
            client
                .default_headers
                .contains_key(http::header::USER_AGENT)
        );
        let ua = client
            .default_headers
            .get(http::header::USER_AGENT)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(ua.starts_with("aioduct/"));
    }

    #[test]
    fn default_creates_same_as_new() {
        let client: WasmClient = Default::default();
        assert!(
            client
                .default_headers
                .contains_key(http::header::USER_AGENT)
        );
    }

    #[test]
    fn builder_sets_timeout() {
        let client = WasmClient::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();
        assert_eq!(client.timeout, Some(Duration::from_secs(30)));
    }

    #[test]
    fn builder_sets_user_agent() {
        let client = WasmClient::builder()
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
        let err = WasmClient::builder()
            .user_agent("bad\x00agent")
            .build()
            .unwrap_err();
        assert!(matches!(err, AioductError::InvalidHeader(_)));
    }

    #[test]
    fn builder_default_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-custom", HeaderValue::from_static("value"));
        let client = WasmClient::builder()
            .default_headers(headers)
            .build()
            .unwrap();
        assert!(client.default_headers.contains_key("x-custom"));
        assert!(
            client
                .default_headers
                .contains_key(http::header::USER_AGENT)
        );
    }

    #[test]
    fn method_helpers_return_ok_for_valid_urls() {
        let client = WasmClient::new();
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
    fn method_helpers_return_err_for_invalid_urls() {
        let client = WasmClient::new();
        assert!(client.get("not a url").is_err());
        assert!(client.post("htt p://bad url").is_err());
    }

    #[test]
    fn request_builder_sets_header() {
        let client = WasmClient::new();
        let req = client
            .get("https://example.com")
            .unwrap()
            .header(http::header::ACCEPT, HeaderValue::from_static("text/html"));
        assert_eq!(req.headers.get(http::header::ACCEPT).unwrap(), "text/html");
    }

    #[test]
    fn request_builder_sets_multiple_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-one", HeaderValue::from_static("1"));
        headers.insert("x-two", HeaderValue::from_static("2"));
        let client = WasmClient::new();
        let req = client.get("https://example.com").unwrap().headers(headers);
        assert_eq!(req.headers.get("x-one").unwrap(), "1");
        assert_eq!(req.headers.get("x-two").unwrap(), "2");
    }

    #[test]
    fn request_builder_sets_body() {
        let client = WasmClient::new();
        let req = client.post("https://example.com").unwrap().body("hello");
        assert_eq!(req.body.as_ref().unwrap().as_ref(), b"hello");
    }

    #[test]
    fn request_builder_bearer_auth() {
        let client = WasmClient::new();
        let req = client
            .get("https://example.com")
            .unwrap()
            .bearer_auth("tok123");
        assert_eq!(
            req.headers.get(http::header::AUTHORIZATION).unwrap(),
            "Bearer tok123"
        );
    }

    #[test]
    fn request_builder_timeout() {
        let client = WasmClient::new();
        let req = client
            .get("https://example.com")
            .unwrap()
            .timeout(Duration::from_secs(5));
        assert_eq!(req.timeout, Some(Duration::from_secs(5)));
    }

    #[test]
    fn request_builder_platform_managed_controls_error() {
        let client = WasmClient::new();

        assert!(
            client
                .get("https://example.com")
                .unwrap()
                .connect_timeout(Duration::from_secs(1))
                .builder_error
                .is_some()
        );
        assert!(
            client
                .get("https://example.com")
                .unwrap()
                .read_timeout(Duration::from_secs(1))
                .builder_error
                .is_some()
        );
        assert!(
            client
                .get("https://example.com")
                .unwrap()
                .no_decompression()
                .builder_error
                .is_some()
        );
        assert!(
            client
                .get("https://example.com")
                .unwrap()
                .version(http::Version::HTTP_11)
                .builder_error
                .is_some()
        );
    }

    #[test]
    fn request_builder_basic_auth_with_password() {
        let client = WasmClient::new();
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
        let client = WasmClient::new();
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
        let client = WasmClient::new();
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
        let client = WasmClient::new();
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
        let client = WasmClient::new();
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
    fn client_debug_and_clone() {
        let client = WasmClient::new();
        let cloned = client.clone();
        let dbg = format!("{cloned:?}");
        assert!(dbg.contains("WasmClient"));
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_sets_default_content_type() {
        let client = WasmClient::new();
        let req = client
            .post("https://example.com/")
            .unwrap()
            .json(&serde_json::json!({"key": "value"}))
            .unwrap();

        assert_eq!(
            req.headers.get(http::header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_preserves_existing_content_type() {
        let client = WasmClient::new();
        let req = client
            .post("https://example.com/")
            .unwrap()
            .header(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/vnd.api+json"),
            )
            .json(&serde_json::json!({"key": "value"}))
            .unwrap();

        assert_eq!(
            req.headers.get(http::header::CONTENT_TYPE).unwrap(),
            "application/vnd.api+json"
        );
    }

    #[test]
    fn wasm_response_content_range_semantics() {
        let make_resp = |status: StatusCode, headers: HeaderMap| WasmResponse {
            status,
            headers,
            inner: JsValue::UNDEFINED.unchecked_into(),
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
}
