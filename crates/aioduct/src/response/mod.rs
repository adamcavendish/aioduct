mod body_transforms;
mod consume;
mod response_local;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::header::{HeaderMap, SET_COOKIE};
use http::{StatusCode, Uri, Version};
use http_body_util::BodyExt;

use crate::body::{
    LocalBodyObserver, LocalObservationHandle, RequestBodyLocal, RequestBodySend, SendBodyObserver,
    SendObservationHandle,
};
use crate::content_range::ContentRange;
use crate::error::AioductError;
use crate::mode::{
    ExecutionMode, LocalMode, SendMode,
    sealed::{
        BodyOwner as _, LocalBodyOwner, LocalResponseInner, SendBodyOwner, SendResponseInner,
    },
};

struct BufferedBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl BufferedBody {
    fn new(data: Bytes, trailers: Option<HeaderMap>) -> Self {
        Self {
            data: (!data.is_empty()).then_some(data),
            trailers,
        }
    }
}

impl http_body::Body for BufferedBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(data) = this.data.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::data(data))));
        }
        if let Some(trailers) = this.trailers.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none() && self.trailers.is_none()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let mut hint = http_body::SizeHint::new();
        let len = self.data.as_ref().map(|data| data.len()).unwrap_or(0);
        hint.set_exact(len as u64);
        hint
    }
}

/// Streaming response body carrier parameterized by [`ExecutionMode`].
///
/// - `ResponseBody` (default [`SendMode`]) is `Send` and used by poll-based
///   runtimes (`tokio`, `smol`). It holds either a raw hyper `Incoming` body
///   (zero boxing) or a type-erased boxed body after transformations.
/// - `ResponseBody<LocalMode>` is `!Send` and used by completion-based
///   runtimes (`compio`).
pub struct ResponseBody<M: ExecutionMode = SendMode> {
    inner: M::ResponseBodyInner,
    owner: Option<M::BodyOwner>,
}

pub(crate) struct IncomingBody(hyper::body::Incoming);

impl http_body::Body for IncomingBody {
    type Data = Bytes;
    type Error = AioductError;

    #[inline]
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.0)
            .poll_frame(cx)
            .map(|opt| opt.map(|res| res.map_err(AioductError::Hyper)))
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> http_body::SizeHint {
        self.0.size_hint()
    }
}

pin_project_lite::pin_project! {
    #[project = SendBodyInnerProj]
    pub(crate) enum SendBodyInner {
        Incoming {
            #[pin]
            body: IncomingBody,
        },
        Boxed {
            #[pin]
            body: RequestBodySend,
        },
    }
}

impl<M: ExecutionMode> std::fmt::Debug for ResponseBody<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseBody").finish()
    }
}

impl<M: ExecutionMode> ResponseBody<M> {
    pub(crate) fn take_owner_storage(&mut self) -> Option<M::BodyOwner> {
        self.owner.take()
    }

    pub(crate) fn finish_handoff(&mut self) {
        if let Some(owner) = self.owner.take() {
            owner.finish_handoff();
        }
    }

    pub(crate) fn finish_error(&self, error: &AioductError) {
        if let Some(owner) = &self.owner {
            owner.fail(error);
        }
    }
}

impl ResponseBody<SendMode> {
    pub(crate) fn channel_receiver(&self) -> Option<Arc<dyn SendBodyObserver>> {
        self.owner.as_ref()?.0.channel_receiver()
    }

    pub(crate) fn from_incoming(incoming: hyper::body::Incoming) -> Self {
        Self {
            inner: SendResponseInner(SendBodyInner::Incoming {
                body: IncomingBody(incoming),
            }),
            owner: None,
        }
    }

    pub(crate) fn from_boxed(body: RequestBodySend) -> Self {
        Self::with_owner(body, None)
    }

    pub(crate) fn with_owner(body: RequestBodySend, owner: Option<SendObservationHandle>) -> Self {
        Self {
            inner: SendResponseInner(SendBodyInner::Boxed { body }),
            owner: owner.map(SendBodyOwner),
        }
    }

    pub(crate) fn into_parts(self) -> (RequestBodySend, Option<SendObservationHandle>) {
        let body = match self.inner.0 {
            SendBodyInner::Incoming { body } => body.boxed_unsync(),
            SendBodyInner::Boxed { body } => body,
        };
        (body, self.owner.map(|owner| owner.0))
    }

    pub(crate) fn set_owner(&mut self, owner: SendObservationHandle) {
        debug_assert!(self.owner.is_none(), "response body owner was already set");
        self.owner = Some(SendBodyOwner(owner));
    }
}

impl ResponseBody<LocalMode> {
    pub(crate) fn channel_receiver(&self) -> Option<std::rc::Rc<dyn LocalBodyObserver>> {
        self.owner.as_ref()?.0.channel_receiver()
    }

    #[cfg(test)]
    pub(crate) fn from_inner(inner: RequestBodyLocal) -> Self {
        Self {
            inner: LocalResponseInner(inner),
            owner: None,
        }
    }

    pub(crate) fn with_local_owner(
        inner: RequestBodyLocal,
        owner: Option<LocalObservationHandle>,
    ) -> Self {
        Self {
            inner: LocalResponseInner(inner),
            owner: owner.map(LocalBodyOwner),
        }
    }

    pub(crate) fn into_parts(self) -> (RequestBodyLocal, Option<LocalObservationHandle>) {
        (self.inner.0, self.owner.map(|owner| owner.0))
    }

    pub(crate) fn set_owner(&mut self, owner: LocalObservationHandle) {
        debug_assert!(self.owner.is_none(), "response body owner was already set");
        self.owner = Some(LocalBodyOwner(owner));
    }
}

impl<M: ExecutionMode> http_body::Body for ResponseBody<M> {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_frame(cx);
        match &result {
            Poll::Ready(Some(Err(error))) => {
                if let Some(owner) = this.owner.as_ref() {
                    owner.fail(error);
                }
            }
            Poll::Ready(None) => {
                if let Some(owner) = this.owner.as_ref() {
                    owner.finish_complete();
                }
            }
            Poll::Ready(Some(Ok(_))) => {
                if let Some(owner) = this.owner.as_ref()
                    && this.inner.is_end_stream()
                {
                    owner.finish_complete();
                }
            }
            Poll::Pending => {}
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl http_body::Body for SendBodyInner {
    type Data = Bytes;
    type Error = AioductError;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, AioductError>>> {
        match self.project() {
            SendBodyInnerProj::Incoming { body } => body.poll_frame(cx),
            SendBodyInnerProj::Boxed { body } => body.poll_frame(cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Incoming { body } => body.is_end_stream(),
            Self::Boxed { body } => body.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            Self::Incoming { body } => body.size_hint(),
            Self::Boxed { body } => body.size_hint(),
        }
    }
}

/// An HTTP response with status, headers, and a streaming body.
///
/// The type parameter `B` controls the body carrier (not an [`ExecutionMode`]
/// marker directly):
/// - [`ResponseBody`] (default, `ResponseBody<SendMode>`) — for Send runtimes (tokio, smol)
/// - `ResponseBody<LocalMode>` — for Local runtimes (compio)
pub struct Response<B = ResponseBody> {
    inner: http::Response<B>,
    // Application-visible HTTP extensions may outlive both the response and its body.
    pub(crate) pending_upgrade: Option<Box<crate::upgrade::PendingUpgrade>>,
    url: Uri,
    remote_addr: Option<SocketAddr>,
    tls_info: Option<Arc<crate::tls::TlsInfo>>,
    fragment: Option<String>,
}

impl<B> std::fmt::Debug for Response<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.inner.status())
            .field("version", &self.inner.version())
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl Response {
    pub(crate) fn new(inner: http::Response<ResponseBody>, url: Uri) -> Self {
        Self {
            inner,
            pending_upgrade: None,
            url,
            remote_addr: None,
            tls_info: None,
            fragment: None,
        }
    }

    pub(crate) fn from_boxed(inner: http::Response<RequestBodySend>, url: Uri) -> Self {
        let (parts, body) = inner.into_parts();
        Self {
            inner: http::Response::from_parts(parts, ResponseBody::from_boxed(body)),
            pending_upgrade: None,
            url,
            remote_addr: None,
            tls_info: None,
            fragment: None,
        }
    }

    pub(crate) fn attach_h2_upgrade(&mut self, permit: Option<crate::pool::ActiveStreamPermit>) {
        self.pending_upgrade = Some(Box::new(crate::upgrade::PendingUpgrade::H2 {
            upgrade: hyper::upgrade::on(&mut self.inner),
            permit,
        }));
    }
}

// ── Methods available for all body types ─────────────────────────────────────

impl<B> Response<B> {
    pub(crate) fn run_hook_preserving_upgrade(&mut self, hook: impl FnOnce(&mut Self)) {
        // A hook can replace the entire response.
        let pending_upgrade = self.pending_upgrade.take();
        hook(self);
        self.pending_upgrade = pending_upgrade;
    }

    pub(crate) fn map_body<C>(self, map: impl FnOnce(B) -> C) -> Response<C> {
        let (parts, body) = self.inner.into_parts();
        Response {
            inner: http::Response::from_parts(parts, map(body)),
            url: self.url,
            remote_addr: self.remote_addr,
            tls_info: self.tls_info,
            fragment: self.fragment,
            pending_upgrade: self.pending_upgrade,
        }
    }

    pub(crate) fn set_remote_addr(&mut self, addr: Option<SocketAddr>) {
        self.remote_addr = addr;
    }

    pub(crate) fn set_tls_info(&mut self, info: Option<Arc<crate::tls::TlsInfo>>) {
        self.tls_info = info;
    }

    /// Returns the final URL of this response, after any redirects.
    pub fn url(&self) -> &Uri {
        &self.url
    }

    /// Returns the original URL fragment preserved across redirects.
    ///
    /// Per RFC 7231 Section 7.1.2, if the Location header in a redirect has no
    /// fragment, the original request's fragment MUST be inherited. This method
    /// returns that fragment, if one was present in the original URL.
    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    pub(crate) fn set_fragment(&mut self, fragment: Option<String>) {
        self.fragment = fragment;
    }

    /// Returns the remote socket address of the server.
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }

    /// Returns TLS handshake info (peer certificate), if the connection used TLS.
    pub fn tls_info(&self) -> Option<&crate::tls::TlsInfo> {
        self.tls_info.as_deref()
    }

    /// Returns the HTTP status code.
    pub fn status(&self) -> StatusCode {
        self.inner.status()
    }

    /// Returns the response headers.
    pub fn headers(&self) -> &HeaderMap {
        self.inner.headers()
    }

    /// Returns a mutable reference to the response headers.
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        self.inner.headers_mut()
    }

    pub(crate) fn body_mut(&mut self) -> &mut B {
        self.inner.body_mut()
    }

    /// Returns a reference to the response extensions.
    pub fn extensions(&self) -> &http::Extensions {
        self.inner.extensions()
    }

    /// Returns a mutable reference to the response extensions.
    pub fn extensions_mut(&mut self) -> &mut http::Extensions {
        self.inner.extensions_mut()
    }

    /// Returns the HTTP version.
    pub fn version(&self) -> Version {
        self.inner.version()
    }

    pub(crate) fn set_version(&mut self, version: Version) {
        *self.inner.version_mut() = version;
    }

    /// Consume this response and return the underlying `http::Response`.
    /// Conversion abandons an unclaimed native HTTP/1 or HTTP/2 tunnel.
    /// To take the tunnel, call `upgrade().await` on the aioduct response.
    pub fn into_http_response(self) -> http::Response<B> {
        self.inner
    }

    /// Returns an error if the response status is a client (4xx) or server (5xx) error.
    pub fn error_for_status(self) -> Result<Self, AioductError> {
        let status = self.inner.status();
        if status.is_client_error() || status.is_server_error() {
            Err(AioductError::Status(status))
        } else {
            Ok(self)
        }
    }

    /// Returns an error reference if the status is 4xx or 5xx, without consuming the response.
    pub fn error_for_status_ref(&self) -> Result<&Self, AioductError> {
        let status = self.inner.status();
        if status.is_client_error() || status.is_server_error() {
            Err(AioductError::Status(status))
        } else {
            Ok(self)
        }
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
    /// unsatisfied byte range (`bytes */complete-length`). Returns `None` for
    /// all other status codes, `206` `multipart/byteranges` responses, repeated
    /// headers, or invalid/non-`bytes` values.
    pub fn content_range(&self) -> Option<ContentRange> {
        ContentRange::from_response(self.status(), self.headers())
    }

    /// Parse all `Link` headers from the response (RFC 8288).
    pub fn links(&self) -> Vec<crate::link::Link> {
        crate::link::parse_link_headers(self.inner.headers())
    }

    /// Parse all `Set-Cookie` response headers and return the cookies.
    pub fn cookies(&self) -> Vec<crate::Cookie> {
        let domain = self.url.host().unwrap_or("");
        let path = self.url.path();
        self.inner
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|val| {
                val.to_str()
                    .ok()
                    .and_then(|s| crate::cookie::parse_set_cookie(s, domain, path))
            })
            .collect()
    }
}

// ── Body consumption methods available for all body types ───────────────────

struct ResponseMeta {
    url: Uri,
    remote_addr: Option<SocketAddr>,
    tls_info: Option<Arc<crate::tls::TlsInfo>>,
    fragment: Option<String>,
    pending_upgrade: Option<Box<crate::upgrade::PendingUpgrade>>,
}

impl ResponseMeta {
    fn into_response<B>(self, parts: http::response::Parts, body: B) -> Response<B> {
        Response {
            inner: http::Response::from_parts(parts, body),
            url: self.url,
            remote_addr: self.remote_addr,
            tls_info: self.tls_info,
            fragment: self.fragment,
            pending_upgrade: self.pending_upgrade,
        }
    }
}

impl<B: http_body::Body<Data = Bytes, Error = AioductError>> Response<B> {
    fn into_meta_parts(self) -> (http::response::Parts, B, ResponseMeta) {
        let (parts, body) = self.inner.into_parts();
        let meta = ResponseMeta {
            url: self.url,
            remote_addr: self.remote_addr,
            tls_info: self.tls_info,
            fragment: self.fragment,
            pending_upgrade: self.pending_upgrade,
        };
        (parts, body, meta)
    }

    pub(crate) async fn into_drained_body(self) -> Result<Response, AioductError> {
        let (parts, body, meta) = self.into_meta_parts();
        body.collect().await?;
        let empty = http_body_util::Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed_unsync();
        Ok(meta.into_response(parts, ResponseBody::from_boxed(empty)))
    }

    pub(crate) async fn into_drained_body_local(
        self,
    ) -> Result<Response<ResponseBody<LocalMode>>, AioductError> {
        let (parts, body, meta) = self.into_meta_parts();
        body.collect().await?;
        let empty = http_body_util::Empty::<Bytes>::new().map_err(|never| match never {});
        Ok(meta.into_response(
            parts,
            ResponseBody::<LocalMode>::with_local_owner(Box::pin(empty), None),
        ))
    }

    async fn collect_buffered_with_limit(
        self,
        max_bytes: usize,
        operation: &str,
    ) -> Result<
        (
            http::response::Parts,
            Bytes,
            Option<HeaderMap>,
            ResponseMeta,
        ),
        AioductError,
    > {
        let (parts, body, meta) = self.into_meta_parts();
        let mut body = std::pin::pin!(body);
        let mut buf = BytesMut::new();
        let mut trailers: Option<HeaderMap> = None;

        loop {
            match body.as_mut().frame().await {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        let new_len = buf.len().checked_add(data.len()).ok_or_else(|| {
                            AioductError::Unsupported(format!(
                                "{operation} response body exceeds the configured buffer limit of {max_bytes} bytes"
                            ))
                        })?;
                        if new_len > max_bytes {
                            return Err(AioductError::Unsupported(format!(
                                "{operation} response body exceeds the configured buffer limit of {max_bytes} bytes"
                            )));
                        }
                        buf.extend_from_slice(&data);
                    }
                    Err(frame) => {
                        if let Ok(frame_trailers) = frame.into_trailers() {
                            match &mut trailers {
                                Some(existing) => existing.extend(frame_trailers),
                                None => trailers = Some(frame_trailers),
                            }
                        }
                    }
                },
                Some(Err(error)) => {
                    return Err(error);
                }
                None => {
                    return Ok((parts, buf.freeze(), trailers, meta));
                }
            }
        }
    }

    pub(crate) async fn into_buffered_with_limit(
        self,
        max_bytes: usize,
        operation: &str,
    ) -> Result<(Response, Bytes), AioductError> {
        let (parts, body_bytes, trailers, meta) = self
            .collect_buffered_with_limit(max_bytes, operation)
            .await?;
        let buffered_body = BufferedBody::new(body_bytes.clone(), trailers).boxed_unsync();
        let response = meta.into_response(parts, ResponseBody::from_boxed(buffered_body));
        Ok((response, body_bytes))
    }

    pub(crate) async fn into_buffered_with_limit_local(
        self,
        max_bytes: usize,
        operation: &str,
    ) -> Result<(Response<ResponseBody<LocalMode>>, Bytes), AioductError> {
        let (parts, body_bytes, trailers, meta) = self
            .collect_buffered_with_limit(max_bytes, operation)
            .await?;
        let buffered_body = BufferedBody::new(body_bytes.clone(), trailers);
        let response = meta.into_response(
            parts,
            ResponseBody::<LocalMode>::with_local_owner(Box::pin(buffered_body), None),
        );
        Ok((response, body_bytes))
    }

    /// Consume the response body and return it as bytes.
    pub async fn bytes(self) -> Result<Bytes, AioductError> {
        // Cap speculative pre-allocation from untrusted Content-Length hints
        // so an oversized header cannot trigger a huge allocation before data
        // arrives.
        const MAX_PREALLOC_BYTES: usize = 1024 * 1024;

        enum CollectedBytes {
            Empty,
            Single(Bytes),
            Many(BytesMut),
        }

        let mut body = std::pin::pin!(self.inner.into_body());
        let mut collected = CollectedBytes::Empty;

        loop {
            match body.as_mut().frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        match &mut collected {
                            CollectedBytes::Empty => collected = CollectedBytes::Single(data),
                            CollectedBytes::Single(first) => {
                                let required = first.len().saturating_add(data.len());
                                let remaining =
                                    usize::try_from(http_body::Body::size_hint(&*body).lower())
                                        .unwrap_or(usize::MAX);
                                let extra =
                                    remaining.min(MAX_PREALLOC_BYTES.saturating_sub(required));
                                let mut buf =
                                    BytesMut::with_capacity(required.saturating_add(extra));
                                buf.extend_from_slice(first);
                                buf.extend_from_slice(&data);
                                collected = CollectedBytes::Many(buf);
                            }
                            CollectedBytes::Many(buf) => buf.extend_from_slice(&data),
                        }
                    }
                }
                Some(Err(e)) => return Err(e),
                None => {
                    return Ok(match collected {
                        CollectedBytes::Empty => Bytes::new(),
                        CollectedBytes::Single(bytes) => bytes,
                        CollectedBytes::Many(buf) => buf.freeze(),
                    });
                }
            }
        }
    }

    /// Consume the response body and return it as a UTF-8 string.
    pub async fn text(self) -> Result<String, AioductError> {
        #[cfg(feature = "charset")]
        {
            self.text_with_charset("utf-8").await
        }
        #[cfg(not(feature = "charset"))]
        {
            let bytes = self.bytes().await?;
            String::from_utf8(Vec::from(bytes)).map_err(|e| AioductError::Other(Box::new(e)))
        }
    }

    #[cfg(feature = "charset")]
    /// Consume the response body and decode it using the charset from Content-Type,
    /// falling back to the given default encoding.
    pub async fn text_with_charset(self, default_encoding: &str) -> Result<String, AioductError> {
        let content_type = self
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        let encoding = resolve_text_encoding(content_type, default_encoding);
        let bytes = self.bytes().await?;
        if encoding == encoding_rs::UTF_8 {
            return Ok(decode_utf8_bytes(bytes));
        }
        let (text, _, _) = encoding.decode(&bytes);
        Ok(text.into_owned())
    }

    /// Consume the response body and deserialize it as JSON.
    #[cfg(feature = "json")]
    pub async fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, AioductError> {
        let bytes = self.bytes().await?;
        serde_json::from_slice(&bytes).map_err(|e| AioductError::Other(Box::new(e)))
    }

    /// Consume the response body and deserialize it as RFC 9457 Problem Details.
    ///
    /// Checks that the `Content-Type` is `application/problem+json` before
    /// attempting to parse. Returns `None` if the content type does not match.
    #[cfg(feature = "json")]
    pub async fn problem_details(
        self,
    ) -> Option<Result<crate::problem::ProblemDetails, AioductError>> {
        let is_problem = self
            .inner
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| {
                let ct = ct.to_lowercase();
                ct.starts_with("application/problem+json")
            })
            .unwrap_or(false);
        if !is_problem {
            return None;
        }
        Some(self.json().await)
    }
}

#[cfg(feature = "charset")]
fn resolve_text_encoding(
    content_type: Option<&str>,
    default_encoding: &str,
) -> &'static encoding_rs::Encoding {
    if let Some(ct) = content_type
        && ct.as_bytes().contains(&b';')
        && let Ok(mime) = ct.parse::<mime::Mime>()
        && let Some(charset) = mime.get_param("charset")
    {
        return encoding_for_label(charset.as_str());
    }
    encoding_for_label(default_encoding)
}

#[cfg(feature = "charset")]
fn encoding_for_label(label: &str) -> &'static encoding_rs::Encoding {
    if label.eq_ignore_ascii_case("utf-8") || label.eq_ignore_ascii_case("utf8") {
        return encoding_rs::UTF_8;
    }
    encoding_rs::Encoding::for_label(label.as_bytes()).unwrap_or(encoding_rs::UTF_8)
}

#[cfg(feature = "charset")]
fn decode_utf8_bytes(bytes: Bytes) -> String {
    // Preserve `encoding_rs::Encoding::decode` WHATWG BOM sniffing (UTF-8, UTF-16LE, UTF-16BE).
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
