//! Request forwarding for proxy/gateway use cases.

pub(crate) mod dispatch_plan;
mod forward_local;
mod hop_by_hop;
mod request_target;
mod scheme;
mod trailer_policy;

use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::Uri;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http_body::Body;
use http_body_util::BodyExt;

use crate::body::RequestBodySend;
use crate::client::{AttemptTimeouts, BodyReplayability, FreshConnectionRequired, HttpEngine};
use crate::error::{AioductError, BuilderError};
use crate::message_signatures::{
    AutomaticMessageSignature, MessageSignatureAsyncSigner, MessageSignatureConfig,
    MessageSignatureSigner,
};
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::pool::ProtocolHint;
use crate::response::{Response, ResponseBody};
use crate::runtime::{ConnectorSend, RuntimeCompletion, RuntimePoll};

use dispatch_plan::{
    ForwardDispatchPlan, ForwardRewrite, capture_downstream_connect_protocol, rewrite_for_upstream,
};

#[derive(Clone)]
pub(crate) struct ForwardResponseRelatedRequest {
    pub(crate) method: http::Method,
    pub(crate) target_uri: Uri,
    pub(crate) request_target: Uri,
    pub(crate) headers: HeaderMap,
}

pub(crate) fn is_h1_upgrade_request(headers: &HeaderMap) -> bool {
    hop_by_hop::is_h1_upgrade(headers)
}

pub(crate) fn validate_final_forward_request_headers(
    version: http::Version,
    headers: &mut HeaderMap,
) -> Result<Option<u64>, AioductError> {
    hop_by_hop::validate_final_request_headers(version, headers)
}

pub(crate) fn validate_h2_authority_and_host(
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<(), AioductError> {
    request_target::validate_h2_authority_and_host(uri, headers)
}

pub(crate) fn restore_h1_te_trailers(headers: &mut HeaderMap) {
    hop_by_hop::restore_h1_te_trailers(headers);
}

fn project_deferred_headers_for_signature<B>(request: &mut http::Request<B>) {
    if let Some(deferred_te) = request
        .extensions()
        .get::<dispatch_plan::DeferredTe>()
        .copied()
    {
        deferred_te.project_for_signature(request.headers_mut());
    }
}

pub(crate) async fn sanitize_forward_response_body<R: RuntimeCompletion>(
    response: Response,
    policy: hop_by_hop::ResponseBodyPolicy,
    read_timeout: Option<Duration>,
) -> Result<Response, AioductError> {
    let eager_validate = policy.eager_validate_before_handoff();
    let response = response.map_body(|body| {
        ResponseBody::from_boxed(
            SanitizedForwardResponseBody {
                inner: Some(body),
                policy,
            }
            .boxed_unsync(),
        )
    });
    if eager_validate {
        if let Some(duration) = read_timeout {
            response
                .map_body(|body| crate::timeout::ReadTimeoutBody::<_, R>::new(body, duration))
                .into_drained_body()
                .await
        } else {
            response.into_drained_body().await
        }
    } else {
        Ok(response)
    }
}

pub(crate) async fn sanitize_forward_response_body_local<R: RuntimeCompletion>(
    response: Response<ResponseBody<LocalMode>>,
    policy: hop_by_hop::ResponseBodyPolicy,
    read_timeout: Option<Duration>,
) -> Result<Response<ResponseBody<LocalMode>>, AioductError> {
    let eager_validate = policy.eager_validate_before_handoff();
    let response = response.map_body(|body| {
        ResponseBody::<LocalMode>::with_local_owner(
            Box::pin(SanitizedForwardResponseBody {
                inner: Some(body),
                policy,
            }),
            None,
        )
    });
    if eager_validate {
        if let Some(duration) = read_timeout {
            response
                .map_body(|body| crate::timeout::ReadTimeoutBody::<_, R>::new(body, duration))
                .into_drained_body_local()
                .await
        } else {
            response.into_drained_body_local().await
        }
    } else {
        Ok(response)
    }
}

pin_project_lite::pin_project! {
    pub(crate) struct TrailerSanitizedBody<B> {
        #[pin]
        inner: B,
        policy: trailer_policy::TrailerPolicy,
    }
}

impl<B> TrailerSanitizedBody<B> {
    pub(crate) fn new(inner: B, policy: trailer_policy::TrailerPolicy) -> Self {
        Self { inner, policy }
    }
}

impl<B> Body for TrailerSanitizedBody<B>
where
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = B::Data;
    type Error = AioductError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        loop {
            match this.inner.as_mut().poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match this.policy.sanitize_frame(frame) {
                    Ok(Some(frame)) => return Poll::Ready(Some(Ok(frame))),
                    Ok(None) => {}
                    Err(error) => return Poll::Ready(Some(Err(error))),
                },
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Some(Err(AioductError::Other(error.into()))));
                }
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

pin_project_lite::pin_project! {
    struct SanitizedForwardResponseBody<B> {
        #[pin]
        inner: Option<B>,
        policy: hop_by_hop::ResponseBodyPolicy,
    }
}

impl<B> Body for SanitizedForwardResponseBody<B>
where
    B: Body<Data = Bytes, Error = AioductError>,
{
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        loop {
            let Some(inner) = this.inner.as_mut().as_pin_mut() else {
                return Poll::Ready(None);
            };
            match inner.poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match this.policy.sanitize_frame(frame) {
                    Ok(Some(frame)) => return Poll::Ready(Some(Ok(frame))),
                    Ok(None) => continue,
                    Err(error) => {
                        this.inner.set(None);
                        return Poll::Ready(Some(Err(error)));
                    }
                },
                Poll::Ready(Some(Err(error))) => {
                    this.inner.set(None);
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(None) => {
                    this.inner.set(None);
                    return match this.policy.finish() {
                        Ok(()) => Poll::Ready(None),
                        Err(error) => Poll::Ready(Some(Err(error))),
                    };
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        let Some(inner) = self.inner.as_ref() else {
            return true;
        };
        self.policy.is_end_stream(inner.is_end_stream())
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let inner = self
            .inner
            .as_ref()
            .map(http_body::Body::size_hint)
            .unwrap_or_else(|| http_body::SizeHint::with_exact(0));
        self.policy.size_hint(inner)
    }
}

pub(crate) fn reject_response_finalization_for_tunnel_or_upgrade(
    parts: &http::request::Parts,
    force_h1_upgrade: bool,
) -> Result<(), AioductError> {
    if parts.method == http::Method::CONNECT {
        return Err(AioductError::Unsupported(
            "automatic forward response finalization does not support forwarded CONNECT requests"
                .to_owned(),
        ));
    }
    if force_h1_upgrade || is_h1_upgrade_request(&parts.headers) {
        return Err(AioductError::Unsupported(
            "automatic forward response finalization does not support forwarded HTTP/1.1 upgrade requests"
                .to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn prepare_forward_response_related_request(
    signature: Option<&AutomaticMessageSignature>,
    downstream_target_uri: Option<&Uri>,
    parts: &http::request::Parts,
) -> Result<Option<ForwardResponseRelatedRequest>, AioductError> {
    let Some(signature) = signature else {
        return Ok(None);
    };

    let requirements = signature.forward_response_requirements()?;
    if requirements.has_trailer_components {
        return Err(AioductError::Unsupported(
            "automatic response message signing does not support trailer components".to_owned(),
        ));
    }

    if !requirements.has_related_request_components {
        return Ok(None);
    }

    let inbound_target = request_target::InboundRequestTarget::capture(parts)?;
    let request_target = semantic_inbound_request_target(parts, &inbound_target)?;
    let target_uri = if let Some(target_uri) = downstream_target_uri {
        ensure_downstream_target_matches_request(target_uri, &request_target)?;
        target_uri.clone()
    } else {
        semantic_inbound_target_uri(parts, &inbound_target)?
    };

    if requirements.requires_full_downstream_target_uri && !is_full_uri(&target_uri) {
        return Err(AioductError::Unsupported(
            "automatic response message signing requires downstream_target_uri(...) or an absolute inbound URI for related-request @scheme, @authority, or @target-uri components"
                .to_owned(),
        ));
    }

    Ok(Some(ForwardResponseRelatedRequest {
        method: parts.method.clone(),
        target_uri,
        request_target,
        headers: parts.headers.clone(),
    }))
}

fn semantic_inbound_request_target(
    parts: &http::request::Parts,
    inbound_target: &request_target::InboundRequestTarget,
) -> Result<Uri, AioductError> {
    match inbound_target {
        request_target::InboundRequestTarget::Asterisk { .. } => Ok(Uri::from_static("*")),
        request_target::InboundRequestTarget::Authority(authority) => {
            authority.as_str().parse().map_err(|error| {
                AioductError::InvalidUrl(format!("invalid CONNECT request target: {error}"))
            })
        }
        request_target::InboundRequestTarget::Absolute { .. }
            if matches!(parts.version, http::Version::HTTP_2 | http::Version::HTTP_3) =>
        {
            parts
                .uri
                .path_and_query()
                .map(http::uri::PathAndQuery::as_str)
                .unwrap_or("/")
                .parse()
                .map_err(|error| {
                    AioductError::InvalidUrl(format!("invalid semantic request target: {error}"))
                })
        }
        request_target::InboundRequestTarget::Origin { .. }
        | request_target::InboundRequestTarget::Absolute { .. } => Ok(parts.uri.clone()),
    }
}

fn semantic_inbound_target_uri(
    parts: &http::request::Parts,
    inbound_target: &request_target::InboundRequestTarget,
) -> Result<Uri, AioductError> {
    if matches!(
        inbound_target,
        request_target::InboundRequestTarget::Asterisk { .. }
    ) && let (Some(scheme), Some(authority)) = (parts.uri.scheme(), parts.uri.authority())
    {
        return format!("{scheme}://{authority}").parse().map_err(|error| {
            AioductError::InvalidUrl(format!(
                "invalid semantic target URI for OPTIONS *: {error}"
            ))
        });
    }
    Ok(parts.uri.clone())
}

fn ensure_downstream_target_matches_request(
    downstream_target_uri: &Uri,
    request_target: &Uri,
) -> Result<(), AioductError> {
    if request_target.path() == "*" {
        if downstream_target_uri.path_and_query().is_none() {
            return Ok(());
        }
        let path_and_query = downstream_target_uri
            .path_and_query()
            .map(http::uri::PathAndQuery::as_str)
            .unwrap_or_default();
        return Err(AioductError::InvalidUrl(format!(
            "forward: downstream target URI for OPTIONS * must not include a path or query, got `{path_and_query}`"
        )));
    }
    let downstream_path_and_query = path_and_query_or_root(downstream_target_uri);
    let request_path_and_query = path_and_query_or_root(request_target);
    if downstream_path_and_query != request_path_and_query {
        return Err(AioductError::InvalidUrl(format!(
            "forward: downstream target URI path/query `{downstream_path_and_query}` does not match incoming request target `{request_path_and_query}`"
        )));
    }
    Ok(())
}

fn path_and_query_or_root(uri: &Uri) -> &str {
    uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/")
}

fn is_full_uri(uri: &Uri) -> bool {
    uri.scheme().is_some() && uri.authority().is_some()
}

fn forward_content_digest_limit(
    max_bytes: Option<usize>,
    headers: &HeaderMap,
    request_method: &http::Method,
    status: http::StatusCode,
) -> Option<usize> {
    let max_bytes = max_bytes?;
    if crate::digest_fields::has_content_digest(headers)
        || response_has_no_content(request_method, status)
    {
        return None;
    }
    Some(max_bytes)
}

pub(crate) async fn apply_forward_response_content_digest<R: RuntimeCompletion>(
    resp: Response,
    max_bytes: Option<usize>,
    request_method: &http::Method,
    read_timeout: Option<Duration>,
) -> Result<Response, AioductError> {
    let Some(max_bytes) =
        forward_content_digest_limit(max_bytes, resp.headers(), request_method, resp.status())
    else {
        return Ok(resp);
    };

    let (mut resp, body) = if let Some(duration) = read_timeout {
        resp.map_body(|body| crate::timeout::ReadTimeoutBody::<_, R>::new(body, duration))
            .into_buffered_with_limit(max_bytes, "forward response Content-Digest")
            .await?
    } else {
        resp.into_buffered_with_limit(max_bytes, "forward response Content-Digest")
            .await?
    };
    insert_forward_response_content_digest(resp.headers_mut(), &body)?;
    Ok(resp)
}

pub(crate) async fn apply_forward_response_content_digest_local<R: RuntimeCompletion>(
    resp: Response<ResponseBody<LocalMode>>,
    max_bytes: Option<usize>,
    request_method: &http::Method,
    read_timeout: Option<Duration>,
) -> Result<Response<ResponseBody<LocalMode>>, AioductError> {
    let Some(max_bytes) =
        forward_content_digest_limit(max_bytes, resp.headers(), request_method, resp.status())
    else {
        return Ok(resp);
    };

    let (mut resp, body) = if let Some(duration) = read_timeout {
        resp.map_body(|body| crate::timeout::ReadTimeoutBody::<_, R>::new(body, duration))
            .into_buffered_with_limit_local(max_bytes, "forward response Content-Digest")
            .await?
    } else {
        resp.into_buffered_with_limit_local(max_bytes, "forward response Content-Digest")
            .await?
    };
    insert_forward_response_content_digest(resp.headers_mut(), &body)?;
    Ok(resp)
}

fn insert_forward_response_content_digest(
    headers: &mut HeaderMap,
    body: &[u8],
) -> Result<(), AioductError> {
    crate::digest_fields::insert_sha256_content_digest(headers, body).map_err(|source| {
        AioductError::InvalidHeader(format!(
            "generated response Content-Digest header value is invalid: {source}"
        ))
    })
}

fn response_has_no_content(request_method: &http::Method, status: http::StatusCode) -> bool {
    *request_method == http::Method::HEAD
        || status.is_informational()
        || status == http::StatusCode::NO_CONTENT
        || status == http::StatusCode::RESET_CONTENT
        || status == http::StatusCode::NOT_MODIFIED
}

/// Builder for forwarding an incoming HTTP request to an upstream server,
/// parameterized by [`ExecutionMode`].
///
/// Created via `HttpEngine::forward` on [`HttpEngine`]. Uses
/// [`SendMode`] by default (`TokioClient`, `SmolClient`) and
/// [`LocalMode`] on completion-based runtimes
/// (`CompioClient`). Strips hop-by-hop headers, rewrites the URI to target the
/// upstream, and streams the body through without buffering. Bypasses client
/// response processing (redirects, cookies, cache, decompression).
///
/// Hook, async-signer, and execution methods (`on_request`, `on_response`,
/// `response_message_signature_async`, and `send`) are provided per execution
/// mode with matching `Send` bounds on `SendMode` and `!Send` support on
/// `LocalMode`.
#[must_use = "call .send() to send the request"]
pub struct ForwardBuilder<
    'a,
    R,
    C,
    B,
    O = crate::observer::NoopObserver,
    M: ExecutionMode = SendMode,
> where
    O: crate::observer::Observer,
{
    client: &'a HttpEngine<R, C, O, M>,
    request: http::Request<B>,
    upstream: Option<Uri>,
    strip_prefix: Option<String>,
    preserve_host: bool,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    first_byte_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    extra_headers: HeaderMap,
    remove_headers: Vec<HeaderName>,
    forward_headers: Vec<HeaderName>,
    protocol_hint: ProtocolHint,
    sign_final_request: bool,
    builder_error: Option<BuilderError>,
    on_request: Option<M::ForwardRequestHook>,
    on_response: Option<M::ForwardResponseHook>,
    force_h1_upgrade: bool,
    downstream_target_uri: Option<Uri>,
    response_content_digest_max_bytes: Option<usize>,
    response_message_signature: Option<AutomaticMessageSignature>,
    observation_disabled: bool,
    observation_context: Option<O::Context>,
}

impl<R, C, B, O, M> std::fmt::Debug for ForwardBuilder<'_, R, C, B, O, M>
where
    O: crate::observer::Observer,
    M: ExecutionMode,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardBuilder")
            .field("method", self.request.method())
            .field("uri", self.request.uri())
            .field("upstream", &self.upstream)
            .field("strip_prefix", &self.strip_prefix)
            .field("preserve_host", &self.preserve_host)
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("first_byte_timeout", &self.first_byte_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("protocol_hint", &self.protocol_hint)
            .finish_non_exhaustive()
    }
}

impl<'a, R, C, B, O, M> ForwardBuilder<'a, R, C, B, O, M>
where
    O: crate::observer::Observer,
    M: ExecutionMode,
{
    pub(crate) fn new(client: &'a HttpEngine<R, C, O, M>, request: http::Request<B>) -> Self {
        let protocol_hint = request
            .extensions()
            .get::<ProtocolHint>()
            .copied()
            .unwrap_or(ProtocolHint::Auto);
        Self {
            client,
            request,
            upstream: None,
            strip_prefix: None,
            preserve_host: false,
            timeout: None,
            connect_timeout: None,
            first_byte_timeout: None,
            write_timeout: None,
            read_timeout: None,
            extra_headers: HeaderMap::new(),
            remove_headers: Vec::new(),
            forward_headers: Vec::new(),
            protocol_hint,
            sign_final_request: true,
            builder_error: None,
            on_request: None,
            on_response: None,
            force_h1_upgrade: false,
            downstream_target_uri: None,
            response_content_digest_max_bytes: None,
            response_message_signature: None,
            observation_disabled: false,
            observation_context: None,
        }
    }

    /// Set the upstream origin to forward to.
    ///
    /// The incoming request's path (after optional prefix stripping) and query
    /// string are appended to this origin.
    pub fn upstream<U>(mut self, uri: U) -> Self
    where
        U: TryInto<Uri>,
        U::Error: std::fmt::Debug,
    {
        match uri.try_into() {
            Ok(u) => self.upstream = Some(u),
            Err(e) => BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_url(format!("invalid forward upstream: {e:?}")),
            ),
        }
        self
    }

    /// Strip a path prefix before forwarding.
    ///
    /// For example, `.strip_prefix("/api")` rewrites `/api/users` → `/users`.
    pub fn strip_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.strip_prefix = Some(prefix.into());
        self
    }

    /// Preserve the original Host header instead of rewriting it to the upstream.
    pub fn preserve_host(mut self) -> Self {
        self.preserve_host = true;
        self
    }

    /// Set a total timeout for the forwarded request.
    pub fn timeout(mut self, duration: Duration) -> Self {
        self.timeout = Some(duration);
        self
    }

    /// Set a timeout for establishing a forwarded upstream connection.
    pub fn connect_timeout(mut self, duration: Duration) -> Self {
        self.connect_timeout = Some(duration);
        self
    }

    /// Set a timeout for receiving response headers from the upstream.
    ///
    /// The timer starts when the transport consumes the end of the upload
    /// source. An empty body starts the timer at the first send.
    /// Use [`Self::write_timeout`] or [`Self::timeout`] to bound a stalled
    /// request upload.
    pub fn first_byte_timeout(mut self, duration: Duration) -> Self {
        self.first_byte_timeout = Some(duration);
        self
    }

    /// Set a timeout for gaps while streaming the request body upstream.
    pub fn write_timeout(mut self, duration: Duration) -> Self {
        self.write_timeout = Some(duration);
        self
    }

    /// Set a timeout for gaps while streaming the response body downstream.
    pub fn read_timeout(mut self, duration: Duration) -> Self {
        self.read_timeout = Some(duration);
        self
    }

    /// Disable observation for this forwarded request.
    pub fn disable_observation(mut self) -> Self {
        self.observation_disabled = true;
        self
    }

    /// Supply the observer context for this forwarded request.
    pub fn observation_context(mut self, context: O::Context) -> Self {
        self.observation_context = Some(context);
        self
    }

    /// Disable automatic HTTP Message Signatures for this forwarded request.
    ///
    /// Forwarding normally uses the client's message signature configuration.
    /// Host adapters that are proxying untrusted guest requests can disable it
    /// so guest-controlled requests cannot trigger host signing material.
    pub fn without_message_signature(mut self) -> Self {
        self.sign_final_request = false;
        self
    }

    /// Set the downstream request URI used for related-request response signatures.
    ///
    /// Forwarded origin-form requests do not carry a scheme or authority. Set this
    /// to the original full downstream URI when a response signature covers
    /// related-request `@scheme`, `@authority`, or `@target-uri` components.
    /// The path and query must match the incoming request target.
    pub fn downstream_target_uri<U>(mut self, uri: U) -> Self
    where
        U: TryInto<Uri>,
        U::Error: std::fmt::Debug,
    {
        match uri.try_into() {
            Ok(u) if u.scheme().is_some() && u.authority().is_some() => {
                self.downstream_target_uri = Some(u);
            }
            Ok(_) => BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_url(
                    "forward: downstream target URI must include scheme and authority",
                ),
            ),
            Err(e) => BuilderError::set_once(
                &mut self.builder_error,
                BuilderError::invalid_url(format!("invalid downstream target URI: {e:?}")),
            ),
        }
        self
    }

    /// Force HTTP/2 prior knowledge (h2c) for this forward.
    ///
    /// Use this for gRPC upstreams over plaintext. The upstream must speak HTTP/2
    /// — this does NOT perform adaptive fallback.
    pub fn h2c(mut self) -> Self {
        self.protocol_hint = ProtocolHint::H2c;
        self
    }

    /// Try HTTP/2 prior knowledge; fall back to HTTP/1.1 if the upstream rejects it.
    ///
    /// The result is cached per-authority — subsequent requests skip the probe.
    pub fn adaptive_h2c(mut self) -> Self {
        self.protocol_hint = ProtocolHint::AdaptiveH2c;
        self
    }

    /// Add a header to the upstream request.
    pub fn header(mut self, name: impl Into<HeaderName>, value: impl Into<HeaderValue>) -> Self {
        self.extra_headers.insert(name.into(), value.into());
        self
    }

    /// Forward (copy) a named header from the incoming request to the upstream.
    ///
    /// If the header is not present on the incoming request, this is a no-op.
    pub fn forward_header(mut self, name: impl Into<HeaderName>) -> Self {
        self.forward_headers.push(name.into());
        self
    }

    /// Remove a header before forwarding to the upstream.
    pub fn remove_header(mut self, name: impl Into<HeaderName>) -> Self {
        self.remove_headers.push(name.into());
        self
    }

    /// Sign the downstream response returned by this forward operation.
    ///
    /// The signature is generated after upstream response hop-by-hop headers are
    /// stripped and after `on_response` runs, so user
    /// response mutations are covered. Related-request components (`;req`) use
    /// the incoming request as received by this builder, not the rewritten
    /// upstream request.
    pub fn response_message_signature(
        mut self,
        config: MessageSignatureConfig,
        signer: impl MessageSignatureSigner,
    ) -> Self {
        self.response_message_signature =
            Some(AutomaticMessageSignature::new(config, Arc::new(signer)));
        self
    }

    /// Generate a SHA-256 `Content-Digest` header for the downstream response.
    ///
    /// The response body is buffered up to `max_bytes` after upstream response
    /// hop-by-hop cleanup and after `on_response` runs. If
    /// the response already has `Content-Digest`, it is preserved and the body is
    /// not buffered. When combined with response message signing, digest
    /// generation runs before signing so `content-digest` can be covered.
    /// Responses that cannot carry content, such as `HEAD`, `204`, `205`, and
    /// `304`, are not assigned synthesized digest fields.
    pub fn response_content_digest(mut self, max_bytes: usize) -> Self {
        self.response_content_digest_max_bytes = Some(max_bytes);
        self
    }

    /// Marks this as an HTTP/1.1 upgrade request, preserving Connection and
    /// Upgrade headers through hop-by-hop stripping.
    ///
    /// Usually unnecessary because H1 upgrades are auto-detected from valid
    /// `Connection: upgrade` and `Upgrade` fields. This method does not invent
    /// a missing upgrade protocol; those fields must still be present.
    pub fn upgrade(mut self) -> Self {
        self.force_h1_upgrade = true;
        self.forward_headers.push(http::header::CONNECTION);
        self.forward_headers.push(http::header::UPGRADE);
        self
    }
}

impl<'a, R, C, B, O> ForwardBuilder<'a, R, C, B, O, SendMode>
where
    O: crate::observer::Observer,
{
    /// Mutate the request parts just before sending to the upstream.
    ///
    /// This is the escape hatch for any transformation not covered by other
    /// builder methods.
    pub fn on_request(
        mut self,
        f: impl FnOnce(&mut http::request::Parts) + Send + 'static,
    ) -> Self {
        self.on_request = Some(Box::new(f));
        self
    }

    /// Mutate the response before returning to the caller.
    ///
    /// Use `resp.headers_mut()`, `resp.extensions_mut()`, etc.
    pub fn on_response(mut self, f: impl FnOnce(&mut Response) + Send + 'static) -> Self {
        self.on_response = Some(Box::new(f));
        self
    }

    /// Sign the downstream response with an async signer on [`SendMode`] runtimes.
    ///
    /// The returned signing future must be [`Send`].
    pub fn response_message_signature_async(
        mut self,
        config: MessageSignatureConfig,
        signer: impl MessageSignatureAsyncSigner,
    ) -> Self {
        self.response_message_signature = Some(AutomaticMessageSignature::new_async_send(
            config,
            Arc::new(signer),
        ));
        self
    }
}

impl<'a, R: RuntimePoll, C: ConnectorSend, B, O> ForwardBuilder<'a, R, C, B, O, SendMode>
where
    O: crate::observer::Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Execute the forwarded request.
    pub async fn send(mut self) -> Result<Response, AioductError> {
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error());
        }
        let (mut parts, body) = self.request.into_parts();
        let downstream_connect_protocol = capture_downstream_connect_protocol(&mut parts)?;
        let downstream_version = parts.version;
        let downstream_method = parts.method.clone();
        let downstream_h1_upgrade_offer = hop_by_hop::h1_upgrade_offer(&parts.headers);
        let downstream_accepts_trailers =
            hop_by_hop::downstream_accepts_response_trailers(downstream_version, &parts.headers);
        let response_finalization_enabled = self.response_message_signature.is_some()
            || self.response_content_digest_max_bytes.is_some();

        let response_related_request = prepare_forward_response_related_request(
            self.response_message_signature.as_ref(),
            self.downstream_target_uri.as_ref(),
            &parts,
        )?;
        // Preserve inbound upgrade fields across the initial hop-header cleanup.
        if self.force_h1_upgrade || is_h1_upgrade_request(&parts.headers) {
            self.forward_headers.push(http::header::CONNECTION);
            self.forward_headers.push(http::header::UPGRADE);
            if hop_by_hop::is_h2c_upgrade(&parts.headers) {
                self.forward_headers
                    .push(HeaderName::from_static("http2-settings"));
            }
        }
        let upstream = self
            .upstream
            .ok_or_else(|| AioductError::InvalidUrl("forward: no upstream configured".into()))?;
        let rewritten = rewrite_for_upstream(
            &mut parts,
            ForwardRewrite {
                upstream: &upstream,
                strip_prefix: self.strip_prefix.as_deref(),
                preserve_host: self.preserve_host,
                forward_headers: &self.forward_headers,
                extra_headers: &self.extra_headers,
                remove_headers: &self.remove_headers,
            },
        )?;
        let version_before_hook = parts.version;
        if let Some(hook) = self.on_request {
            hook(&mut parts);
        }
        let version_changed_by_hook = parts.version != version_before_hook;
        if response_finalization_enabled {
            reject_response_finalization_for_tunnel_or_upgrade(&parts, self.force_h1_upgrade)?;
        }

        #[cfg(all(feature = "http3", feature = "rustls"))]
        let allow_h3 = self.client.core.h3_endpoint.is_some();
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let allow_h3 = false;

        let plan = ForwardDispatchPlan::finalize(
            &mut parts,
            &rewritten.uri,
            &rewritten.inbound_target,
            &rewritten.trailer_policy,
            self.protocol_hint,
            self.force_h1_upgrade,
            downstream_h1_upgrade_offer,
            version_changed_by_hook,
            allow_h3,
            true,
            downstream_connect_protocol.as_deref(),
            downstream_version,
            &downstream_method,
            downstream_accepts_trailers,
            self.preserve_host,
        )?;
        plan.apply(&mut parts, body.is_end_stream())?;
        validate_forward_content_length(&mut parts.headers, body.size_hint())?;
        let full_uri = plan.full_uri().clone();
        let response_header_policy = plan.response_header_policy();

        // Convert body to RequestBodySend.
        let first_byte_timeout = self.first_byte_timeout;
        let write_timeout = self.write_timeout;
        let read_timeout = self.read_timeout;
        let sign_final_request = self.sign_final_request;

        let body_replayability = BodyReplayability::for_forwarded_body(&body);
        let request_trailer_policy = plan.request_trailer_policy();

        let mut boxed_body: RequestBodySend =
            TrailerSanitizedBody::new(body, request_trailer_policy).boxed_unsync();
        if let Some(duration) = write_timeout {
            boxed_body =
                crate::timeout::WriteTimeoutBody::<_, R>::new(boxed_body, duration).boxed_unsync();
        }

        let mut request = http::Request::from_parts(parts, boxed_body);
        if body_replayability == BodyReplayability::OneShot {
            request.extensions_mut().insert(FreshConnectionRequired);
        }
        self.client.core.apply_automatic_content_digest(
            self.client.core.automatic_content_digest,
            request.headers_mut(),
            &crate::digest_fields::ContentDigestBody::Unavailable,
        )?;
        // Sign and send via execute_single_with_hint (bypasses redirects,
        // cookies, cache, decompression). Keep async signing inside the same
        // timeout budget as the forwarded dispatch.
        let client = self.client;
        let protocol_hint = plan.protocol_hint();
        let response_message_signature = self.response_message_signature;
        let response_signing_enabled = response_message_signature.is_some();
        let response_content_digest_max_bytes = self.response_content_digest_max_bytes;
        let response_processing_enabled =
            response_signing_enabled || response_content_digest_max_bytes.is_some();
        let response_request_method = request.method().clone();
        let on_response = self.on_response;
        let timeout = self.timeout.or(client.core.timeout);
        let mut observation = if self.observation_disabled {
            None
        } else {
            crate::observer::SendRequestObservationHandle::new(
                &*client.observer,
                crate::observer::RequestInfo {
                    method: &response_request_method,
                    initial_uri: &full_uri,
                },
                self.observation_context,
            )
        };
        let attempt_observer = observation
            .as_ref()
            .and_then(|observation| observation.attempt_observer());
        if let Some(counter) = observation
            .as_ref()
            .and_then(|observation| observation.attempt_counter())
        {
            request.extensions_mut().insert(counter);
        }
        if let Some(observer) = &attempt_observer {
            request.extensions_mut().insert(observer.clone());
        }
        let response_observer = observation
            .as_ref()
            .map(|observation| observation.response_observer());
        let response_request_method_for_observation = response_request_method.clone();
        // Bound the stack footprint of concurrent broker handlers. The
        // forwarding lifecycle includes dispatch and response finalization,
        // but callers should retain only one pointer per in-flight request.
        let timeouts = AttemptTimeouts::new(self.connect_timeout, timeout);
        let send_fut = Box::pin(async move {
            project_deferred_headers_for_signature(&mut request);
            if sign_final_request
                && let Some(signature) = client
                    .core
                    .prepare_final_request_signature(&full_uri, &mut request)?
            {
                let signature_headers = signature.sign_send().await?;
                signature_headers.insert_into(request.headers_mut())?;
            }
            let execution = client
                .execute_single_with_hint_send(
                    request,
                    &full_uri,
                    protocol_hint,
                    None,
                    timeouts,
                    write_timeout,
                    first_byte_timeout,
                    None,
                    sign_final_request,
                    body_replayability,
                    attempt_observer.as_ref(),
                )
                .await;
            if let (Err(error), Some(observer)) = (&execution, &attempt_observer) {
                observer.failed(observer.current_attempt(), error);
            }
            let mut resp = execution?;

            if let Some(observer) = response_observer.as_ref() {
                observer.observe_headers(crate::observer::ResponseInfo {
                    status: resp.status(),
                    version: Some(resp.version()),
                    source: crate::observer::ResponseSource::Transport,
                });
            }

            let upstream_response_version = resp.version();
            let upstream_response_status = resp.status();
            hop_by_hop::validate_inbound_response_headers(
                upstream_response_version,
                &response_request_method,
                upstream_response_status,
                resp.headers_mut(),
            )?;

            if response_processing_enabled && resp.status() == http::StatusCode::SWITCHING_PROTOCOLS
            {
                return Err(AioductError::Unsupported(
                    "automatic forward response finalization does not support HTTP/1.1 switching protocols responses"
                        .to_owned(),
                ));
            }

            resp.set_version(response_header_policy.downstream_version());

            let trailer_policy = response_header_policy.sanitize(
                resp.status(),
                resp.headers_mut(),
                Some(upstream_response_version),
            )?;
            let mut resp =
                sanitize_forward_response_body::<R>(resp, trailer_policy, read_timeout).await?;

            if let Some(hook) = on_response {
                let response_status = resp.status();
                let upgrade_selection =
                    response_header_policy.upgrade_selection(response_status, resp.headers())?;
                resp.run_hook_preserving_upgrade(hook);
                resp.set_version(response_header_policy.downstream_version());
                response_header_policy
                    .validate_response_hook_status(response_status, resp.status())?;
                response_header_policy.validate_preserved_upgrade_selection(
                    resp.status(),
                    resp.headers(),
                    upgrade_selection.as_ref(),
                )?;
                let trailer_policy =
                    response_header_policy.sanitize(resp.status(), resp.headers_mut(), None)?;
                resp =
                    sanitize_forward_response_body::<R>(resp, trailer_policy, read_timeout).await?;
            }

            let mut resp = apply_forward_response_content_digest::<R>(
                resp,
                response_content_digest_max_bytes,
                &response_request_method,
                read_timeout,
            )
            .await?;

            if let Some(signature) = response_message_signature {
                let status = resp.status();
                let prepared = if let Some(related_request) = response_related_request.as_ref() {
                    signature.prepare_request_response_headers(
                        &related_request.method,
                        &related_request.target_uri,
                        &related_request.request_target,
                        &related_request.headers,
                        status,
                        resp.headers_mut(),
                    )?
                } else {
                    signature.prepare_response_headers(status, resp.headers_mut())?
                };
                let signature_headers = prepared.sign_send().await?;
                signature_headers.insert_into(resp.headers_mut())?;
            }

            Ok(resp)
        });

        let result = if let Some(duration) = timeout {
            crate::timeout::Timeout::WithTimeout {
                future: send_fut,
                sleep: R::sleep(duration),
            }
            .await
        } else {
            send_fut.await
        };
        let mut resp = match result {
            Ok(response) => response,
            Err(error) => {
                if let Some(observation) = &mut observation {
                    observation.finish_failed(&error);
                }
                return Err(error);
            }
        };
        if let Some(observation) = &mut observation {
            let awaiting_handoff = resp.status() == http::StatusCode::SWITCHING_PROTOCOLS
                || (response_request_method_for_observation == http::Method::CONNECT
                    && resp.status().is_success());
            observation.attach_to_send_response(&mut resp, awaiting_handoff);
        }

        if let Some(duration) = read_timeout {
            resp = resp.apply_read_timeout::<R>(duration);
        }

        Ok(resp)
    }
}

fn validate_forward_content_length(
    headers: &mut HeaderMap,
    body_size: http_body::SizeHint,
) -> Result<(), AioductError> {
    let content_length =
        crate::message_framing::normalize_content_length(headers, "forwarded request")?;
    if let (Some(content_length), Some(exact)) = (content_length, body_size.exact())
        && content_length != exact
    {
        return Err(AioductError::InvalidHeader(format!(
            "forwarded request body length {exact} does not match Content-Length {content_length}"
        )));
    }
    Ok(())
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use crate::client::HttpEngineSend;
    use crate::runtime::tokio_rt::{TcpConnector, TokioRuntime};

    fn test_client() -> HttpEngineSend<TokioRuntime, TcpConnector> {
        HttpEngineSend::new()
    }

    fn dummy_request(path: &str) -> http::Request<http_body_util::Empty<Bytes>> {
        http::Request::builder()
            .uri(path)
            .header(http::header::HOST, "downstream.test")
            .body(http_body_util::Empty::new())
            .unwrap()
    }

    #[test]
    fn strip_prefix_sets_field() {
        let client = test_client();
        let req = dummy_request("/api/users");
        let builder = ForwardBuilder::new(&client, req).strip_prefix("/api");
        assert_eq!(builder.strip_prefix.as_deref(), Some("/api"));
    }

    #[test]
    fn preserve_host_sets_flag() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).preserve_host();
        assert!(builder.preserve_host);
    }

    #[test]
    fn timeout_sets_duration() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).timeout(Duration::from_secs(5));
        assert_eq!(builder.timeout, Some(Duration::from_secs(5)));
    }

    #[test]
    fn phase_timeouts_set_fields() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req)
            .connect_timeout(Duration::from_secs(1))
            .first_byte_timeout(Duration::from_secs(2))
            .write_timeout(Duration::from_secs(3))
            .read_timeout(Duration::from_secs(4));
        assert_eq!(builder.connect_timeout, Some(Duration::from_secs(1)));
        assert_eq!(builder.first_byte_timeout, Some(Duration::from_secs(2)));
        assert_eq!(builder.write_timeout, Some(Duration::from_secs(3)));
        assert_eq!(builder.read_timeout, Some(Duration::from_secs(4)));
    }

    #[test]
    fn without_message_signature_clears_signing_flag() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).without_message_signature();
        assert!(!builder.sign_final_request);
    }

    #[test]
    fn header_adds_to_extra_headers() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req)
            .header(http::header::ACCEPT, HeaderValue::from_static("text/html"));
        assert_eq!(builder.extra_headers.get("accept").unwrap(), "text/html");
    }

    #[test]
    fn forward_header_adds_to_list() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).forward_header(http::header::AUTHORIZATION);
        assert_eq!(builder.forward_headers.len(), 1);
        assert_eq!(builder.forward_headers[0], http::header::AUTHORIZATION);
    }

    #[test]
    fn remove_header_adds_to_list() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).remove_header(http::header::COOKIE);
        assert_eq!(builder.remove_headers.len(), 1);
        assert_eq!(builder.remove_headers[0], http::header::COOKIE);
    }

    #[test]
    fn upstream_sets_uri() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).upstream("http://backend:8080");
        assert_eq!(
            builder.upstream.unwrap().to_string(),
            "http://backend:8080/"
        );
    }

    #[test]
    fn h2c_sets_protocol_hint() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).h2c();
        assert_eq!(builder.protocol_hint, ProtocolHint::H2c);
    }

    #[test]
    fn adaptive_h2c_sets_protocol_hint() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).adaptive_h2c();
        assert_eq!(builder.protocol_hint, ProtocolHint::AdaptiveH2c);
    }

    #[test]
    fn upgrade_pushes_connection_and_upgrade_headers() {
        let client = test_client();
        let req = dummy_request("/ws");
        let builder = ForwardBuilder::new(&client, req).upgrade();
        assert!(builder.force_h1_upgrade);
        assert_eq!(builder.forward_headers.len(), 2);
        assert_eq!(builder.forward_headers[0], http::header::CONNECTION);
        assert_eq!(builder.forward_headers[1], http::header::UPGRADE);
    }

    #[test]
    fn h1_upgrade_detection_requires_connection_upgrade_token() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::UPGRADE, HeaderValue::from_static("h2c"));
        assert!(!is_h1_upgrade_request(&headers));

        headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("keep-alive"),
        );
        assert!(!is_h1_upgrade_request(&headers));

        headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        assert!(is_h1_upgrade_request(&headers));
    }

    #[test]
    fn on_request_hook_is_set() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).on_request(|_parts| {});
        assert!(builder.on_request.is_some());
    }

    #[test]
    fn on_response_hook_is_set() {
        let client = test_client();
        let req = dummy_request("/path");
        let builder = ForwardBuilder::new(&client, req).on_response(|_resp| {});
        assert!(builder.on_response.is_some());
    }

    #[test]
    fn chained_builder() {
        let client = test_client();
        let req = dummy_request("/api/users?page=1");
        let builder = ForwardBuilder::new(&client, req)
            .upstream("http://backend:8080")
            .strip_prefix("/api")
            .preserve_host()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(1))
            .first_byte_timeout(Duration::from_secs(2))
            .write_timeout(Duration::from_secs(3))
            .read_timeout(Duration::from_secs(4))
            .without_message_signature()
            .h2c()
            .header(
                http::header::ACCEPT,
                HeaderValue::from_static("application/json"),
            )
            .forward_header(http::header::AUTHORIZATION)
            .remove_header(http::header::COOKIE);

        assert!(builder.upstream.is_some());
        assert_eq!(builder.strip_prefix.as_deref(), Some("/api"));
        assert!(builder.preserve_host);
        assert_eq!(builder.timeout, Some(Duration::from_secs(30)));
        assert_eq!(builder.connect_timeout, Some(Duration::from_secs(1)));
        assert_eq!(builder.first_byte_timeout, Some(Duration::from_secs(2)));
        assert_eq!(builder.write_timeout, Some(Duration::from_secs(3)));
        assert_eq!(builder.read_timeout, Some(Duration::from_secs(4)));
        assert!(!builder.sign_final_request);
        assert_eq!(builder.protocol_hint, ProtocolHint::H2c);
        assert_eq!(builder.extra_headers.len(), 1);
        assert_eq!(builder.forward_headers.len(), 1);
        assert_eq!(builder.remove_headers.len(), 1);
    }

    #[tokio::test]
    async fn send_without_upstream_returns_error() {
        let client = test_client();
        let req = dummy_request("/path");
        let result = ForwardBuilder::new(&client, req).send().await;
        assert!(result.is_err());
        match result.unwrap_err() {
            AioductError::InvalidUrl(msg) => assert!(msg.contains("no upstream")),
            other => panic!("expected InvalidUrl, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn send_with_upstream_no_authority_returns_error() {
        let client = test_client();
        let req = dummy_request("/path");
        let result = ForwardBuilder::new(&client, req)
            .upstream("/just-a-path")
            .send()
            .await;
        match result.unwrap_err() {
            AioductError::InvalidUrl(msg) => assert!(msg.contains("upstream has no authority")),
            other => panic!("expected InvalidUrl, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn send_with_invalid_upstream_returns_recorded_error() {
        let client = test_client();
        let req = dummy_request("/path");
        let result = ForwardBuilder::new(&client, req)
            .upstream("http://bad host")
            .send()
            .await;
        match result.unwrap_err() {
            AioductError::InvalidUrl(msg) => assert!(msg.contains("invalid forward upstream")),
            other => panic!("expected InvalidUrl, got: {other:?}"),
        }
    }

    #[test]
    fn debug_formats_forward_builder_without_header_values() {
        let client = test_client();
        let req = http::Request::builder()
            .uri("/secret-path")
            .header(http::header::AUTHORIZATION, "Bearer super-secret-token")
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        let builder = ForwardBuilder::new(&client, req).upstream("http://127.0.0.1:8080");
        let rendered = format!("{builder:?}");
        assert!(rendered.contains("ForwardBuilder"), "{rendered}");
        assert!(rendered.contains("/secret-path"), "{rendered}");
        assert!(!rendered.contains("super-secret-token"), "{rendered}");
    }
}
