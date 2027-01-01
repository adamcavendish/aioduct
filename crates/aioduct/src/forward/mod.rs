//! Request forwarding for proxy/gateway use cases.

pub(crate) mod dispatch_plan;
mod driver;
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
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

use crate::client::{BodyReplayability, FreshConnectionRequired, HttpEngine, HttpEngineCore};
use crate::error::AioductError;
use crate::h2_h3_field_policy::concatenate_cookie_headers;
use crate::message_signatures::{
    AutomaticMessageSignature, MessageSignatureConfig, MessageSignatureSigner,
};
use crate::mode::{BoxRuntimeBody, ExecutionMode, SendMode};
use crate::pool::ProtocolHint;
use crate::response::{Response, ResponseBody};
use crate::runtime::RuntimeCompletion;

pub(crate) use hop_by_hop::SanitizedForwardResponseBody;

use dispatch_plan::{
    ForwardDispatchPlan, ForwardRewrite, capture_downstream_connect_protocol, rewrite_for_upstream,
};
use hop_by_hop::ResponseHeaderPolicy;

#[derive(Clone)]
struct ForwardResponseRelatedRequest {
    method: http::Method,
    target_uri: Uri,
    request_target: Uri,
    headers: HeaderMap,
}

fn is_h1_upgrade_request(headers: &HeaderMap) -> bool {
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

pub(crate) fn validate_connect_authority(
    authority: &http::uri::Authority,
) -> Result<(), AioductError> {
    request_target::validate_connect_authority(authority)
}

pub(crate) fn restore_h1_te_trailers(headers: &mut HeaderMap) {
    hop_by_hop::restore_h1_te_trailers(headers);
}

fn project_deferred_headers_for_signature<B>(
    request: &mut http::Request<B>,
) -> Result<(), AioductError> {
    if let Some(deferred_te) = request
        .extensions()
        .get::<dispatch_plan::DeferredTe>()
        .copied()
    {
        deferred_te.project_for_signature(request.headers_mut());
    }
    if request
        .extensions()
        .get::<dispatch_plan::DeferredForwardFraming>()
        .is_some()
    {
        // Canonicalize split Cookie fields before RFC 9421 signing on
        // negotiated forwards so HTTP/1.x wire concatenation matches the
        // signed field value identically (and remains semantically equivalent
        // on HTTP/2 and HTTP/3 per RFC 9113 §8.2.3).
        concatenate_cookie_headers(request.headers_mut())?;
    }
    Ok(())
}

async fn sanitize_forward_response_body<R: RuntimeCompletion, M: ExecutionMode>(
    response: Response<ResponseBody<M>>,
    policy: hop_by_hop::ResponseBodyPolicy,
    read_timeout: Option<Duration>,
) -> Result<Response<ResponseBody<M>>, AioductError> {
    let eager_validate = policy.eager_validate_before_handoff();
    let response = response.map_body(|body| {
        ResponseBody::from_boxed(M::box_sanitized_forward(SanitizedForwardResponseBody::new(
            body, policy,
        )))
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

pin_project_lite::pin_project! {
    struct TrailerSanitizedBody<B> {
        #[pin]
        inner: B,
        policy: trailer_policy::TrailerPolicy,
    }
}

impl<B> TrailerSanitizedBody<B> {
    fn new(inner: B, policy: trailer_policy::TrailerPolicy) -> Self {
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
                    let boxed: Box<dyn std::error::Error + Send + Sync> = error.into();
                    let error = match boxed.downcast::<AioductError>() {
                        Ok(error) => *error,
                        Err(other) => AioductError::BodyStream {
                            message: format_error_chain(other.as_ref()),
                        },
                    };
                    return Poll::Ready(Some(Err(error)));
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

fn format_error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut current = error.source();
    while let Some(cause) = current {
        let part = cause.to_string();
        if !part.is_empty() && !message.contains(&part) {
            if !message.is_empty() {
                message.push_str(": ");
            }
            message.push_str(&part);
        }
        current = cause.source();
    }
    message
}

fn reject_response_finalization_for_tunnel_or_upgrade(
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

fn prepare_forward_response_related_request(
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

async fn apply_forward_response_content_digest<R: RuntimeCompletion, M: ExecutionMode>(
    resp: Response<ResponseBody<M>>,
    max_bytes: Option<usize>,
    request_method: &http::Method,
    read_timeout: Option<Duration>,
) -> Result<Response<ResponseBody<M>>, AioductError> {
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
    crate::digest_fields::insert_sha256_content_digest(resp.headers_mut(), &body);
    Ok(resp)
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
/// [`LocalMode`](crate::mode::LocalMode) on completion-based runtimes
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
    builder_error: Option<AioductError>,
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
            Err(e) => AioductError::set_once(
                &mut self.builder_error,
                AioductError::InvalidUrl(format!("invalid forward upstream: {e:?}")),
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
    /// This overrides the client's connection timeout, including when waiting
    /// for peer SETTINGS on a reused cleartext connection.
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
            Ok(_) => AioductError::set_once(
                &mut self.builder_error,
                AioductError::InvalidUrl(
                    "forward: downstream target URI must include scheme and authority".into(),
                ),
            ),
            Err(e) => AioductError::set_once(
                &mut self.builder_error,
                AioductError::InvalidUrl(format!("invalid downstream target URI: {e:?}")),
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

    /// Probe a cleartext upstream for HTTP/2 and fall back to HTTP/1.1 on rejection.
    ///
    /// Use only with out-of-band knowledge of upstream HTTP/2 support
    /// (RFC 9113 §3.3). Results are scoped to the route and endpoint. The
    /// connection timeout includes waiting for peer SETTINGS on reuse.
    /// HTTPS retains normal ALPN and HTTP/3 selection without this probe or wait.
    /// Selecting a probe on a Unix socket returns [`AioductError::Unsupported`]
    /// before dialing.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ForwardH3Policy {
    Disabled,
    #[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
    Enabled,
    #[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
    Strict,
}

impl ForwardH3Policy {
    #[inline]
    pub(super) const fn allows_h3(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    #[inline]
    pub(super) const fn is_strict_h3(self) -> bool {
        #[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
        {
            matches!(self, Self::Strict)
        }
        #[cfg(not(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz")))]
        {
            let _ = self;
            false
        }
    }
}

impl ForwardH3Policy {
    pub(super) fn from_engine<R, C, O: crate::observer::Observer, M: ExecutionMode>(
        client: &crate::client::HttpEngine<R, C, O, M>,
    ) -> Self {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        {
            match client.inner.core.h3_mode {
                crate::http3::Http3Mode::Strict => Self::Strict,
                crate::http3::Http3Mode::AltSvc | crate::http3::Http3Mode::Prefer => Self::Enabled,
                crate::http3::Http3Mode::Disabled => Self::Disabled,
            }
        }
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        {
            let _ = client;
            Self::Disabled
        }
    }
}

struct PreparedForwardRequest<'a, R, C, M: ExecutionMode> {
    client: &'a crate::client::HttpEngineInner<R, C, M>,
    request: http::Request<M::BoxBody>,
    full_uri: Uri,
    protocol_hint: ProtocolHint,
    body_replayability: BodyReplayability,
    finalizer: ForwardResponseFinalizer<M>,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    first_byte_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    sign_final_request: bool,
    observation: Option<crate::observer::RequestObservationHandle>,
}

struct ForwardResponseFinalizer<M: ExecutionMode> {
    request_method: http::Method,
    response_header_policy: ResponseHeaderPolicy,
    response_related_request: Option<ForwardResponseRelatedRequest>,
    response_message_signature: Option<AutomaticMessageSignature>,
    response_content_digest_max_bytes: Option<usize>,
    on_response: Option<M::ForwardResponseHook>,
    read_timeout: Option<Duration>,
}

impl<M: ExecutionMode> ForwardResponseFinalizer<M> {
    async fn finalize<R: RuntimeCompletion>(
        self,
        mut resp: Response<ResponseBody<M>>,
    ) -> Result<Response<ResponseBody<M>>, AioductError> {
        let Self {
            request_method,
            response_header_policy,
            response_related_request,
            response_message_signature,
            response_content_digest_max_bytes,
            on_response,
            read_timeout,
        } = self;

        let response_processing_enabled =
            response_message_signature.is_some() || response_content_digest_max_bytes.is_some();
        let upstream_response_version = resp.version();
        let upstream_response_status = resp.status();
        hop_by_hop::validate_inbound_response_headers(
            upstream_response_version,
            &request_method,
            upstream_response_status,
            resp.headers_mut(),
        )?;

        if response_processing_enabled && resp.status() == http::StatusCode::SWITCHING_PROTOCOLS {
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
            sanitize_forward_response_body::<R, M>(resp, trailer_policy, read_timeout).await?;

        if let Some(hook) = on_response {
            let response_status = resp.status();
            let upgrade_selection =
                response_header_policy.upgrade_selection(response_status, resp.headers())?;
            M::run_forward_response_hook(hook, &mut resp);
            resp.set_version(response_header_policy.downstream_version());
            response_header_policy.validate_response_hook_status(response_status, resp.status())?;
            response_header_policy.validate_preserved_upgrade_selection(
                resp.status(),
                resp.headers(),
                upgrade_selection.as_ref(),
            )?;
            let trailer_policy =
                response_header_policy.sanitize(resp.status(), resp.headers_mut(), None)?;
            resp =
                sanitize_forward_response_body::<R, M>(resp, trailer_policy, read_timeout).await?;
        }
        drop(response_header_policy);

        let mut resp = apply_forward_response_content_digest::<R, M>(
            resp,
            response_content_digest_max_bytes,
            &request_method,
            read_timeout,
        )
        .await?;
        drop(request_method);

        if let Some(signature) = response_message_signature {
            let prepared = {
                let status = resp.status();
                if let Some(related_request) = response_related_request {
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
                }
            };
            drop(signature);
            let signature_headers = prepared.sign_for_mode::<M>().await?;
            signature_headers.insert_into(resp.headers_mut())?;
        }

        Ok(resp)
    }
}

async fn sign_final_forward_request<M: ExecutionMode>(
    core: &HttpEngineCore<M::BoxBody>,
    full_uri: &Uri,
    request: &mut http::Request<M::BoxBody>,
    sign_final_request: bool,
) -> Result<(), AioductError> {
    if !sign_final_request || core.message_signature.is_none() {
        return Ok(());
    }
    project_deferred_headers_for_signature(request)?;
    if let Some(signature) = core.prepare_final_request_signature(full_uri, request)? {
        let signature_headers = signature.sign_for_mode::<M>().await?;
        signature_headers.insert_into(request.headers_mut())?;
    }
    Ok(())
}

fn is_forward_awaiting_handoff(request_method: &http::Method, status: http::StatusCode) -> bool {
    status == http::StatusCode::SWITCHING_PROTOCOLS
        || (*request_method == http::Method::CONNECT && status.is_success())
}

impl<'a, R, C, B, O, M> ForwardBuilder<'a, R, C, B, O, M>
where
    R: RuntimeCompletion,
    O: crate::observer::Observer,
    M: ExecutionMode,
    B: Body<Data = Bytes> + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    fn prepare_request(
        mut self,
        h3_policy: ForwardH3Policy,
        box_body: impl FnOnce(TrailerSanitizedBody<B>) -> M::BoxBody,
    ) -> Result<PreparedForwardRequest<'a, R, C, M>, AioductError>
    where
        M: BoxRuntimeBody<R>,
    {
        if let Some(error) = self.builder_error.take() {
            return Err(error);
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
            M::run_forward_request_hook(hook, &mut parts);
        }
        let version_changed_by_hook = parts.version != version_before_hook;
        if response_finalization_enabled {
            reject_response_finalization_for_tunnel_or_upgrade(&parts, self.force_h1_upgrade)?;
        }

        let plan = ForwardDispatchPlan::finalize(
            &mut parts,
            &rewritten.uri,
            &rewritten.inbound_target,
            &rewritten.trailer_policy,
            self.protocol_hint,
            self.force_h1_upgrade,
            downstream_h1_upgrade_offer,
            version_changed_by_hook,
            h3_policy,
            true,
            downstream_connect_protocol.as_deref(),
            downstream_version,
            &downstream_method,
            downstream_accepts_trailers,
            self.preserve_host,
        )?;
        plan.apply(&mut parts, body.is_end_stream())?;
        validate_forward_content_length(&mut parts.headers, body.size_hint())?;
        #[cfg(unix)]
        if plan.is_negotiated() {
            // Unix sockets are cleartext even for HTTPS URIs. Check the negotiated
            // preference before HTTPS normalization, but not a fixed egress.
            self.client
                .inner
                .core
                .validate_h2c_transport(self.protocol_hint)?;
        }
        let full_uri = plan.full_uri().clone();
        let response_header_policy = plan.response_header_policy();
        let body_replayability = BodyReplayability::for_forwarded_body(&body);
        let request_trailer_policy = plan.request_trailer_policy();

        let mut boxed_body = box_body(TrailerSanitizedBody::new(body, request_trailer_policy));
        if let Some(duration) = self.write_timeout {
            boxed_body = M::box_write_timeout(crate::timeout::WriteTimeoutBody::<_, R>::new(
                boxed_body, duration,
            ));
        }

        let mut request = http::Request::from_parts(parts, boxed_body);
        if body_replayability == BodyReplayability::OneShot {
            request.extensions_mut().insert(FreshConnectionRequired);
        }
        self.client.inner.core.apply_automatic_content_digest(
            self.client.inner.core.automatic_content_digest,
            request.headers_mut(),
            &crate::digest_fields::ContentDigestBody::Unavailable,
        )?;

        let request_method = request.method().clone();
        let timeout = self.timeout.or(self.client.inner.core.timeout);
        let observation = if self.observation_disabled {
            None
        } else {
            crate::observer::RequestObservationHandle::new_with_precision(
                &*self.client.observer,
                self.client.inner.timing_precision,
                crate::observer::RequestInfo {
                    method: &request_method,
                    initial_uri: &full_uri,
                },
                self.observation_context,
            )
        };
        Ok(PreparedForwardRequest {
            client: &self.client.inner,
            request,
            full_uri,
            protocol_hint: plan.protocol_hint(),
            body_replayability,
            finalizer: ForwardResponseFinalizer {
                request_method,
                response_header_policy,
                response_related_request,
                response_message_signature: self.response_message_signature,
                response_content_digest_max_bytes: self.response_content_digest_max_bytes,
                on_response: self.on_response,
                read_timeout: self.read_timeout,
            },
            timeout,
            connect_timeout: self
                .connect_timeout
                .or(self.client.inner.default_connect_timeout()),
            first_byte_timeout: self.first_byte_timeout,
            write_timeout: self.write_timeout,
            sign_final_request: self.sign_final_request,
            observation,
        })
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn trailer_sanitized_body_preserves_aioduct_error_and_formats_foreign_error_chain() {
        #[derive(Debug, thiserror::Error)]
        #[error("inner foreign cause")]
        struct InnerForeign;

        #[derive(Debug, thiserror::Error)]
        #[error("outer foreign error")]
        struct OuterForeign(#[source] InnerForeign);

        struct SingleErrorBody<E>(Option<E>);
        impl<E: Unpin> http_body::Body for SingleErrorBody<E> {
            type Data = Bytes;
            type Error = E;

            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
                Poll::Ready(self.0.take().map(Err))
            }
        }

        let mut cx = Context::from_waker(std::task::Waker::noop());

        let mut aioduct_body = TrailerSanitizedBody::new(
            SingleErrorBody(Some(AioductError::ReadTimeout)),
            trailer_policy::TrailerPolicy::default(),
        );
        let preserved = match std::pin::Pin::new(&mut aioduct_body).poll_frame(&mut cx) {
            Poll::Ready(Some(Err(err))) => err,
            other => panic!("expected preserved AioductError, got {other:?}"),
        };
        assert_eq!(preserved, AioductError::ReadTimeout);

        let mut foreign_body = TrailerSanitizedBody::new(
            SingleErrorBody(Some(OuterForeign(InnerForeign))),
            trailer_policy::TrailerPolicy::default(),
        );
        let mapped = match std::pin::Pin::new(&mut foreign_body).poll_frame(&mut cx) {
            Poll::Ready(Some(Err(err))) => err,
            other => panic!("expected mapped BodyStream error, got {other:?}"),
        };
        assert_eq!(
            mapped,
            AioductError::BodyStream {
                message: "outer foreign error: inner foreign cause".to_owned(),
            }
        );
    }
}
