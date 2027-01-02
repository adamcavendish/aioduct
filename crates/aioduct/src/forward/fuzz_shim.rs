//! Thin internal re-export and forwarding facade for forward fuzz targets.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use http::header::HeaderMap;
use http::{Extensions, Method, StatusCode, Uri, Version};
use http_body::{Body, SizeHint};

use crate::body::BoxBodySend;
use crate::client::{FreshConnectionRequired, HttpEngine};
use crate::error::AioductError;
use crate::message_signatures::AutomaticMessageSignature;
use crate::mode::{BoxRuntimeBody, ExecutionMode, SendMode};
use crate::observer::Observer;
use crate::response::{Response, ResponseBody};
use crate::runtime::RuntimeCompletion;

pub use super::ForwardBuilder;
pub use super::dispatch_plan::{
    DeferredForwardFraming, DeferredForwardTarget, DeferredForwardTrailers, DeferredTe,
    ForwardDispatchPlan, ForwardH3Policy, ForwardRewrite, ForwardRewriteResult,
    capture_downstream_connect_protocol, rewrite_for_upstream,
};
pub use super::hop_by_hop::{
    H1UpgradeOffer, HeaderProtocol, ResponseBodyPolicy, ResponseHeaderPolicy, deferred_te,
    downstream_accepts_response_trailers, h1_upgrade_offer, is_h1_upgrade, is_h2c_upgrade,
    restore_h1_te_trailers, sanitize_request, validate_final_request_headers,
    validate_inbound_request_headers, validate_inbound_response_headers,
};
pub use super::request_target::{
    HostField, InboundRequestTarget, single_host_field, validate_authority,
    validate_connect_authority, validate_h2_authority_and_host,
};
pub use super::scheme::{canonical_http_scheme, canonicalize_http_uri, default_port};
pub use super::trailer_policy::{TrailerPolicy, connection_options};

/// Opaque fuzz wrapper around private `PreparedForwardRequest`.
pub struct FuzzPreparedForward<M: ExecutionMode> {
    pub request: http::Request<M::BoxBody>,
    pub full_uri: Uri,
    finalizer: super::ForwardResponseFinalizer<M>,
}

impl<M: ExecutionMode> FuzzPreparedForward<M> {
    pub async fn finalize<R: RuntimeCompletion>(
        self,
        resp: Response<ResponseBody<M>>,
    ) -> Result<Response<ResponseBody<M>>, AioductError> {
        self.finalizer.finalize::<R>(resp).await
    }
}

/// Response hook closure type for standalone forward finalization fuzzing.
pub type FuzzResponseHook = Box<dyn FnOnce(&mut Response) + Send + 'static>;
/// Boxed future returned by [`finalize_forward_response`].
pub type FuzzFinalizeFuture =
    Pin<Box<dyn Future<Output = Result<Response<ResponseBody<SendMode>>, AioductError>> + 'static>>;

/// Inputs for standalone `ForwardResponseFinalizer::finalize`.
pub struct FuzzFinalizerArgs {
    pub request_method: Method,
    pub response_header_policy: ResponseHeaderPolicy,
    pub response_related_request: Option<(Method, Uri, Uri, HeaderMap)>,
    pub response_message_signature: Option<AutomaticMessageSignature>,
    pub response_content_digest_max_bytes: Option<usize>,
    pub on_response: Option<FuzzResponseHook>,
    pub read_timeout: Option<Duration>,
}

pub fn finalize_forward_response<R: RuntimeCompletion>(
    args: FuzzFinalizerArgs,
    resp: Response<ResponseBody<SendMode>>,
) -> FuzzFinalizeFuture {
    let related =
        args.response_related_request
            .map(|(method, target_uri, request_target, headers)| {
                super::ForwardResponseRelatedRequest {
                    method,
                    target_uri,
                    request_target,
                    headers,
                }
            });
    let finalizer = super::ForwardResponseFinalizer::<SendMode> {
        request_method: args.request_method,
        response_header_policy: args.response_header_policy,
        response_related_request: related,
        response_message_signature: args.response_message_signature,
        response_content_digest_max_bytes: args.response_content_digest_max_bytes,
        on_response: args.on_response,
        read_timeout: args.read_timeout,
    };
    Box::pin(finalizer.finalize::<R>(resp))
}

pub fn forward_builder_new<'a, R, C, B, O: Observer, M: ExecutionMode>(
    client: &'a HttpEngine<R, C, O, M>,
    request: http::Request<B>,
) -> ForwardBuilder<'a, R, C, B, O, M> {
    ForwardBuilder::new(client, request)
}

#[allow(private_bounds)]
pub fn prepare_forward_send<R, C, B, O>(
    builder: ForwardBuilder<'_, R, C, B, O, SendMode>,
    h3_policy: ForwardH3Policy,
) -> Result<FuzzPreparedForward<SendMode>, AioductError>
where
    R: RuntimeCompletion,
    O: Observer,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    SendMode: BoxRuntimeBody<R>,
{
    let p = builder.prepare_request(h3_policy, |b| Box::pin(b))?;
    Ok(FuzzPreparedForward {
        request: p.request,
        full_uri: p.full_uri,
        finalizer: p.finalizer,
    })
}

pub fn new_trailer_sanitized_body<B>(
    inner: B,
    policy: TrailerPolicy,
) -> impl Body<Data = B::Data, Error = AioductError>
where
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    super::TrailerSanitizedBody::new(inner, policy)
}

pub fn is_forward_awaiting_handoff(m: &Method, s: StatusCode) -> bool {
    super::is_forward_awaiting_handoff(m, s)
}

pub fn response_has_no_content(m: &Method, s: StatusCode) -> bool {
    super::response_has_no_content(m, s)
}

pub fn forward_content_digest_limit(
    max: Option<usize>,
    h: &HeaderMap,
    m: &Method,
    s: StatusCode,
) -> Option<usize> {
    super::forward_content_digest_limit(max, h, m, s)
}

pub fn validate_forward_content_length(
    h: &mut HeaderMap,
    sz: SizeHint,
) -> Result<(), AioductError> {
    super::validate_forward_content_length(h, sz)
}

pub fn reject_response_finalization_for_tunnel_or_upgrade(
    p: &http::request::Parts,
    u: bool,
) -> Result<(), AioductError> {
    super::reject_response_finalization_for_tunnel_or_upgrade(p, u)
}

pub fn semantic_inbound_request_target(
    p: &http::request::Parts,
    t: &InboundRequestTarget,
) -> Result<Uri, AioductError> {
    super::semantic_inbound_request_target(p, t)
}

pub fn semantic_inbound_target_uri(
    p: &http::request::Parts,
    t: &InboundRequestTarget,
) -> Result<Uri, AioductError> {
    super::semantic_inbound_target_uri(p, t)
}

pub fn ensure_downstream_target_matches_request(dt: &Uri, rt: &Uri) -> Result<(), AioductError> {
    super::ensure_downstream_target_matches_request(dt, rt)
}

pub fn prepare_forward_response_related_request(
    sig: Option<&AutomaticMessageSignature>,
    dt: Option<&Uri>,
    p: &http::request::Parts,
) -> Result<bool, AioductError> {
    super::prepare_forward_response_related_request(sig, dt, p).map(|o| o.is_some())
}

pub fn project_deferred_headers_for_signature<B>(
    r: &mut http::Request<B>,
) -> Result<(), AioductError> {
    super::project_deferred_headers_for_signature(r)
}

pub async fn sign_final_forward_request_for_engine<R, C, O: Observer>(
    e: &HttpEngine<R, C, O, SendMode>,
    u: &Uri,
    r: &mut http::Request<BoxBodySend>,
    s: bool,
) -> Result<(), AioductError> {
    super::sign_final_forward_request::<SendMode>(&e.inner.core, u, r, s).await
}

pub async fn sanitize_forward_response_body<R: RuntimeCompletion, M: ExecutionMode>(
    r: Response<ResponseBody<M>>,
    p: ResponseBodyPolicy,
    t: Option<Duration>,
) -> Result<Response<ResponseBody<M>>, AioductError> {
    super::sanitize_forward_response_body::<R, M>(r, p, t).await
}

pub async fn apply_forward_response_content_digest<R: RuntimeCompletion, M: ExecutionMode>(
    r: Response<ResponseBody<M>>,
    max: Option<usize>,
    m: &Method,
    t: Option<Duration>,
) -> Result<Response<ResponseBody<M>>, AioductError> {
    super::apply_forward_response_content_digest::<R, M>(r, max, m, t).await
}

pub fn has_fresh_connection_required(ext: &Extensions) -> bool {
    ext.get::<FreshConnectionRequired>().is_some()
}

pub fn response_from_box_send(
    status: StatusCode,
    version: Version,
    headers: HeaderMap,
    body: BoxBodySend,
    url: Uri,
) -> Option<Response<ResponseBody<SendMode>>> {
    let mut b = http::Response::builder().status(status).version(version);
    if let Some(h) = b.headers_mut() {
        *h = headers;
    }
    b.body(ResponseBody::from_boxed(body))
        .ok()
        .map(|inner| Response::new(inner, url))
}
