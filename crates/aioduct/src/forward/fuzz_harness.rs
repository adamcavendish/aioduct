use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http::header::{
    CONNECTION, CONTENT_LENGTH, COOKIE, HOST, HeaderMap, HeaderName, HeaderValue, TE, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
};
use http::{Method, Request, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{Empty, Full};
use hyper::rt::{Read, ReadBufCursor, Write};

use crate::body::BoxBodySend;
use crate::client::{FreshConnectionRequired, HttpEngineBuilder};
use crate::digest_fields::{CONTENT_DIGEST, has_content_digest, verify_sha256_content_digest};
use crate::error::AioductError;
use crate::h2_h3_field_policy::{FieldDirection, is_forbidden_trailer_field};
use crate::message_signatures::{
    AutomaticMessageSignature, MessageSignatureBase, MessageSignatureComponent,
    MessageSignatureConfig, MessageSignatureSigner,
};
use crate::mode::{LocalMode, SendMode};
use crate::observer::{
    AttemptEvent, Interest, NoopConnectionObservation, NoopObserver, Observer, RequestBodyEvent,
    RequestFinish, RequestFinishReason, RequestInfo, RequestObservation, ResponseHeaders,
};
use crate::pool::ProtocolHint;
use crate::response::{Response, ResponseBody};
use crate::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
    TransportLifetime,
};
use crate::sha256;

use super::dispatch_plan::{
    DeferredForwardFraming, DeferredForwardTarget, DeferredForwardTrailers, DeferredTe,
    ForwardDispatchPlan, ForwardRewrite, capture_downstream_connect_protocol, rewrite_for_upstream,
};
use super::hop_by_hop::{
    self, HeaderProtocol, ResponseHeaderPolicy, downstream_accepts_response_trailers,
    h1_upgrade_offer, is_h1_upgrade, is_h2c_upgrade, sanitize_request,
    validate_final_request_headers, validate_inbound_request_headers,
    validate_inbound_response_headers,
};
use super::request_target::{
    HostField, InboundRequestTarget, single_host_field, validate_authority,
    validate_connect_authority, validate_h2_authority_and_host,
};
use super::scheme::{canonical_http_scheme, canonicalize_http_uri, default_port};
use super::trailer_policy::{TrailerPolicy, connection_options};
use super::{
    ForwardBuilder, ForwardH3Policy, ForwardResponseFinalizer, TrailerSanitizedBody,
    apply_forward_response_content_digest, ensure_downstream_target_matches_request,
    forward_content_digest_limit, is_forward_awaiting_handoff, is_full_uri, is_h1_upgrade_request,
    path_and_query_or_root, prepare_forward_response_related_request,
    project_deferred_headers_for_signature, reject_response_finalization_for_tunnel_or_upgrade,
    response_has_no_content, restore_h1_te_trailers, sanitize_forward_response_body,
    semantic_inbound_request_target, semantic_inbound_target_uri, sign_final_forward_request,
    validate_final_forward_request_headers, validate_forward_content_length,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzHeaderProtocol {
    Negotiated,
    Http10,
    Http11,
    Http2,
    Http3,
}

impl From<FuzzHeaderProtocol> for HeaderProtocol {
    fn from(value: FuzzHeaderProtocol) -> Self {
        match value {
            FuzzHeaderProtocol::Negotiated => Self::Negotiated,
            FuzzHeaderProtocol::Http10 => Self::Http10,
            FuzzHeaderProtocol::Http11 => Self::Http11,
            FuzzHeaderProtocol::Http2 => Self::Http2,
            FuzzHeaderProtocol::Http3 => Self::Http3,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzProtocolHint {
    Auto,
    AutoHttp1,
    Http1,
    Http2,
    H2c,
    AdaptiveH2c,
    Http3,
}

impl From<FuzzProtocolHint> for ProtocolHint {
    fn from(value: FuzzProtocolHint) -> Self {
        match value {
            FuzzProtocolHint::Auto => Self::Auto,
            FuzzProtocolHint::AutoHttp1 => Self::AutoHttp1,
            FuzzProtocolHint::Http1 => Self::Http1,
            FuzzProtocolHint::Http2 => Self::Http2,
            FuzzProtocolHint::H2c => Self::H2c,
            FuzzProtocolHint::AdaptiveH2c => Self::AdaptiveH2c,
            FuzzProtocolHint::Http3 => Self::Http3,
        }
    }
}

/// Exercise `hop_by_hop` + `trailer_policy` on forwarded request headers & trailers
/// and verify RFC 9110/9112/9113/9114 sanitization invariants.
pub fn check_forward_request_headers_and_trailers(
    inbound_version: Version,
    egress_protocol: FuzzHeaderProtocol,
    mut headers: HeaderMap,
    h1_upgrade_request: bool,
    downstream_accepts_trailers: bool,
    request_trailers: HeaderMap,
    selected_egress_version: Version,
) {
    let proto: HeaderProtocol = egress_protocol.into();
    let _ = downstream_accepts_response_trailers(inbound_version, &headers);
    let _ = is_h1_upgrade(&headers);
    let _ = is_h2c_upgrade(&headers);
    let _ = h1_upgrade_offer(&headers);
    let _ = hop_by_hop::deferred_te(&headers, downstream_accepts_trailers);

    let mut inbound_copy = headers.clone();
    let _ = validate_inbound_request_headers(inbound_version, &mut inbound_copy);

    let nominated = connection_options(&headers);
    let Ok(mut policy) = sanitize_request(
        &mut headers,
        proto,
        h1_upgrade_request,
        downstream_accepts_trailers,
    ) else {
        return;
    };

    // Static hop-by-hop headers (other than controlled Upgrade/TE/Connection/HTTP2-Settings)
    // must never survive request sanitization.
    for forbidden in [
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "transfer-encoding",
    ] {
        assert!(
            !headers.contains_key(forbidden),
            "static hop-by-hop header `{forbidden}` survived request sanitization: {headers:?}"
        );
    }

    // Connection-nominated headers (other than controlled exceptions) must be stripped.
    // On HTTP/1.1 egress, `sanitize_request` legitimately regenerates controlled
    // `Connection` options (`TE` and/or `upgrade` / `http2-settings`) after stripping
    // all inbound `Connection` values.
    let regenerated_h1_connection =
        proto == HeaderProtocol::Http11 && (h1_upgrade_request || headers.contains_key(TE));
    for name in &nominated {
        let controlled = *name == TE
            || (*name == CONNECTION && regenerated_h1_connection)
            || (h1_upgrade_request && (*name == UPGRADE || name.as_str() == "http2-settings"));
        if !controlled {
            assert!(
                !headers.contains_key(name),
                "Connection-nominated header `{name}` survived request sanitization: {headers:?}"
            );
        }
    }
    if headers.contains_key(CONNECTION) {
        assert!(
            regenerated_h1_connection,
            "unexpected Connection header survived request sanitization: {headers:?}"
        );
        for opt in connection_options(&headers) {
            let allowed = (opt == TE && headers.contains_key(TE))
                || (h1_upgrade_request && (opt == UPGRADE || opt.as_str() == "http2-settings"));
            assert!(
                allowed,
                "uncontrolled Connection option `{opt}` survived request sanitization: {headers:?}"
            );
        }
    }

    if !h1_upgrade_request {
        assert!(
            !headers.contains_key(UPGRADE),
            "Upgrade survived non-upgrade request sanitization: {headers:?}"
        );
        assert!(
            !headers.contains_key("http2-settings"),
            "HTTP2-Settings survived non-upgrade request sanitization: {headers:?}"
        );
    }

    if matches!(proto, HeaderProtocol::Http2 | HeaderProtocol::Http3) {
        assert!(
            !headers.contains_key(CONNECTION),
            "Connection survived H2/H3 request sanitization: {headers:?}"
        );
        assert!(
            !headers.contains_key(UPGRADE),
            "Upgrade survived H2/H3 request sanitization: {headers:?}"
        );
        for te in headers.get_all(TE) {
            assert_eq!(
                te.as_bytes(),
                b"trailers",
                "H2/H3 TE must be canonical `trailers`, got {te:?}"
            );
        }
    }

    // Exercise TrailerPolicy declaration sanitization + trailer frame sanitization.
    let mut decl_headers = headers.clone();
    policy.sanitize_declaration(&mut decl_headers);
    for value in decl_headers.get_all(TRAILER) {
        if let Ok(text) = value.to_str() {
            for item in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(name) = HeaderName::from_bytes(item.as_bytes()) {
                    assert!(
                        !is_forbidden_trailer_field(FieldDirection::Request, &name),
                        "forbidden request trailer `{name}` survived Trailer declaration sanitization"
                    );
                    assert!(
                        !policy.connection_names().contains(&name),
                        "Connection-nominated `{name}` survived Trailer declaration sanitization"
                    );
                }
            }
        }
    }

    // Exercise deferred/version selection and trailer frame sanitization.
    policy.defer_to_connection(&decl_headers);
    policy.select_for_version(selected_egress_version);
    if let Ok(Some(frame)) = policy.sanitize_frame(Frame::<Bytes>::trailers(request_trailers))
        && let Ok(trailers) = frame.into_trailers()
    {
        assert!(
            selected_egress_version != Version::HTTP_10,
            "trailers must not survive for {selected_egress_version:?}"
        );
        for name in trailers.keys() {
            assert!(
                !is_forbidden_trailer_field(FieldDirection::Request, name),
                "forbidden request trailer `{name}` survived sanitize_frame"
            );
            assert!(
                !policy.connection_names().contains(name),
                "Connection-nominated trailer `{name}` survived sanitize_frame"
            );
        }
    }

    let mut final_copy = headers;
    let _ = validate_final_request_headers(selected_egress_version, &mut final_copy);
}

/// Exercise `ResponseHeaderPolicy` + `ResponseBodyPolicy` + `TrailerPolicy` on
/// forwarded response headers, data chunks, and trailers.
#[allow(clippy::too_many_arguments)]
pub fn check_forward_response_headers_and_body(
    downstream_protocol: FuzzHeaderProtocol,
    source_version: Option<Version>,
    request_method: Method,
    status: StatusCode,
    mut headers: HeaderMap,
    downstream_accepts_trailers: bool,
    upgrade_offer_headers: Option<HeaderMap>,
    hook_status: StatusCode,
    chunks: Vec<Bytes>,
    response_trailers: HeaderMap,
) {
    let proto: HeaderProtocol = downstream_protocol.into();
    let offer = upgrade_offer_headers.as_ref().and_then(h1_upgrade_offer);
    let policy = ResponseHeaderPolicy::new(
        proto,
        request_method.clone(),
        downstream_accepts_trailers,
        offer,
    );

    if let Some(src_ver) = source_version {
        let mut inbound_copy = headers.clone();
        let _ =
            validate_inbound_response_headers(src_ver, &request_method, status, &mut inbound_copy);
    }
    let _ = policy.validate_response_hook_status(status, hook_status);

    let nominated = connection_options(&headers);
    let Ok(mut body_policy) = policy.sanitize(status, &mut headers, source_version) else {
        return;
    };

    for forbidden in [
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
    ] {
        assert!(
            !headers.contains_key(forbidden),
            "static hop-by-hop response header `{forbidden}` survived sanitization: {headers:?}"
        );
    }

    if status != StatusCode::SWITCHING_PROTOCOLS {
        assert!(
            !headers.contains_key(UPGRADE),
            "Upgrade survived non-101 response sanitization: {headers:?}"
        );
        assert!(
            !headers.contains_key(CONNECTION),
            "Connection survived non-101 response sanitization: {headers:?}"
        );
        for name in &nominated {
            if *name != TRANSFER_ENCODING && *name != CONTENT_LENGTH {
                assert!(
                    !headers.contains_key(name),
                    "Connection-nominated response header `{name}` survived sanitization: {headers:?}"
                );
            }
        }
    }

    if matches!(proto, HeaderProtocol::Http2 | HeaderProtocol::Http3) {
        assert!(
            !headers.contains_key(CONNECTION),
            "Connection survived H2/H3 response sanitization"
        );
        assert!(
            !headers.contains_key(UPGRADE),
            "Upgrade survived H2/H3 response sanitization"
        );
        assert!(
            !headers.contains_key(TRANSFER_ENCODING),
            "Transfer-Encoding survived H2/H3 response sanitization"
        );
    }

    if let Ok(selection) = policy.upgrade_selection(status, &headers) {
        let _ = policy.validate_preserved_upgrade_selection(status, &headers, selection.as_ref());
    }

    let bodyless = request_method == Method::HEAD
        || status.is_informational()
        || matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
        )
        || (request_method == Method::CONNECT && status.is_success());

    let mut failed = false;
    for chunk in chunks {
        let non_empty = !chunk.is_empty();
        let res = body_policy.sanitize_frame(Frame::data(chunk));
        if bodyless && non_empty {
            assert!(
                res.is_err(),
                "bodyless response ({request_method} {status}) accepted non-empty payload frame"
            );
            failed = true;
            break;
        }
        if res.is_err() {
            failed = true;
            break;
        }
    }

    if !failed {
        let trailer_res = body_policy.sanitize_frame(Frame::<Bytes>::trailers(response_trailers));
        if let Ok(Some(frame)) = trailer_res
            && let Ok(trailers) = frame.into_trailers()
        {
            assert!(
                !bodyless,
                "bodyless response ({request_method} {status}) must not forward trailers"
            );
            assert!(
                proto != HeaderProtocol::Http10,
                "response trailers must not survive for {proto:?}"
            );
            if proto == HeaderProtocol::Http11 {
                assert!(
                    downstream_accepts_trailers,
                    "H1.1 response trailers must not survive when downstream did not negotiate TE: trailers"
                );
            }
            for name in trailers.keys() {
                assert!(
                    !is_forbidden_trailer_field(FieldDirection::Response, name),
                    "forbidden response trailer `{name}` survived sanitize_frame"
                );
            }
        }
        let _ = body_policy.finish();
        let _ = body_policy.is_end_stream(true);
        let _ = body_policy.size_hint(http_body::SizeHint::new());
        let _ = body_policy.eager_validate_before_handoff();
    }
}

/// Exercise `request_target` + `scheme` primitives directly on raw/structured inputs.
pub fn check_request_target_and_scheme(
    method: Method,
    version: Version,
    uri: Uri,
    headers: HeaderMap,
    connect_protocol: Option<crate::Protocol>,
) {
    if let Some(scheme) = uri.scheme() {
        let _ = canonical_http_scheme(scheme);
        let _ = default_port(Some(scheme));
    }
    let _ = canonicalize_http_uri(uri.clone());

    if let Some(authority) = uri.authority() {
        let _ = validate_authority(authority);
        if validate_connect_authority(authority).is_ok() {
            assert!(
                authority.port_u16().is_some(),
                "validate_connect_authority accepted authority without port: {authority}"
            );
            assert!(
                !authority.as_str().contains('@'),
                "validate_connect_authority accepted authority with userinfo: {authority}"
            );
        }
    }
    let _ = validate_h2_authority_and_host(&uri, &headers);

    let host_result = single_host_field(&headers);
    if headers.get_all(HOST).iter().count() > 1 {
        assert!(
            host_result.is_err(),
            "duplicate Host headers must be rejected"
        );
    }

    let mut builder = Request::builder()
        .method(method.clone())
        .version(version)
        .uri(uri.clone());
    if let Some(h) = builder.headers_mut() {
        *h = headers;
    }
    if let Ok(mut req) = builder.body(()) {
        if let Some(proto) = connect_protocol {
            req.extensions_mut().insert(proto);
        }
        let (parts, ()) = req.into_parts();
        let captured = InboundRequestTarget::capture(&parts);
        if version == Version::HTTP_11 && matches!(host_result, Ok(HostField::Missing)) {
            assert!(
                captured.is_err(),
                "HTTP/1.1 request missing Host must be rejected"
            );
        }
        if uri.path() == "*" && method != Method::OPTIONS {
            assert!(
                captured.is_err(),
                "asterisk target must be rejected for non-OPTIONS method {method}"
            );
        }
        if uri.path() == "*" && uri.query().is_some() {
            assert!(
                captured.is_err(),
                "asterisk target with query must be rejected"
            );
        }
    }
}

/// Optional `on_request` mutation to simulate user hooks between rewrite and dispatch plan.
#[derive(Clone, Debug)]
pub struct FuzzHookMutation {
    pub override_uri: Option<Uri>,
    pub override_method: Option<Method>,
    pub override_version: Option<Version>,
    pub extra_headers: HeaderMap,
    pub override_connect_protocol: Option<Option<crate::Protocol>>,
}

/// Exercise the complete Sans-IO `rewrite_for_upstream` -> hook -> `ForwardDispatchPlan::finalize`
/// -> `apply` -> deferred extensions pipeline and assert protocol/security invariants.
#[allow(clippy::too_many_arguments)]
pub fn check_forward_dispatch_pipeline(
    method: Method,
    version: Version,
    uri: Uri,
    headers: HeaderMap,
    downstream_connect_protocol: Option<crate::Protocol>,
    upstream: Uri,
    strip_prefix: Option<String>,
    preserve_host: bool,
    forward_headers: Vec<HeaderName>,
    extra_headers: HeaderMap,
    remove_headers: Vec<HeaderName>,
    requested_hint: FuzzProtocolHint,
    force_h1_upgrade: bool,
    allow_h3: bool,
    allow_extended_connect: bool,
    body_is_end_stream: bool,
    hook: Option<FuzzHookMutation>,
    deferred_version: Version,
) -> Result<(), AioductError> {
    let mut builder = Request::builder().method(method).version(version).uri(uri);
    if let Some(h) = builder.headers_mut() {
        *h = headers;
    }
    let Ok(mut req) = builder.body(()) else {
        return Ok(());
    };
    if let Some(proto) = downstream_connect_protocol {
        req.extensions_mut().insert(proto);
    }

    let (mut parts, ()) = req.into_parts();
    let downstream_version = parts.version;
    let downstream_method = parts.method.clone();
    let downstream_accepts_trailers =
        downstream_accepts_response_trailers(downstream_version, &parts.headers);
    let downstream_h1_upgrade_offer = h1_upgrade_offer(&parts.headers);
    let captured_connect_protocol = capture_downstream_connect_protocol(&mut parts)?;

    let rewritten = rewrite_for_upstream(
        &mut parts,
        ForwardRewrite {
            upstream: &upstream,
            strip_prefix: strip_prefix.as_deref(),
            preserve_host,
            forward_headers: &forward_headers,
            extra_headers: &extra_headers,
            remove_headers: &remove_headers,
        },
    )?;

    let version_before_hook = parts.version;
    let has_hook = hook.is_some();
    if let Some(hook) = hook {
        if let Some(new_uri) = hook.override_uri {
            parts.uri = new_uri;
        }
        if let Some(new_method) = hook.override_method {
            parts.method = new_method;
        }
        if let Some(new_version) = hook.override_version {
            parts.version = new_version;
        }
        for (k, v) in hook.extra_headers {
            if let Some(name) = k {
                parts.headers.insert(name, v);
            }
        }
        if let Some(proto_change) = hook.override_connect_protocol {
            parts.extensions.remove::<crate::Protocol>();
            if let Some(proto) = proto_change {
                parts.extensions.insert(proto);
            }
        }
    }
    let version_changed_by_hook = parts.version != version_before_hook;

    let h3_policy = if !allow_h3 {
        super::ForwardH3Policy::Disabled
    } else if has_hook {
        super::ForwardH3Policy::Preferred
    } else {
        super::ForwardH3Policy::Enabled
    };
    let plan = ForwardDispatchPlan::finalize(
        &mut parts,
        &rewritten.uri,
        &rewritten.inbound_target,
        &rewritten.trailer_policy,
        requested_hint.into(),
        force_h1_upgrade,
        downstream_h1_upgrade_offer,
        version_changed_by_hook,
        h3_policy,
        allow_extended_connect,
        captured_connect_protocol.as_deref(),
        downstream_version,
        &downstream_method,
        downstream_accepts_trailers,
        preserve_host,
    )?;

    // Protocol & security invariants on finalized plan.
    let hint = plan.protocol_hint();
    if !allow_h3 {
        assert_ne!(
            hint,
            ProtocolHint::Http3,
            "plan selected Http3 while allow_h3 == false"
        );
    }
    if hint == ProtocolHint::H2c {
        assert_eq!(
            plan.full_uri().scheme_str(),
            Some("http"),
            "H2c plan must target http scheme, got {}",
            plan.full_uri()
        );
    }
    assert!(
        matches!(plan.full_uri().scheme_str(), Some("http" | "https")),
        "final full_uri must have canonical http/https scheme: {}",
        plan.full_uri()
    );
    assert!(
        plan.full_uri().authority().is_some(),
        "final full_uri must carry an authority: {}",
        plan.full_uri()
    );
    if parts.method == Method::CONNECT && hint == ProtocolHint::Http3 {
        assert!(
            allow_h3 && plan.full_uri().scheme_str() == Some("https"),
            "HTTP/3 CONNECT requires allow_h3 and HTTPS upstream"
        );
    }

    let _ = plan.response_header_policy();
    let _ = plan.request_trailer_policy();
    plan.apply(&mut parts, body_is_end_stream)?;

    // Exercise deferred protocol adapters if attached.
    let mut final_req = Request::from_parts(parts, ());
    if let Some(deferred_te) = final_req.extensions().get::<DeferredTe>().copied() {
        deferred_te.project_for_signature(final_req.headers_mut());
    }
    if let Some(deferred_target) = final_req
        .extensions()
        .get::<DeferredForwardTarget>()
        .cloned()
    {
        deferred_target.apply(&mut final_req, deferred_version);
    }
    if let Some(deferred_framing) = final_req
        .extensions()
        .get::<DeferredForwardFraming>()
        .copied()
    {
        let _ = deferred_framing.apply(final_req.headers_mut(), deferred_version);
    }
    if let Some(deferred_trailers) = final_req
        .extensions()
        .get::<DeferredForwardTrailers>()
        .cloned()
    {
        deferred_trailers.apply(deferred_version);
    }

    Ok(())
}

// ── Deterministic HMAC-SHA256 signer (zero RNG / wall-clock surprises) ──────

const FUZZ_FIXED_EPOCH_SECS: u64 = 1_700_000_000;
const FUZZ_HMAC_KEY: &[u8] = b"aioduct-forward-fuzz-hmac-key-v1";
const MAX_VIRTUAL_ELAPSED_NS: u64 = 1_000_000_000_000;
const MAX_POLL_ROUNDS: usize = 1_024;
const MAX_DRAIN_FRAMES: usize = 16;

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = sha256::compute(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK_LEN + message.len());
    for byte in key_block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256::compute(&inner);

    let mut outer = Vec::with_capacity(BLOCK_LEN + inner_hash.len());
    for byte in key_block {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256::compute(&outer)
}

#[derive(Clone, Copy)]
struct DeterministicHmacSigner;

impl MessageSignatureSigner for DeterministicHmacSigner {
    fn sign(&self, signature_base: &[u8]) -> Result<Vec<u8>, AioductError> {
        Ok(hmac_sha256(FUZZ_HMAC_KEY, signature_base).to_vec())
    }
}

fn deterministic_sig_config(label: &str, mode: u8) -> Option<MessageSignatureConfig> {
    let mut cfg = MessageSignatureConfig::new(label)
        .ok()?
        .created(FUZZ_FIXED_EPOCH_SECS)
        .algorithm("hmac-sha256")
        .key_id("fuzz-key-1");
    cfg = match mode % 5 {
        0 => cfg.component(MessageSignatureComponent::method()),
        1 => cfg.component(MessageSignatureComponent::status()),
        2 => cfg
            .component(MessageSignatureComponent::status())
            .component(MessageSignatureComponent::header(HeaderName::from_static(
                CONTENT_DIGEST,
            ))),
        3 => cfg
            .component(MessageSignatureComponent::status())
            .component(MessageSignatureComponent::method().related_request())
            .component(MessageSignatureComponent::path().related_request()),
        _ => cfg
            .component(MessageSignatureComponent::status())
            .component(MessageSignatureComponent::method().related_request())
            .component(MessageSignatureComponent::scheme().related_request())
            .component(MessageSignatureComponent::authority().related_request())
            .component(MessageSignatureComponent::target_uri().related_request()),
    };
    Some(cfg)
}

fn deterministic_trailer_sig_config(label: &str) -> Option<MessageSignatureConfig> {
    Some(
        MessageSignatureConfig::new(label)
            .ok()?
            .created(FUZZ_FIXED_EPOCH_SECS)
            .component(
                MessageSignatureComponent::header(HeaderName::from_static("x-tr")).trailer(),
            ),
    )
}

// ── Self-contained deterministic single-threaded runtime (no fake.rs) ───────

type BoxSendTask = Pin<Box<dyn Future<Output = ()> + Send>>;
type BoxLocalTask = Pin<Box<dyn Future<Output = ()>>>;

struct FuzzClockState {
    base: Instant,
    elapsed_ns: u64,
    next_timer_id: u64,
    timers: BTreeMap<(u64, u64), Waker>,
    never_timers: usize,
    send_tasks: VecDeque<BoxSendTask>,
    local_tasks: VecDeque<BoxLocalTask>,
}

thread_local! {
    static FUZZ_CLOCK: RefCell<Option<FuzzClockState>> = const { RefCell::new(None) };
}

struct ClockGuard {
    previous: Option<FuzzClockState>,
}

impl ClockGuard {
    fn enter() -> Self {
        let fresh = FuzzClockState {
            base: Instant::now(),
            elapsed_ns: 0,
            next_timer_id: 0,
            timers: BTreeMap::new(),
            never_timers: 0,
            send_tasks: VecDeque::new(),
            local_tasks: VecDeque::new(),
        };
        let previous = FUZZ_CLOCK.with(|slot| slot.borrow_mut().replace(fresh));
        Self { previous }
    }

    fn next_deadline_ns(&self) -> Option<u64> {
        FUZZ_CLOCK.with(|slot| {
            slot.borrow()
                .as_ref()
                .and_then(|s| s.timers.first_key_value().map(|(&(d, _), _)| d))
        })
    }

    fn advance_to(&self, target_ns: u64) {
        let wakers = FUZZ_CLOCK.with(|slot| {
            let mut wakers = Vec::new();
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.elapsed_ns = state.elapsed_ns.max(target_ns).min(MAX_VIRTUAL_ELAPSED_NS);
                let now_ns = state.elapsed_ns;
                while let Some((&(deadline_ns, id), _)) = state.timers.first_key_value() {
                    if deadline_ns > now_ns {
                        break;
                    }
                    if let Some(waker) = state.timers.remove(&(deadline_ns, id)) {
                        wakers.push(waker);
                    }
                }
            }
            wakers
        });
        for waker in wakers {
            waker.wake();
        }
    }

    fn poll_tasks_once(&self) -> bool {
        let (send_batch, local_batch) = FUZZ_CLOCK.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return (VecDeque::new(), VecDeque::new());
            };
            (
                std::mem::take(&mut state.send_tasks),
                std::mem::take(&mut state.local_tasks),
            )
        });
        let had_any = !send_batch.is_empty() || !local_batch.is_empty();
        let mut cx = Context::from_waker(Waker::noop());
        let mut keep_send = VecDeque::new();
        for mut task in send_batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                keep_send.push_back(task);
            }
        }
        let mut keep_local = VecDeque::new();
        for mut task in local_batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                keep_local.push_back(task);
            }
        }
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                let new_send = std::mem::take(&mut state.send_tasks);
                state.send_tasks = keep_send;
                state.send_tasks.extend(new_send);
                let new_local = std::mem::take(&mut state.local_tasks);
                state.local_tasks = keep_local;
                state.local_tasks.extend(new_local);
            }
        });
        had_any
    }

    fn drive<F: Future>(&self, future: F) -> Option<F::Output> {
        let mut pinned = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..MAX_POLL_ROUNDS {
            self.poll_tasks_once();
            if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
                return Some(out);
            }
            let _ = self.poll_tasks_once();
            if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
                return Some(out);
            }
            if let Some(deadline_ns) = self.next_deadline_ns() {
                self.advance_to(deadline_ns);
            }
        }
        None
    }

    fn drain_tasks(&self) {
        for _ in 0..16 {
            if !self.poll_tasks_once() {
                break;
            }
        }
    }
}

impl Drop for ClockGuard {
    fn drop(&mut self) {
        FUZZ_CLOCK.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

fn fuzz_now() -> Instant {
    FUZZ_CLOCK.with(|slot| {
        let borrow = slot.borrow();
        let Some(state) = borrow.as_ref() else {
            return Instant::now();
        };
        state
            .base
            .checked_add(Duration::from_nanos(state.elapsed_ns))
            .unwrap_or(state.base)
    })
}

fn fuzz_sleep(duration: Duration) -> FuzzSleep {
    FUZZ_CLOCK.with(|slot| {
        let borrow = slot.borrow();
        let Some(state) = borrow.as_ref() else {
            return FuzzSleep::at(0);
        };
        let Ok(delta_ns) = u64::try_from(duration.as_nanos()) else {
            return FuzzSleep::never();
        };
        match state.elapsed_ns.checked_add(delta_ns) {
            Some(deadline_ns) if deadline_ns <= MAX_VIRTUAL_ELAPSED_NS => {
                FuzzSleep::at(deadline_ns)
            }
            _ => FuzzSleep::never(),
        }
    })
}

#[derive(Clone, Copy)]
enum SleepTarget {
    At(u64),
    Never,
}

struct FuzzSleep {
    target: SleepTarget,
    registered_id: Option<u64>,
    registered_never: bool,
}

impl FuzzSleep {
    fn at(deadline_ns: u64) -> Self {
        Self {
            target: SleepTarget::At(deadline_ns),
            registered_id: None,
            registered_never: false,
        }
    }

    fn never() -> Self {
        Self {
            target: SleepTarget::Never,
            registered_id: None,
            registered_never: false,
        }
    }
}

impl Future for FuzzSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        FUZZ_CLOCK.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return Poll::Ready(());
            };
            match this.target {
                SleepTarget::At(deadline_ns) => {
                    if state.elapsed_ns >= deadline_ns {
                        if let Some(id) = this.registered_id.take() {
                            state.timers.remove(&(deadline_ns, id));
                        }
                        return Poll::Ready(());
                    }
                    let id = match this.registered_id {
                        Some(id) => id,
                        None => {
                            let id = state.next_timer_id;
                            state.next_timer_id = state.next_timer_id.wrapping_add(1);
                            this.registered_id = Some(id);
                            id
                        }
                    };
                    state.timers.insert((deadline_ns, id), cx.waker().clone());
                    Poll::Pending
                }
                SleepTarget::Never => {
                    if !this.registered_never {
                        this.registered_never = true;
                        state.never_timers = state.never_timers.saturating_add(1);
                    }
                    Poll::Pending
                }
            }
        })
    }
}

impl Drop for FuzzSleep {
    fn drop(&mut self) {
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                match self.target {
                    SleepTarget::At(deadline_ns) => {
                        if let Some(id) = self.registered_id.take() {
                            state.timers.remove(&(deadline_ns, id));
                        }
                    }
                    SleepTarget::Never => {
                        if self.registered_never {
                            self.registered_never = false;
                            state.never_timers = state.never_timers.saturating_sub(1);
                        }
                    }
                }
            }
        });
    }
}

struct FuzzPollRuntime;

impl RuntimeCompletion for FuzzPollRuntime {
    type Mode = SendMode;
    type Sleep = FuzzSleep;

    fn now() -> Instant {
        fuzz_now()
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(FUZZ_FIXED_EPOCH_SECS)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        fuzz_sleep(duration)
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        fuzz_sleep(deadline.saturating_duration_since(fuzz_now()))
    }

    fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
        Err(AioductError::Unsupported(
            "fuzz poll runtime drives futures synchronously".to_owned(),
        ))
    }
}

impl RuntimePoll for FuzzPollRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.send_tasks.push_back(Box::pin(future));
            }
        });
    }
}

struct FuzzLocalRuntime;

impl RuntimeCompletion for FuzzLocalRuntime {
    type Mode = LocalMode;
    type Sleep = FuzzSleep;

    fn now() -> Instant {
        fuzz_now()
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(FUZZ_FIXED_EPOCH_SECS)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        fuzz_sleep(duration)
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        fuzz_sleep(deadline.saturating_duration_since(fuzz_now()))
    }

    fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
        Err(AioductError::Unsupported(
            "fuzz local runtime drives futures synchronously".to_owned(),
        ))
    }
}

impl RuntimeLocal for FuzzLocalRuntime {
    fn spawn_local<F: Future<Output = ()> + 'static>(future: F) {
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.local_tasks.push_back(Box::pin(future));
            }
        });
    }
}

// ── In-memory HTTP/1.1 stub transport (modeled on chunk_download/driver.rs) ─

struct StubDisposal(Option<TransportLifetime>);

impl Drop for StubDisposal {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(lifetime) = self.0.take()
        {
            lifetime.finish(Ok(()));
        }
    }
}

struct StubTcpTransport<S> {
    stream: S,
    _disposal: StubDisposal,
}

impl<S> StubTcpTransport<S> {
    fn connected(result: io::Result<S>, lifetime: TransportLifetime) -> io::Result<Self> {
        match result {
            Ok(stream) => Ok(Self {
                stream,
                _disposal: StubDisposal(Some(lifetime)),
            }),
            Err(error) => {
                lifetime.finish(Ok(()));
                Err(error)
            }
        }
    }
}

impl<S: Read + Unpin> Read for StubTcpTransport<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: Write + Unpin> Write for StubTcpTransport<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl<S: SocketConfig> SocketConfig for StubTcpTransport<S> {
    fn set_keepalive(&self, t: Duration, i: Option<Duration>, r: Option<u32>) -> io::Result<()> {
        self.stream.set_keepalive(t, i, r)
    }
}

struct FullAioductBody(Full<Bytes>);

impl Body for FullAioductBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.0)
            .poll_frame(cx)
            .map(|opt| opt.map(|res| res.map_err(|never| match never {})))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.0.size_hint()
    }
}

fn box_full_send(bytes: Bytes) -> BoxBodySend {
    Box::pin(FullAioductBody(Full::new(bytes)))
}

fn box_empty_send() -> BoxBodySend {
    box_full_send(Bytes::new())
}

#[derive(Clone)]
struct ForwardStubPlan {
    steps: VecDeque<StubStep>,
    connect_fail: bool,
}

#[derive(Clone)]
enum StubStep {
    WaitHeaders,
    Bytes(Bytes),
    Pending,
    Error,
}

struct ForwardStubStream {
    steps: VecDeque<StubStep>,
    written: Vec<u8>,
    read_waker: Option<Waker>,
    chunk_limit: usize,
}

impl ForwardStubStream {
    fn new(steps: VecDeque<StubStep>, chunk_limit: usize) -> Self {
        Self {
            steps,
            written: Vec::new(),
            read_waker: None,
            chunk_limit: chunk_limit.max(1),
        }
    }
}

impl Read for ForwardStubStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let chunk_limit = self.chunk_limit;
        loop {
            match self.steps.front_mut() {
                Some(StubStep::WaitHeaders) => {
                    if self.written.windows(4).any(|w| w == b"\r\n\r\n") {
                        self.steps.pop_front();
                        continue;
                    }
                    self.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(StubStep::Bytes(chunk)) => {
                    let n = chunk.len().min(buf.remaining()).min(chunk_limit);
                    let part = chunk.split_to(n);
                    buf.put_slice(&part);
                    if chunk.is_empty() {
                        self.steps.pop_front();
                    }
                    return Poll::Ready(Ok(()));
                }
                Some(StubStep::Pending) => {
                    self.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(StubStep::Error) => {
                    self.steps.pop_front();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "fuzz upstream read error",
                    )));
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl Write for ForwardStubStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.extend_from_slice(buf);
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl SocketConfig for ForwardStubStream {
    fn set_keepalive(&self, _: Duration, _: Option<Duration>, _: Option<u32>) -> io::Result<()> {
        Ok(())
    }
}

struct LocalForwardStubStream {
    inner: ForwardStubStream,
    _local: PhantomData<Rc<()>>,
}

impl Read for LocalForwardStubStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl Write for LocalForwardStubStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl SocketConfig for LocalForwardStubStream {
    fn set_keepalive(&self, t: Duration, i: Option<Duration>, r: Option<u32>) -> io::Result<()> {
        self.inner.set_keepalive(t, i, r)
    }
}

#[derive(Clone)]
struct ForwardStubConnector {
    plan: ForwardStubPlan,
    chunk_limit: usize,
}

impl ConnectorSend for ForwardStubConnector {
    type Stream = StubTcpTransport<ForwardStubStream>;

    async fn connect(
        &self,
        _: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        if self.plan.connect_fail {
            lifetime.finish(Ok(()));
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "fuzz upstream refused",
            ));
        }
        StubTcpTransport::connected(
            Ok(ForwardStubStream::new(
                self.plan.steps.clone(),
                self.chunk_limit,
            )),
            lifetime,
        )
    }
}

#[derive(Clone)]
struct LocalForwardStubConnector {
    plan: ForwardStubPlan,
    chunk_limit: usize,
    _local: Rc<()>,
}

impl ConnectorLocal for LocalForwardStubConnector {
    type Stream = StubTcpTransport<LocalForwardStubStream>;

    async fn connect(
        &self,
        _: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        if self.plan.connect_fail {
            lifetime.finish(Ok(()));
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "fuzz upstream refused",
            ));
        }
        let inner = ForwardStubStream::new(self.plan.steps.clone(), self.chunk_limit);
        StubTcpTransport::connected(
            Ok(LocalForwardStubStream {
                inner,
                _local: PhantomData,
            }),
            lifetime,
        )
    }
}

#[derive(Default)]
struct ObsState {
    begins: usize,
    finishes: Vec<RequestFinishReasonKind>,
    headers_seen: usize,
    attempt_failures: usize,
    body_events: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestFinishReasonKind {
    Ended,
    Failed,
    ConsumerAbandoned,
    ExecutionAbandoned,
    HandedOff,
}

#[derive(Clone, Default)]
struct ForwardFuzzObserver(Arc<Mutex<ObsState>>);

struct ForwardFuzzObsHandle(Arc<Mutex<ObsState>>);

impl Observer for ForwardFuzzObserver {
    type Context = u32;
    type Observation = ForwardFuzzObsHandle;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }

    fn begin(&self, _info: RequestInfo<'_>, _ctx: Option<u32>) -> (Interest, Self::Observation) {
        if let Ok(mut state) = self.0.lock() {
            state.begins = state.begins.saturating_add(1);
        }
        (
            Interest::ATTEMPT
                | Interest::REQUEST_BODY
                | Interest::RESPONSE_HEADERS
                | Interest::REQUEST_FINISH,
            ForwardFuzzObsHandle(self.0.clone()),
        )
    }
}

impl RequestObservation for ForwardFuzzObsHandle {
    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        if matches!(event, AttemptEvent::Failed { .. })
            && let Ok(mut state) = self.0.lock()
        {
            state.attempt_failures = state.attempt_failures.saturating_add(1);
        }
    }

    fn on_request_body(&self, event: &RequestBodyEvent<'_>) {
        if matches!(event, RequestBodyEvent::Ended { .. })
            && let Ok(mut state) = self.0.lock()
        {
            state.body_events = state.body_events.saturating_add(1);
        }
    }

    fn on_response_headers(&self, _event: &ResponseHeaders) {
        if let Ok(mut state) = self.0.lock() {
            state.headers_seen = state.headers_seen.saturating_add(1);
        }
    }

    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        let kind = match event.reason {
            RequestFinishReason::Ended => RequestFinishReasonKind::Ended,
            RequestFinishReason::Failed { .. } => RequestFinishReasonKind::Failed,
            RequestFinishReason::ConsumerAbandoned => RequestFinishReasonKind::ConsumerAbandoned,
            RequestFinishReason::ExecutionAbandoned => RequestFinishReasonKind::ExecutionAbandoned,
            RequestFinishReason::HandedOff => RequestFinishReasonKind::HandedOff,
        };
        if let Ok(mut state) = self.0.lock() {
            state.finishes.push(kind);
        }
    }
}

struct LocalBody {
    inner: Full<Bytes>,
    _local: PhantomData<Rc<()>>,
}

impl Body for LocalBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

struct ScriptedTrailerBody {
    frames: VecDeque<Result<Frame<Bytes>, TrailerBodyErr>>,
    declared_hint: SizeHint,
}

#[derive(Debug, thiserror::Error)]
#[error("inner foreign cause")]
struct InnerForeignErr;

#[derive(Debug, thiserror::Error)]
#[error("outer foreign error")]
struct OuterForeignErr(#[source] InnerForeignErr);

enum TrailerBodyErr {
    Aioduct(AioductError),
    Foreign,
}

impl Body for ScriptedTrailerBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.frames.pop_front() {
            Some(Ok(frame)) => Poll::Ready(Some(Ok(frame))),
            Some(Err(TrailerBodyErr::Aioduct(err))) => Poll::Ready(Some(Err(Box::new(err)))),
            Some(Err(TrailerBodyErr::Foreign)) => {
                Poll::Ready(Some(Err(Box::new(OuterForeignErr(InnerForeignErr)))))
            }
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.frames.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        self.declared_hint
    }
}

struct OneShotSendBody {
    chunks: VecDeque<Bytes>,
    stalled: bool,
    woken: bool,
}

impl Body for OneShotSendBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.stalled && !self.woken {
            self.woken = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(self.chunks.pop_front().map(|b| Ok(Frame::data(b))))
    }

    fn is_end_stream(&self) -> bool {
        self.chunks.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::new()
    }
}

// ── Track 1: forward/mod.rs internals ───────────────────────────────────────

/// Structured configuration for exercising `forward/mod.rs` internals.
#[derive(Clone, Debug)]
pub struct FuzzModSpec {
    pub method: Method,
    pub version: Version,
    pub uri: Uri,
    pub headers: HeaderMap,
    pub upstream_raw: String,
    pub strip_prefix: Option<String>,
    pub preserve_host: bool,
    pub downstream_target_raw: Option<String>,
    pub use_h2c: bool,
    pub use_adaptive_h2c: bool,
    pub use_upgrade: bool,
    pub disable_observation: bool,
    pub without_message_signature: bool,
    pub has_timeouts: bool,
    pub response_status: StatusCode,
    pub response_version: Version,
    pub response_headers: HeaderMap,
    pub response_chunks: Vec<Bytes>,
    pub response_trailers: HeaderMap,
    pub digest_max_bytes: Option<usize>,
    pub response_sig_mode: Option<u8>,
    pub hook_mode: u8,
    pub use_read_timeout: bool,
    pub use_oneshot_body: bool,
    pub content_length_override: Option<String>,
    pub test_trailer_body_error_mode: u8,
    pub test_deferred_te_mode: u8,
}

/// Exercise `forward/mod.rs` helpers, `TrailerSanitizedBody`, `ForwardBuilder`,
/// `prepare_request`, `project_deferred_headers_for_signature`,
/// `sign_final_forward_request`, and `ForwardResponseFinalizer::finalize`.
pub fn check_forward_mod_internals(spec: FuzzModSpec) {
    let clock = ClockGuard::enter();

    // 1. Small pure helper checks in forward/mod.rs.
    let _ = is_h1_upgrade_request(&spec.headers);
    let _ = crate::http_field::is_token(&spec.upstream_raw);
    let mut te_headers = spec.headers.clone();
    restore_h1_te_trailers(&mut te_headers);
    let _ = validate_final_forward_request_headers(spec.version, &mut te_headers);
    let _ = is_forward_awaiting_handoff(&spec.method, spec.response_status);
    let _ = response_has_no_content(&spec.method, spec.response_status);
    let _ = path_and_query_or_root(&spec.uri);
    let _ = is_full_uri(&spec.uri);
    let _ = forward_content_digest_limit(
        spec.digest_max_bytes,
        &spec.response_headers,
        &spec.method,
        spec.response_status,
    );
    let _ = validate_h2_authority_and_host(&spec.uri, &spec.headers);
    if let Some(auth) = spec.uri.authority() {
        let _ = validate_connect_authority(auth);
    }

    // 2. TrailerSanitizedBody invariants: data, trailers, error preservation/chain,
    //    size_hint, is_end_stream.
    {
        let policy = TrailerPolicy::capture_request_for_version(&spec.headers, spec.version);
        policy.select_for_version(spec.version);
        let mut frames = VecDeque::new();
        for chunk in spec.response_chunks.iter().take(3) {
            frames.push_back(Ok(Frame::data(chunk.clone())));
        }
        frames.push_back(Ok(Frame::trailers(spec.response_trailers.clone())));
        match spec.test_trailer_body_error_mode % 3 {
            1 => frames.push_back(Err(TrailerBodyErr::Aioduct(AioductError::ReadTimeout))),
            2 => frames.push_back(Err(TrailerBodyErr::Foreign)),
            _ => {}
        }
        let mut hint = SizeHint::new();
        hint.set_lower(1);
        let mut body = TrailerSanitizedBody::new(
            ScriptedTrailerBody {
                frames,
                declared_hint: hint,
            },
            policy,
        );
        assert_eq!(body.size_hint().lower(), hint.lower());
        let expected_empty = body.inner.frames.is_empty();
        assert_eq!(body.is_end_stream(), expected_empty);

        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..8 {
            match Pin::new(&mut body).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(_))) => {}
                Poll::Ready(Some(Err(err))) => {
                    if spec.test_trailer_body_error_mode % 3 == 1
                        && matches!(err, AioductError::ReadTimeout)
                    {
                        assert_eq!(err, AioductError::ReadTimeout);
                    }
                    if spec.test_trailer_body_error_mode % 3 == 2
                        && let AioductError::BodyStream { ref message } = err
                    {
                        assert!(message.contains("outer foreign error"));
                        assert!(message.contains("inner foreign cause"));
                    }
                    break;
                }
                Poll::Ready(None) | Poll::Pending => break,
            }
        }
    }

    // 3. validate_forward_content_length.
    {
        let mut cl_headers = spec.headers.clone();
        if let Some(raw) = &spec.content_length_override
            && let Ok(val) = HeaderValue::from_str(raw)
        {
            cl_headers.insert(CONTENT_LENGTH, val);
        }
        let mut hint = SizeHint::new();
        let exact = spec
            .response_chunks
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.len() as u64));
        hint.set_exact(exact);
        let _ = validate_forward_content_length(&mut cl_headers, hint);
    }

    // 4. Related-request preparation, semantic targets, and tunnel/upgrade rejection.
    {
        let mut req_builder = Request::builder()
            .method(spec.method.clone())
            .version(spec.version)
            .uri(spec.uri.clone());
        if let Some(h) = req_builder.headers_mut() {
            *h = spec.headers.clone();
        }
        if let Ok(req) = req_builder.body(()) {
            let (parts, ()) = req.into_parts();
            let _ = reject_response_finalization_for_tunnel_or_upgrade(&parts, spec.use_upgrade);
            if spec.method == Method::CONNECT {
                assert!(
                    reject_response_finalization_for_tunnel_or_upgrade(&parts, false).is_err(),
                    "CONNECT must reject automatic response finalization"
                );
            }
            if let Ok(inbound) = InboundRequestTarget::capture(&parts) {
                let _ = semantic_inbound_request_target(&parts, &inbound);
                let _ = semantic_inbound_target_uri(&parts, &inbound);
                if let Some(dt) = spec
                    .downstream_target_raw
                    .as_deref()
                    .and_then(|s| s.parse::<Uri>().ok())
                    && let Ok(rt) = semantic_inbound_request_target(&parts, &inbound)
                {
                    let _ = ensure_downstream_target_matches_request(&dt, &rt);
                }
            }
            if let Some(sig_mode) = spec.response_sig_mode
                && let Some(cfg) = deterministic_sig_config("resp", sig_mode)
            {
                let auto_sig =
                    AutomaticMessageSignature::new(cfg, Arc::new(DeterministicHmacSigner));
                let dt_uri = spec
                    .downstream_target_raw
                    .as_deref()
                    .and_then(|s| s.parse::<Uri>().ok());
                let _ = prepare_forward_response_related_request(
                    Some(&auto_sig),
                    dt_uri.as_ref(),
                    &parts,
                );
            }
            if let Some(trailer_cfg) = deterministic_trailer_sig_config("tr") {
                let auto_sig =
                    AutomaticMessageSignature::new(trailer_cfg, Arc::new(DeterministicHmacSigner));
                let res = prepare_forward_response_related_request(Some(&auto_sig), None, &parts);
                assert!(
                    matches!(res, Err(AioductError::Unsupported(_))),
                    "trailer component response signature must return Unsupported"
                );
            }
            let _ = prepare_forward_response_related_request(None, None, &parts);
        }
    }

    // 5. project_deferred_headers_for_signature & sign_final_forward_request.
    {
        let connector = ForwardStubConnector {
            plan: ForwardStubPlan {
                steps: VecDeque::new(),
                connect_fail: false,
            },
            chunk_limit: 64,
        };
        let mut engine_builder = HttpEngineBuilder::<
            FuzzPollRuntime,
            ForwardStubConnector,
            NoopObserver,
            SendMode,
        >::new(connector)
        .observer(ForwardFuzzObserver::default());
        if let Some(cfg) = deterministic_sig_config("req-sig", 0) {
            engine_builder = engine_builder.message_signature(cfg, DeterministicHmacSigner);
        }
        if let Ok(engine) = engine_builder.build() {
            let mut req = Request::builder()
                .method(Method::GET)
                .uri("http://127.0.0.1:8080/hello")
                .header(HOST, "127.0.0.1:8080")
                .header(COOKIE, "a=1")
                .header(COOKIE, "b=2")
                .body(box_empty_send())
                .unwrap_or_else(|_| Request::new(box_empty_send()));
            let (mut parts, body) = req.into_parts();
            let inbound_target = InboundRequestTarget::capture(&parts);
            if let Ok(inbound_target) = inbound_target {
                let trailer_policy =
                    TrailerPolicy::capture_request_for_version(&parts.headers, Version::HTTP_11);
                let uri = parts.uri.clone();
                if let Ok(plan) = ForwardDispatchPlan::finalize(
                    &mut parts,
                    &uri,
                    &inbound_target,
                    &trailer_policy,
                    ProtocolHint::Auto,
                    false,
                    None,
                    false,
                    super::ForwardH3Policy::Disabled,
                    true,
                    None,
                    Version::HTTP_11,
                    &Method::GET,
                    true,
                    false,
                ) && plan.apply(&mut parts, true).is_ok()
                {
                    req = Request::from_parts(parts, body);
                    match spec.test_deferred_te_mode % 4 {
                        1 => {
                            req.extensions_mut().insert(DeferredTe::Trailers);
                        }
                        2 => {
                            req.extensions_mut().insert(DeferredTe::TrailersForH2OrH3);
                        }
                        3 => {
                            req.extensions_mut().insert(DeferredTe::InvalidForH2OrH3);
                        }
                        _ => {}
                    }
                    let _ = project_deferred_headers_for_signature(&mut req);
                    if matches!(spec.test_deferred_te_mode % 4, 1 | 2) {
                        assert_eq!(
                            req.headers().get(TE).and_then(|v| v.to_str().ok()),
                            Some("trailers")
                        );
                    }
                    let full_uri = Uri::from_static("http://127.0.0.1:8080/hello");
                    let _ = clock.drive(sign_final_forward_request::<SendMode>(
                        &engine.inner.core,
                        &full_uri,
                        &mut req,
                        false,
                    ));
                    let sign_res = clock.drive(sign_final_forward_request::<SendMode>(
                        &engine.inner.core,
                        &full_uri,
                        &mut req,
                        true,
                    ));
                    if let Some(Ok(())) = sign_res {
                        assert!(req.headers().contains_key("signature-input"));
                        assert!(req.headers().contains_key("signature"));
                    }
                }
            }
        }
    }

    // 6. ForwardBuilder setters, Debug, and prepare_request (SendMode + LocalMode).
    {
        let connector = ForwardStubConnector {
            plan: ForwardStubPlan {
                steps: VecDeque::new(),
                connect_fail: false,
            },
            chunk_limit: 64,
        };
        if let Ok(engine) =
            HttpEngineBuilder::<FuzzPollRuntime, ForwardStubConnector, NoopObserver, SendMode>::new(
                connector,
            )
            .observer(ForwardFuzzObserver::default())
            .build()
        {
            // Missing upstream must return InvalidUrl.
            let missing_res = ForwardBuilder::new(&engine, Request::new(Empty::<Bytes>::new()))
                .prepare_request(ForwardH3Policy::Disabled, |b| Box::pin(b));
            assert!(matches!(missing_res, Err(AioductError::InvalidUrl(_))));

            // Exercise all ForwardBuilder setters & Debug.
            let mut req_builder = Request::builder()
                .method(spec.method.clone())
                .version(spec.version)
                .uri(spec.uri.clone());
            if let Some(h) = req_builder.headers_mut() {
                *h = spec.headers.clone();
            }
            if let Ok(req) = req_builder.body(OneShotSendBody {
                chunks: if spec.use_oneshot_body {
                    VecDeque::from([Bytes::from_static(b"hi")])
                } else {
                    VecDeque::new()
                },
                stalled: false,
                woken: false,
            }) {
                let mut fb = ForwardBuilder::new(&engine, req).upstream(spec.upstream_raw.as_str());
                if let Some(prefix) = &spec.strip_prefix {
                    fb = fb.strip_prefix(prefix.clone());
                }
                if spec.preserve_host {
                    fb = fb.preserve_host();
                }
                if spec.has_timeouts {
                    fb = fb
                        .timeout(Duration::from_millis(50))
                        .connect_timeout(Duration::from_millis(20))
                        .first_byte_timeout(Duration::from_millis(25))
                        .write_timeout(Duration::from_millis(25))
                        .read_timeout(Duration::from_millis(25));
                }
                if spec.disable_observation {
                    fb = fb.disable_observation();
                } else {
                    fb = fb.observation_context(7);
                }
                if spec.without_message_signature {
                    fb = fb.without_message_signature();
                }
                if let Some(dt) = &spec.downstream_target_raw {
                    fb = fb.downstream_target_uri(dt.as_str());
                }
                if spec.use_h2c {
                    fb = fb.h2c();
                } else if spec.use_adaptive_h2c {
                    fb = fb.adaptive_h2c();
                }
                fb = fb
                    .header(
                        HeaderName::from_static("x-added"),
                        HeaderValue::from_static("1"),
                    )
                    .forward_header(HeaderName::from_static("x-keep"))
                    .remove_header(HeaderName::from_static("x-drop"));
                if let Some(max_bytes) = spec.digest_max_bytes {
                    fb = fb.response_content_digest(max_bytes);
                }
                if let Some(sig_mode) = spec.response_sig_mode
                    && let Some(cfg) = deterministic_sig_config("fwd-resp", sig_mode)
                {
                    fb = fb.response_message_signature(cfg, DeterministicHmacSigner);
                }
                if spec.use_upgrade {
                    fb = fb.upgrade();
                }
                let dbg = format!("{fb:?}");
                assert!(dbg.contains("ForwardBuilder"));

                if let Ok(prepared) = fb.prepare_request(ForwardH3Policy::Disabled, |b| Box::pin(b))
                {
                    if spec.use_oneshot_body {
                        assert!(
                            prepared
                                .request
                                .extensions()
                                .get::<FreshConnectionRequired>()
                                .is_some()
                        );
                    }
                    // Also exercise ForwardResponseFinalizer::finalize directly!
                    let resp_body_bytes =
                        if response_has_no_content(&spec.method, spec.response_status) {
                            Bytes::new()
                        } else {
                            spec.response_chunks
                                .iter()
                                .fold(Vec::new(), |mut acc, c| {
                                    acc.extend_from_slice(c);
                                    acc
                                })
                                .into()
                        };
                    let mut http_resp = http::Response::builder()
                        .status(spec.response_status)
                        .version(spec.response_version);
                    if let Some(h) = http_resp.headers_mut() {
                        *h = spec.response_headers.clone();
                    }
                    if let Ok(inner) =
                        http_resp.body(ResponseBody::from_boxed(box_full_send(resp_body_bytes)))
                    {
                        let resp = Response::new(inner, prepared.full_uri.clone());
                        let _ = clock.drive(prepared.finalizer.finalize::<FuzzPollRuntime>(resp));
                    }
                }
            }
        }
    }

    // 7. Standalone ForwardResponseFinalizer::finalize, sanitize_forward_response_body,
    //    and apply_forward_response_content_digest matrix (101/200/204/205/304/HEAD).
    {
        let statuses = [
            StatusCode::SWITCHING_PROTOCOLS,
            StatusCode::OK,
            StatusCode::NO_CONTENT,
            StatusCode::RESET_CONTENT,
            StatusCode::NOT_MODIFIED,
        ];
        let status = statuses[(spec.response_status.as_u16() as usize) % statuses.len()];
        let method = if spec.hook_mode % 6 == 5 {
            Method::HEAD
        } else {
            Method::GET
        };
        let mut resp_headers = spec.response_headers.clone();
        if status == StatusCode::SWITCHING_PROTOCOLS {
            resp_headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
            resp_headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        }
        let payload = if spec.response_chunks.is_empty() {
            Bytes::from_static(b"hello-forward")
        } else {
            spec.response_chunks[0].clone()
        };
        let bodyless = response_has_no_content(&method, status);
        let body_bytes = if bodyless {
            Bytes::new()
        } else {
            payload.clone()
        };
        let read_timeout = spec.use_read_timeout.then(|| Duration::from_millis(50));

        // Direct sanitize_forward_response_body check.
        let mut req_headers = HeaderMap::new();
        req_headers.insert(HOST, HeaderValue::from_static("downstream.test"));
        if status == StatusCode::SWITCHING_PROTOCOLS {
            req_headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
            req_headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        }
        let offer = h1_upgrade_offer(&req_headers);
        let policy = ResponseHeaderPolicy::new(HeaderProtocol::Http11, method.clone(), true, offer);
        let mut san_headers = resp_headers.clone();
        if let Ok(body_policy) = policy.sanitize(status, &mut san_headers, Some(Version::HTTP_11))
            && let Ok(http_resp) = http::Response::builder()
                .status(status)
                .version(Version::HTTP_11)
                .body(ResponseBody::from_boxed(box_full_send(body_bytes.clone())))
        {
            let mut resp = Response::new(http_resp, Uri::from_static("http://127.0.0.1:8080/"));
            *resp.headers_mut() = san_headers;
            let _ = clock.drive(sanitize_forward_response_body::<FuzzPollRuntime, SendMode>(
                resp,
                body_policy,
                read_timeout,
            ));
        }

        // Direct apply_forward_response_content_digest check (preserve, bodyless, within, over).
        if let Some(limit) = spec.digest_max_bytes
            && let Ok(http_resp) = http::Response::builder()
                .status(status)
                .version(Version::HTTP_11)
                .body(ResponseBody::from_boxed(box_full_send(body_bytes.clone())))
        {
            let mut resp = Response::new(http_resp, Uri::from_static("http://127.0.0.1:8080/"));
            *resp.headers_mut() = resp_headers.clone();
            let had_digest = has_content_digest(resp.headers());
            let res = clock.drive(apply_forward_response_content_digest::<
                FuzzPollRuntime,
                SendMode,
            >(resp, Some(limit), &method, read_timeout));
            if let Some(Ok(ref out)) = res
                && !had_digest
                && !bodyless
            {
                assert!(
                    has_content_digest(out.headers()),
                    "synthesized Content-Digest missing for buffered 200 response"
                );
                assert!(
                    verify_sha256_content_digest(out.headers(), &body_bytes).is_ok(),
                    "synthesized Content-Digest failed verification"
                );
            } else if !had_digest && !bodyless && body_bytes.len() > limit {
                assert!(
                    matches!(res, Some(Err(_))),
                    "Content-Digest over max_bytes must return Err"
                );
            }
        }

        // ForwardResponseFinalizer::finalize with on_response hook & signing.
        type FuzzResponseHook = Box<dyn FnOnce(&mut Response) + Send + 'static>;
        let hook: Option<FuzzResponseHook> = match spec.hook_mode % 4 {
            1 => Some(Box::new(|r: &mut Response| {
                r.headers_mut().insert(
                    HeaderName::from_static("x-hook"),
                    HeaderValue::from_static("ok"),
                );
            })),
            2 => Some(Box::new(|r: &mut Response| {
                // Invalid status mutation across semantic classes.
                if let Ok(mut mutated) = http::Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(())
                {
                    std::mem::swap(r.headers_mut(), mutated.headers_mut());
                    *r.extensions_mut() = std::mem::take(mutated.extensions_mut());
                }
                r.headers_mut()
                    .insert(UPGRADE, HeaderValue::from_static("h2c"));
            })),
            _ => None,
        };
        let related = spec.response_sig_mode.and_then(|mode| {
            if mode % 5 >= 3 {
                Some(super::ForwardResponseRelatedRequest {
                    method: method.clone(),
                    target_uri: Uri::from_static("http://downstream.test/resource"),
                    request_target: Uri::from_static("/resource"),
                    headers: req_headers.clone(),
                })
            } else {
                None
            }
        });
        let sig = spec.response_sig_mode.and_then(|mode| {
            deterministic_sig_config("fin-resp", mode)
                .map(|cfg| AutomaticMessageSignature::new(cfg, Arc::new(DeterministicHmacSigner)))
        });
        let finalizer = ForwardResponseFinalizer::<SendMode> {
            request_method: method.clone(),
            response_header_policy: policy,
            response_related_request: related,
            response_message_signature: sig,
            response_content_digest_max_bytes: spec.digest_max_bytes,
            on_response: hook,
            read_timeout,
        };
        if let Ok(http_resp) = http::Response::builder()
            .status(status)
            .version(Version::HTTP_11)
            .body(ResponseBody::from_boxed(box_full_send(body_bytes)))
        {
            let mut resp = Response::new(http_resp, Uri::from_static("http://127.0.0.1:8080/"));
            let mut probe_headers = resp_headers.clone();
            let inbound_ok = validate_inbound_response_headers(
                Version::HTTP_11,
                &method,
                status,
                &mut probe_headers,
            )
            .is_ok();
            *resp.headers_mut() = resp_headers;
            let res = clock.drive(finalizer.finalize::<FuzzPollRuntime>(resp));
            if status == StatusCode::SWITCHING_PROTOCOLS
                && (spec.response_sig_mode.is_some() || spec.digest_max_bytes.is_some())
            {
                if inbound_ok {
                    assert!(
                        matches!(res, Some(Err(AioductError::Unsupported(_)))),
                        "101 with valid inbound headers and response finalization must return Unsupported"
                    );
                } else {
                    assert!(
                        matches!(res, Some(Err(_))),
                        "101 with invalid inbound headers and response finalization must return Err"
                    );
                }
            }
        }
    }

    clock.drain_tasks();
}

// ── Tracks 2 & 3: forward/driver.rs end-to-end (SendMode & LocalMode) ───────

/// Mock upstream response profile for end-to-end `ForwardBuilder::send()` fuzzing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzDriverResponseKind {
    /// `200 OK` with `Content-Length` body.
    OkFixed,
    /// `200 OK` with chunked transfer encoding and trailing headers.
    OkChunkedTrailers,
    /// `204 No Content`.
    NoContent,
    /// `304 Not Modified`.
    NotModified,
    /// `200 OK` for `HEAD` (no body).
    HeadOk,
    /// `101 Switching Protocols` upgrade handoff.
    SwitchingProtocols,
    /// `200 Connection Established` for `CONNECT`.
    ConnectOk,
    /// Malformed HTTP/1.1 bytes.
    MalformedWire,
    /// Never responds after headers (triggers timeout / first_byte_timeout).
    StalledHeaders,
    /// Sends headers then stalls mid-body (triggers read_timeout).
    StalledBody,
    /// Immediate EOF before sending headers.
    ImmediateEof,
    /// Connector returns `ConnectionRefused`.
    ConnectRefused,
    /// Stream read returns `ConnectionReset`.
    ReadReset,
}

/// Structured scenario for end-to-end `forward/driver.rs` fuzzing.
#[derive(Clone, Debug)]
pub struct FuzzDriverScenario {
    pub method: Method,
    pub path_and_query: String,
    pub response_kind: FuzzDriverResponseKind,
    pub response_body: Bytes,
    pub request_body: Bytes,
    pub oneshot_request_body: bool,
    pub chunk_limit: usize,
    pub strip_prefix: Option<String>,
    pub preserve_host: bool,
    pub disable_observation: bool,
    pub without_message_signature: bool,
    pub client_message_signature: bool,
    pub response_content_digest: Option<usize>,
    pub response_sig_sync: bool,
    pub response_sig_async: bool,
    pub on_request_hook: u8,
    pub on_response_hook: u8,
    pub timeout_ms: Option<u64>,
    pub connect_timeout_ms: Option<u64>,
    pub first_byte_timeout_ms: Option<u64>,
    pub write_timeout_ms: Option<u64>,
    pub read_timeout_ms: Option<u64>,
    pub is_upgrade: bool,
}

fn build_stub_plan(kind: FuzzDriverResponseKind, body: &Bytes) -> ForwardStubPlan {
    match kind {
        FuzzDriverResponseKind::ConnectRefused => ForwardStubPlan {
            steps: VecDeque::new(),
            connect_fail: true,
        },
        FuzzDriverResponseKind::ImmediateEof => ForwardStubPlan {
            steps: VecDeque::from([StubStep::WaitHeaders]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::ReadReset => ForwardStubPlan {
            steps: VecDeque::from([StubStep::WaitHeaders, StubStep::Error]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::StalledHeaders => ForwardStubPlan {
            steps: VecDeque::from([StubStep::WaitHeaders, StubStep::Pending]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::StalledBody => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len().max(10)
            );
            ForwardStubPlan {
                steps: VecDeque::from([
                    StubStep::WaitHeaders,
                    StubStep::Bytes(Bytes::from(head)),
                    StubStep::Pending,
                ]),
                connect_fail: false,
            }
        }
        FuzzDriverResponseKind::MalformedWire => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(b"NOT-HTTP/9.9 GARBAGE\r\n\r\n")),
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::NoContent => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 204 No Content\r\nX-Upstream: yes\r\nConnection: close\r\n\r\n",
                )),
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::NotModified => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                )),
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::HeadOk => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nConnection: close\r\n\r\n",
                )),
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::SwitchingProtocols => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                )),
                StubStep::Pending,
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::ConnectOk => ForwardStubPlan {
            steps: VecDeque::from([
                StubStep::WaitHeaders,
                StubStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                )),
                StubStep::Pending,
            ]),
            connect_fail: false,
        },
        FuzzDriverResponseKind::OkChunkedTrailers => {
            let mut raw = Vec::new();
            raw.extend_from_slice(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-checksum\r\nConnection: close\r\n\r\n",
            );
            if !body.is_empty() {
                raw.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
                raw.extend_from_slice(body);
                raw.extend_from_slice(b"\r\n");
            }
            raw.extend_from_slice(b"0\r\nx-checksum: abc\r\nconnection: evil\r\n\r\n");
            ForwardStubPlan {
                steps: VecDeque::from([StubStep::WaitHeaders, StubStep::Bytes(Bytes::from(raw))]),
                connect_fail: false,
            }
        }
        FuzzDriverResponseKind::OkFixed => {
            let mut raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Upstream: ok\r\nConnection: keep-alive, x-hop\r\nX-Hop: drop\r\n\r\n",
                body.len()
            )
            .into_bytes();
            raw.extend_from_slice(body);
            ForwardStubPlan {
                steps: VecDeque::from([StubStep::WaitHeaders, StubStep::Bytes(Bytes::from(raw))]),
                connect_fail: false,
            }
        }
    }
}

fn build_driver_request<B>(scenario: &FuzzDriverScenario, body: B) -> Option<Request<B>> {
    let uri = if scenario.method == Method::CONNECT {
        "target.example:443".to_owned()
    } else if scenario.path_and_query.starts_with('/') {
        scenario.path_and_query.clone()
    } else {
        format!("/{}", scenario.path_and_query)
    };
    let mut b = Request::builder()
        .method(scenario.method.clone())
        .uri(uri)
        .header(HOST, "downstream.test")
        .header(HeaderName::from_static("x-keep"), "yes")
        .header(HeaderName::from_static("x-drop"), "no");
    if scenario.is_upgrade {
        b = b.header(CONNECTION, "Upgrade").header(UPGRADE, "websocket");
    } else {
        b = b.header(TE, "trailers");
    }
    b.body(body).ok()
}

fn check_observer_invariants(
    observer: &ForwardFuzzObserver,
    disable_observation: bool,
    was_ok_handoff: bool,
) {
    let Ok(state) = observer.0.lock() else {
        return;
    };
    if disable_observation {
        assert_eq!(state.begins, 0, "disabled observation must not begin");
        assert!(
            state.finishes.is_empty(),
            "disabled observation must not finish"
        );
        return;
    }
    assert!(
        state.begins <= 1,
        "forward request must begin observation at most once, got {}",
        state.begins
    );
    assert!(
        state.finishes.len() <= 1,
        "forward request must deliver at most one finish event, got {:?}",
        state.finishes
    );
    if was_ok_handoff && let Some(&kind) = state.finishes.first() {
        assert_eq!(
            kind,
            RequestFinishReasonKind::HandedOff,
            "completed 101/CONNECT-200 upgrade handoff must finish with HandedOff, got {kind:?}"
        );
    }
}

/// Exercise `forward/driver.rs` end-to-end on `SendMode` with a deterministic
/// single-threaded `RuntimePoll` and in-memory HTTP/1.1 `ConnectorSend`.
pub fn check_forward_driver_send(scenario: FuzzDriverScenario) {
    let clock = ClockGuard::enter();
    let plan = build_stub_plan(scenario.response_kind, &scenario.response_body);
    let connector = ForwardStubConnector {
        plan,
        chunk_limit: scenario.chunk_limit,
    };
    let observer = ForwardFuzzObserver::default();
    let mut engine_builder =
        HttpEngineBuilder::<FuzzPollRuntime, ForwardStubConnector, NoopObserver, SendMode>::new(
            connector,
        )
        .observer(observer.clone());
    if scenario.client_message_signature
        && let Some(cfg) = deterministic_sig_config("cli-req", 0)
    {
        engine_builder = engine_builder.message_signature(cfg, DeterministicHmacSigner);
    }
    let Ok(engine) = engine_builder.build() else {
        return;
    };

    let req_body = OneShotSendBody {
        chunks: if scenario.request_body.is_empty() {
            VecDeque::new()
        } else {
            VecDeque::from([scenario.request_body.clone()])
        },
        stalled: scenario.oneshot_request_body,
        woken: false,
    };
    let Some(req) = build_driver_request(&scenario, req_body) else {
        return;
    };

    let mut fb = engine.forward(req).upstream("http://127.0.0.1:8080");
    if let Some(prefix) = &scenario.strip_prefix {
        fb = fb.strip_prefix(prefix.clone());
    }
    if scenario.preserve_host {
        fb = fb.preserve_host();
    }
    if scenario.disable_observation {
        fb = fb.disable_observation();
    } else {
        fb = fb.observation_context(42);
    }
    if scenario.without_message_signature {
        fb = fb.without_message_signature();
    }
    if scenario.is_upgrade {
        fb = fb.upgrade();
    }
    if let Some(ms) = scenario.timeout_ms {
        fb = fb.timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.connect_timeout_ms {
        fb = fb.connect_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.first_byte_timeout_ms {
        fb = fb.first_byte_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.write_timeout_ms {
        fb = fb.write_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.read_timeout_ms {
        fb = fb.read_timeout(Duration::from_millis(ms.max(1)));
    }
    fb = fb
        .header(
            HeaderName::from_static("x-extra"),
            HeaderValue::from_static("v"),
        )
        .forward_header(HeaderName::from_static("x-keep"))
        .remove_header(HeaderName::from_static("x-drop"));
    if let Some(max_bytes) = scenario.response_content_digest {
        fb = fb.response_content_digest(max_bytes);
    }
    if scenario.response_sig_sync
        && let Some(cfg) = deterministic_sig_config("r-sync", 1)
    {
        fb = fb.response_message_signature(cfg, DeterministicHmacSigner);
    } else if scenario.response_sig_async
        && let Some(cfg) = deterministic_sig_config("r-async", 1)
    {
        fb = fb.response_message_signature_async(
            cfg,
            move |base: MessageSignatureBase| async move {
                FuzzPollRuntime::sleep(Duration::from_millis(1)).await;
                Ok(hmac_sha256(FUZZ_HMAC_KEY, base.as_bytes()).to_vec())
            },
        );
    }
    match scenario.on_request_hook % 3 {
        1 => {
            fb = fb.on_request(|parts| {
                parts.headers.insert(
                    HeaderName::from_static("x-req-hook"),
                    HeaderValue::from_static("applied"),
                );
            });
        }
        2 => {
            fb = fb.on_request(|parts| {
                parts.uri = Uri::from_static("/hooked");
            });
        }
        _ => {}
    }
    if scenario.on_response_hook % 2 == 1 {
        fb = fb.on_response(|resp| {
            resp.headers_mut().insert(
                HeaderName::from_static("x-resp-hook"),
                HeaderValue::from_static("applied"),
            );
        });
    }

    let mut handed_off = false;
    if let Some(Ok(resp)) = clock.drive(fb.send()) {
        let awaiting_handoff = is_forward_awaiting_handoff(&scenario.method, resp.status());
        assert!(
            !resp.headers().contains_key("x-hop"),
            "Connection-nominated x-hop leaked through SendMode forward"
        );
        if awaiting_handoff {
            if let Some(Ok(upgraded)) = clock.drive(resp.upgrade()) {
                handed_off = true;
                drop(upgraded);
            }
        } else {
            let mut body = resp.into_http_response().into_body();
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..MAX_DRAIN_FRAMES {
                match Pin::new(&mut body).poll_frame(&mut cx) {
                    Poll::Ready(Some(Ok(_))) => {}
                    Poll::Ready(Some(Err(_)) | None) => break,
                    Poll::Pending => {
                        clock.poll_tasks_once();
                        if let Some(d) = clock.next_deadline_ns() {
                            clock.advance_to(d);
                        } else {
                            break;
                        }
                    }
                }
            }
            drop(body);
        }
    }
    drop(engine);
    clock.drain_tasks();
    check_observer_invariants(&observer, scenario.disable_observation, handed_off);
}

/// Exercise `forward/driver.rs` end-to-end on `LocalMode` with a deterministic
/// single-threaded `RuntimeLocal` and `!Send` in-memory HTTP/1.1 `ConnectorLocal`.
pub fn check_forward_driver_local(scenario: FuzzDriverScenario) {
    let clock = ClockGuard::enter();
    let plan = build_stub_plan(scenario.response_kind, &scenario.response_body);
    let connector = LocalForwardStubConnector {
        plan,
        chunk_limit: scenario.chunk_limit,
        _local: Rc::new(()),
    };
    let observer = ForwardFuzzObserver::default();
    let mut engine_builder = HttpEngineBuilder::<
        FuzzLocalRuntime,
        LocalForwardStubConnector,
        NoopObserver,
        LocalMode,
    >::new(connector)
    .observer(observer.clone());
    if scenario.client_message_signature
        && let Some(cfg) = deterministic_sig_config("cli-local-req", 0)
    {
        engine_builder = engine_builder.message_signature(cfg, DeterministicHmacSigner);
    }
    let Ok(engine) = engine_builder.build() else {
        return;
    };

    let req_body = LocalBody {
        inner: Full::new(scenario.request_body.clone()),
        _local: PhantomData,
    };
    let Some(req) = build_driver_request(&scenario, req_body) else {
        return;
    };

    let mut fb = engine.forward(req).upstream("http://127.0.0.1:8080");
    if let Some(prefix) = &scenario.strip_prefix {
        fb = fb.strip_prefix(prefix.clone());
    }
    if scenario.preserve_host {
        fb = fb.preserve_host();
    }
    if scenario.disable_observation {
        fb = fb.disable_observation();
    } else {
        fb = fb.observation_context(99);
    }
    if scenario.without_message_signature {
        fb = fb.without_message_signature();
    }
    if scenario.is_upgrade {
        fb = fb.upgrade();
    }
    if let Some(ms) = scenario.timeout_ms {
        fb = fb.timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.connect_timeout_ms {
        fb = fb.connect_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.first_byte_timeout_ms {
        fb = fb.first_byte_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.write_timeout_ms {
        fb = fb.write_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(ms) = scenario.read_timeout_ms {
        fb = fb.read_timeout(Duration::from_millis(ms.max(1)));
    }
    fb = fb
        .header(
            HeaderName::from_static("x-extra"),
            HeaderValue::from_static("v"),
        )
        .forward_header(HeaderName::from_static("x-keep"))
        .remove_header(HeaderName::from_static("x-drop"));
    if let Some(max_bytes) = scenario.response_content_digest {
        fb = fb.response_content_digest(max_bytes);
    }
    if scenario.response_sig_sync
        && let Some(cfg) = deterministic_sig_config("r-local-sync", 1)
    {
        fb = fb.response_message_signature(cfg, DeterministicHmacSigner);
    } else if scenario.response_sig_async
        && let Some(cfg) = deterministic_sig_config("r-local-async", 1)
    {
        fb = fb.response_message_signature_async(cfg, move |base: MessageSignatureBase| {
            let local_token = Rc::new(());
            async move {
                let _keep = local_token;
                FuzzLocalRuntime::sleep(Duration::from_millis(1)).await;
                Ok(hmac_sha256(FUZZ_HMAC_KEY, base.as_bytes()).to_vec())
            }
        });
    }
    match scenario.on_request_hook % 3 {
        1 => {
            fb = fb.on_request(|parts| {
                parts.headers.insert(
                    HeaderName::from_static("x-req-hook"),
                    HeaderValue::from_static("applied"),
                );
            });
        }
        2 => {
            fb = fb.on_request(|parts| {
                parts.uri = Uri::from_static("/hooked-local");
            });
        }
        _ => {}
    }
    if scenario.on_response_hook % 2 == 1 {
        fb = fb.on_response(|resp| {
            resp.headers_mut().insert(
                HeaderName::from_static("x-resp-hook"),
                HeaderValue::from_static("applied"),
            );
        });
    }

    let mut handed_off = false;
    if let Some(Ok(resp)) = clock.drive(fb.send()) {
        let awaiting_handoff = is_forward_awaiting_handoff(&scenario.method, resp.status());
        assert!(
            !resp.headers().contains_key("x-hop"),
            "Connection-nominated x-hop leaked through LocalMode forward"
        );
        if awaiting_handoff {
            if let Some(Ok(upgraded)) = clock.drive(resp.upgrade()) {
                handed_off = true;
                drop(upgraded);
            }
        } else {
            let mut body = resp.into_http_response().into_body();
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..MAX_DRAIN_FRAMES {
                match Pin::new(&mut body).poll_frame(&mut cx) {
                    Poll::Ready(Some(Ok(_))) => {}
                    Poll::Ready(Some(Err(_)) | None) => break,
                    Poll::Pending => {
                        clock.poll_tasks_once();
                        if let Some(d) = clock.next_deadline_ns() {
                            clock.advance_to(d);
                        } else {
                            break;
                        }
                    }
                }
            }
            drop(body);
        }
    }
    drop(engine);
    clock.drain_tasks();
    check_observer_invariants(&observer, scenario.disable_observation, handed_off);
}
