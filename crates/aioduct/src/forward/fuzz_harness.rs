use bytes::Bytes;
use http::header::{
    CONNECTION, CONTENT_LENGTH, HOST, HeaderMap, HeaderName, TE, TRAILER, TRANSFER_ENCODING,
    UPGRADE,
};
use http::{Method, Request, StatusCode, Uri, Version};
use http_body::Frame;

use crate::error::AioductError;
use crate::h2_h3_field_policy::{FieldDirection, is_forbidden_trailer_field};
use crate::pool::ProtocolHint;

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
use super::trailer_policy::connection_options;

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
            selected_egress_version != Version::HTTP_10
                && selected_egress_version != Version::HTTP_3,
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
                proto != HeaderProtocol::Http10 && proto != HeaderProtocol::Http3,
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

    let plan = ForwardDispatchPlan::finalize(
        &mut parts,
        &rewritten.uri,
        &rewritten.inbound_target,
        &rewritten.trailer_policy,
        requested_hint.into(),
        force_h1_upgrade,
        downstream_h1_upgrade_offer,
        version_changed_by_hook,
        allow_h3,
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
    assert!(
        !(parts.method == Method::CONNECT && hint == ProtocolHint::Http3),
        "ordinary/extended CONNECT must not select Http3"
    );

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
