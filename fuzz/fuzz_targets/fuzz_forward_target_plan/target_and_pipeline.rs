use aioduct::__fuzz::forward::{
    DeferredForwardFraming, DeferredForwardTarget, DeferredForwardTrailers, DeferredTe,
    ForwardDispatchPlan, ForwardH3Policy, ForwardRewrite, HostField, InboundRequestTarget,
    canonical_http_scheme, canonicalize_http_uri, capture_downstream_connect_protocol,
    default_port, downstream_accepts_response_trailers, h1_upgrade_offer, rewrite_for_upstream,
    single_host_field, validate_authority, validate_connect_authority,
    validate_h2_authority_and_host,
};
use aioduct::__fuzz::pool::ProtocolHint;
use aioduct::error::AioductError;
use http::header::{HOST, HeaderMap, HeaderName};
use http::{Method, Request, Uri, Version};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FuzzProtocolHint {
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
        ForwardH3Policy::Disabled
    } else if has_hook {
        ForwardH3Policy::Strict
    } else {
        ForwardH3Policy::Enabled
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
