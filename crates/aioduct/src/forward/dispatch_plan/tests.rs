use http::{Method, Version};

use super::*;

fn parts(method: http::Method, uri: &str, version: http::Version) -> http::request::Parts {
    let mut builder = http::Request::builder()
        .method(method)
        .uri(uri)
        .version(version);
    if version == http::Version::HTTP_11 {
        let authority = uri
            .parse::<http::Uri>()
            .ok()
            .and_then(|uri| uri.authority().cloned())
            .map(|authority| authority.to_string())
            .unwrap_or_else(|| "downstream.test".to_owned());
        builder = builder.header(http::header::HOST, authority);
    }
    let (parts, ()) = builder.body(()).unwrap().into_parts();
    parts
}

fn finalize(
    parts: &mut http::request::Parts,
    hint: ProtocolHint,
    version_changed: bool,
) -> Result<ForwardDispatchPlan, AioductError> {
    let downstream_connect_protocol = capture_downstream_connect_protocol(parts)?;
    finalize_after_hook(
        parts,
        hint,
        version_changed,
        downstream_connect_protocol.as_deref(),
    )
}

fn finalize_after_hook(
    parts: &mut http::request::Parts,
    hint: ProtocolHint,
    version_changed: bool,
    downstream_connect_protocol: Option<&str>,
) -> Result<ForwardDispatchPlan, AioductError> {
    let inbound_target = InboundRequestTarget::capture(parts)?;
    finalize_with_inbound_target(
        parts,
        &inbound_target,
        hint,
        version_changed,
        downstream_connect_protocol,
    )
}

fn finalize_with_inbound_target(
    parts: &mut http::request::Parts,
    inbound_target: &InboundRequestTarget,
    hint: ProtocolHint,
    version_changed: bool,
    downstream_connect_protocol: Option<&str>,
) -> Result<ForwardDispatchPlan, AioductError> {
    let rewritten = "https://example.test/base?q=1".parse().unwrap();
    let downstream_version = parts.version;
    let downstream_method = parts.method.clone();
    let downstream_h1_upgrade_offer = hop_by_hop::h1_upgrade_offer(&parts.headers);
    let plan = ForwardDispatchPlan::finalize(
        parts,
        &rewritten,
        inbound_target,
        &TrailerPolicy::default(),
        hint,
        false,
        downstream_h1_upgrade_offer,
        version_changed,
        super::super::ForwardH3Policy::Enabled,
        true,
        downstream_connect_protocol,
        downstream_version,
        &downstream_method,
        true,
        false,
    )?;
    plan.apply(parts, true)?;
    Ok(plan)
}

#[test]
fn rewrite_forward_header_restores_values_without_duplication() {
    let mut parts = parts(
        http::Method::POST,
        "http://downstream.test/upload",
        http::Version::HTTP_11,
    );
    parts.headers.append(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer first"),
    );
    parts.headers.append(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer second"),
    );
    let upstream = "https://upstream.test/base".parse().unwrap();

    rewrite_for_upstream(
        &mut parts,
        ForwardRewrite {
            upstream: &upstream,
            strip_prefix: None,
            preserve_host: false,
            forward_headers: &[http::header::AUTHORIZATION],
            extra_headers: &HeaderMap::new(),
            remove_headers: &[],
        },
    )
    .unwrap();

    let values = parts
        .headers
        .get_all(http::header::AUTHORIZATION)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect::<Vec<_>>();
    assert_eq!(values, [b"Bearer first".as_slice(), b"Bearer second"]);
}

#[test]
fn rewrite_canonicalizes_mixed_case_upstream_scheme() {
    let mut parts = parts(
        http::Method::GET,
        "http://downstream.test/resource",
        http::Version::HTTP_11,
    );
    let upstream = Uri::builder()
        .scheme("HtTpS")
        .authority("upstream.test")
        .path_and_query("/base")
        .build()
        .unwrap();

    let rewritten = rewrite_for_upstream(
        &mut parts,
        ForwardRewrite {
            upstream: &upstream,
            strip_prefix: None,
            preserve_host: false,
            forward_headers: &[],
            extra_headers: &HeaderMap::new(),
            remove_headers: &[],
        },
    )
    .unwrap();

    assert_eq!(rewritten.uri.scheme(), Some(&Scheme::HTTPS));
    assert_eq!(parts.uri.scheme(), Some(&Scheme::HTTPS));
}

#[test]
fn finalization_canonicalizes_mixed_case_hook_schemes() {
    for (raw_scheme, expected_scheme, expected_hint) in [
        ("HTTP", Scheme::HTTP, ProtocolHint::H2c),
        ("HtTpS", Scheme::HTTPS, ProtocolHint::Http2),
    ] {
        let mut parts = parts(
            http::Method::GET,
            "https://downstream.test/resource",
            http::Version::HTTP_2,
        );
        let downstream_version = parts.version;
        let downstream_method = parts.method.clone();
        let inbound_target = InboundRequestTarget::capture(&parts).unwrap();
        let rewritten = "https://upstream.test/base".parse().unwrap();
        parts.uri = Uri::builder()
            .scheme(raw_scheme)
            .authority("hook.test")
            .path_and_query("/hook")
            .build()
            .unwrap();

        let plan = ForwardDispatchPlan::finalize(
            &mut parts,
            &rewritten,
            &inbound_target,
            &TrailerPolicy::default(),
            ProtocolHint::Http2,
            false,
            None,
            false,
            super::super::ForwardH3Policy::Enabled,
            true,
            None,
            downstream_version,
            &downstream_method,
            true,
            false,
        )
        .unwrap();
        assert_eq!(plan.protocol_hint(), expected_hint, "{raw_scheme}");
        plan.apply(&mut parts, true).unwrap();
        assert_eq!(parts.uri.scheme(), Some(&expected_scheme), "{raw_scheme}");
    }
}

#[test]
fn rewrite_forward_header_cannot_restore_connection_nominated_fields() {
    let mut parts = parts(
        http::Method::POST,
        "http://downstream.test/upload",
        http::Version::HTTP_11,
    );
    parts.headers.insert(
        http::header::CONNECTION,
        HeaderValue::from_static("x-private"),
    );
    parts
        .headers
        .insert("x-private", HeaderValue::from_static("secret"));
    let upstream = "https://upstream.test/base".parse().unwrap();

    rewrite_for_upstream(
        &mut parts,
        ForwardRewrite {
            upstream: &upstream,
            strip_prefix: None,
            preserve_host: false,
            forward_headers: &[http::header::HeaderName::from_static("x-private")],
            extra_headers: &HeaderMap::new(),
            remove_headers: &[],
        },
    )
    .unwrap();

    assert!(!parts.headers.contains_key(http::header::CONNECTION));
    assert!(!parts.headers.contains_key("x-private"));
}

#[test]
fn rewrite_can_replace_a_connection_nominated_field_with_a_generated_value() {
    let mut parts = parts(
        http::Method::POST,
        "http://downstream.test/upload",
        http::Version::HTTP_11,
    );
    parts.headers.insert(
        http::header::CONNECTION,
        HeaderValue::from_static("authorization"),
    );
    parts.headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer downstream"),
    );
    let mut generated = HeaderMap::new();
    generated.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer broker"),
    );
    let upstream = "https://upstream.test/base".parse().unwrap();

    rewrite_for_upstream(
        &mut parts,
        ForwardRewrite {
            upstream: &upstream,
            strip_prefix: None,
            preserve_host: false,
            forward_headers: &[http::header::AUTHORIZATION],
            extra_headers: &generated,
            remove_headers: &[],
        },
    )
    .unwrap();

    assert_eq!(parts.headers[http::header::AUTHORIZATION], "Bearer broker");
}

#[test]
fn ingress_versions_canonicalize_for_negotiated_egress() {
    for version in [
        http::Version::HTTP_10,
        http::Version::HTTP_11,
        http::Version::HTTP_2,
        http::Version::HTTP_3,
    ] {
        let mut parts = parts(http::Method::GET, "https://example.test/base", version);
        let plan = finalize(&mut parts, ProtocolHint::Auto, false).unwrap();
        assert_eq!(
            egress_for_hint(plan.protocol_hint),
            EgressProtocol::Negotiated
        );
        assert_eq!(parts.version, http::Version::HTTP_11);
        assert_eq!(parts.uri, "/base");
    }
}

#[test]
fn adaptive_h2c_keeps_https_eligible_for_automatic_http3() {
    let mut request = parts(Method::GET, "https://example.test/base", Version::HTTP_11);
    let plan = finalize(&mut request, ProtocolHint::AdaptiveH2c, false).unwrap();
    assert!(plan.is_negotiated());
    assert_eq!(plan.protocol_hint(), ProtocolHint::Auto);
}

#[test]
fn explicit_hook_version_selects_exact_egress() {
    for (version, egress, hint) in [
        (
            http::Version::HTTP_11,
            EgressProtocol::Http1,
            ProtocolHint::Http1,
        ),
        (
            http::Version::HTTP_2,
            EgressProtocol::Http2,
            ProtocolHint::Http2,
        ),
        (
            http::Version::HTTP_3,
            EgressProtocol::Http3,
            ProtocolHint::Http3,
        ),
    ] {
        let mut parts = parts(http::Method::GET, "https://example.test/base", version);
        let plan = finalize(&mut parts, ProtocolHint::Auto, true).unwrap();
        assert_eq!(egress_for_hint(plan.protocol_hint), egress);
        assert_eq!(plan.protocol_hint, hint);
    }
}

#[test]
fn upgrade_and_extended_connect_require_exact_protocols() {
    let mut upgrade = parts(
        http::Method::GET,
        "https://example.test/base",
        http::Version::HTTP_11,
    );
    upgrade.headers.insert(
        http::header::CONNECTION,
        HeaderValue::from_static("upgrade"),
    );
    upgrade
        .headers
        .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
    let upgrade_plan = finalize(&mut upgrade, ProtocolHint::Auto, false).unwrap();
    assert_eq!(
        egress_for_hint(upgrade_plan.protocol_hint),
        EgressProtocol::Http1
    );

    let mut extended = parts(
        http::Method::CONNECT,
        "https://example.test/tunnel",
        http::Version::HTTP_2,
    );
    extended
        .extensions
        .insert(crate::Protocol::from_static("websocket"));
    let extended_plan = finalize(&mut extended, ProtocolHint::Auto, false).unwrap();
    assert_eq!(
        egress_for_hint(extended_plan.protocol_hint),
        EgressProtocol::Http2
    );
    assert_eq!(extended.uri, "https://example.test/tunnel");
}

#[test]
fn final_sanitization_restores_the_canonical_wire_host() {
    let mut request = parts(
        http::Method::GET,
        "https://example.test/chat",
        http::Version::HTTP_11,
    );
    request.headers.insert(
        http::header::CONNECTION,
        HeaderValue::from_static("upgrade, host"),
    );
    request
        .headers
        .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));

    finalize(&mut request, ProtocolHint::Auto, false).unwrap();

    assert_eq!(request.headers[http::header::HOST], "example.test");
    assert_eq!(request.headers[http::header::CONNECTION], "upgrade");
    assert_eq!(request.headers[http::header::UPGRADE], "websocket");
}

#[test]
fn ordinary_connect_uses_authority_form() {
    let mut connect = parts(
        http::Method::CONNECT,
        "example.test:443",
        http::Version::HTTP_11,
    );
    let plan = finalize(&mut connect, ProtocolHint::Auto, false).unwrap();
    assert_eq!(connect.uri, "example.test:443");
    assert_eq!(plan.protocol_hint(), ProtocolHint::Http1);
    assert_eq!(connect.version, http::Version::HTTP_11);
}

#[test]
fn invalid_protocol_combinations_fail() {
    let mut h2_upgrade = parts(
        http::Method::GET,
        "https://example.test/base",
        http::Version::HTTP_11,
    );
    h2_upgrade.headers.insert(
        http::header::CONNECTION,
        HeaderValue::from_static("upgrade"),
    );
    h2_upgrade
        .headers
        .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
    assert!(finalize(&mut h2_upgrade, ProtocolHint::Http2, false).is_err());

    let mut invalid_extension = parts(
        http::Method::GET,
        "https://example.test/base",
        http::Version::HTTP_2,
    );
    invalid_extension
        .extensions
        .insert(crate::Protocol::from_static("websocket"));
    assert!(finalize(&mut invalid_extension, ProtocolHint::Auto, false).is_err());
}

//= references/rfc/rfc8441.txt#section-4
//= type=test
//# o  A new pseudo-header field :protocol MAY be included on request
//#    HEADERS indicating the desired protocol to be spoken on the tunnel
//#    created by CONNECT.  The pseudo-header field is single valued and
//#    contains a value from the "Hypertext Transfer Protocol (HTTP)
//#    Upgrade Token Registry" located at
//#    <https://www.iana.org/assignments/http-upgrade-tokens/>
#[test]
fn extended_connect_protocol_must_be_a_non_empty_token() {
    for protocol in ["", "two words", "protocol/1", "one,two"] {
        let mut request = parts(
            http::Method::CONNECT,
            "https://example.test/tunnel",
            http::Version::HTTP_2,
        );
        request
            .extensions
            .insert(crate::Protocol::from_static(protocol));

        let error = finalize(&mut request, ProtocolHint::Http2, false)
            .err()
            .unwrap();
        assert!(
            matches!(error, AioductError::InvalidHeader(ref message) if message.contains("non-empty HTTP token")),
            "accepted protocol {protocol:?}: {error}"
        );
    }
}

//= references/rfc/rfc8441.txt#section-4
//= type=test
//# o  On requests that contain the :protocol pseudo-header field, the
//#    :scheme and :path pseudo-header fields of the target URI (see
//#    Section 5) MUST also be included.
#[test]
fn extended_connect_requires_h2_downstream_and_scheme_authority_path() {
    // HTTP/1.1 downstream cannot carry an RFC 8441 :protocol pseudo-header.
    let mut h1 = parts(
        http::Method::CONNECT,
        "https://example.test/tunnel",
        http::Version::HTTP_11,
    );
    h1.extensions
        .insert(crate::Protocol::from_static("websocket"));
    let error = finalize(&mut h1, ProtocolHint::Http2, false).err().unwrap();
    assert!(
        matches!(error, AioductError::Unsupported(ref message) if message.contains("HTTP/2 or HTTP/3 downstream")),
        "{error:?}"
    );

    // Authority-form target omits :scheme and :path and must be rejected.
    let mut authority_only = parts(
        http::Method::CONNECT,
        "example.test:443",
        http::Version::HTTP_2,
    );
    authority_only
        .extensions
        .insert(crate::Protocol::from_static("websocket"));
    let error = finalize(&mut authority_only, ProtocolHint::Http2, false)
        .err()
        .unwrap();
    assert!(
        matches!(error, AioductError::InvalidUrl(ref message) if message.contains(":scheme, :authority, and :path")),
        "{error:?}"
    );

    // Origin-form target omits :scheme and :authority and must be rejected.
    let mut origin_only = parts(http::Method::CONNECT, "/tunnel", http::Version::HTTP_2);
    origin_only
        .extensions
        .insert(crate::Protocol::from_static("websocket"));
    let error = finalize(&mut origin_only, ProtocolHint::Http2, false)
        .err()
        .unwrap();
    assert!(
        matches!(error, AioductError::InvalidUrl(ref message) if message.contains(":scheme, :authority, and :path")),
        "{error:?}"
    );

    // Empty-path URI (`https://example.test?q=1`) omits a valid :path and must be rejected.
    let mut empty_path = parts(
        http::Method::CONNECT,
        "https://example.test?q=1",
        http::Version::HTTP_2,
    );
    empty_path
        .extensions
        .insert(crate::Protocol::from_static("websocket"));
    let error = InboundRequestTarget::capture(&empty_path).unwrap_err();
    assert!(
        matches!(error, AioductError::InvalidUrl(ref message) if message.contains(":scheme, :authority, and :path")),
        "{error:?}"
    );
}

#[test]
fn hooks_cannot_create_remove_or_change_extended_connect_protocol() {
    let mut created = parts(
        http::Method::CONNECT,
        "https://example.test/tunnel",
        http::Version::HTTP_2,
    );
    let downstream = capture_downstream_connect_protocol(&mut created).unwrap();
    created
        .extensions
        .insert(crate::Protocol::from_static("websocket"));
    let error = finalize_after_hook(
        &mut created,
        ProtocolHint::Http2,
        false,
        downstream.as_deref(),
    )
    .err()
    .unwrap();
    assert!(
        matches!(error, AioductError::Unsupported(ref message) if message.contains("cannot create"))
    );

    for replacement in [None, Some("connect-udp")] {
        let mut changed = parts(
            http::Method::CONNECT,
            "https://example.test/tunnel",
            http::Version::HTTP_2,
        );
        changed
            .extensions
            .insert(crate::Protocol::from_static("websocket"));
        let downstream = capture_downstream_connect_protocol(&mut changed).unwrap();
        let inbound_target = InboundRequestTarget::capture(&changed).unwrap();
        changed.extensions.remove::<crate::Protocol>();
        if let Some(replacement) = replacement {
            changed
                .extensions
                .insert(crate::Protocol::from_static(replacement));
        }

        let error = finalize_with_inbound_target(
            &mut changed,
            &inbound_target,
            ProtocolHint::Http2,
            false,
            downstream.as_deref(),
        )
        .err()
        .unwrap();
        let expected = if replacement.is_some() {
            "cannot change"
        } else {
            "cannot remove"
        };
        assert!(
            matches!(error, AioductError::Unsupported(ref message) if message.contains(expected)),
            "unexpected protocol rewrite error: {error}"
        );
    }
}

#[test]
fn h3_extended_connect_and_cross_version_forwarding_work() {
    // H3 -> H2 Extended CONNECT (Negotiated without prefer_h3 picks HTTP/2).
    let mut h3_to_h2 = parts(
        http::Method::CONNECT,
        "https://example.test/tunnel",
        http::Version::HTTP_3,
    );
    h3_to_h2
        .extensions
        .insert(crate::Protocol::from_static("websocket"));
    let plan = finalize(&mut h3_to_h2, ProtocolHint::Auto, false).unwrap();
    assert_eq!(plan.protocol_hint(), ProtocolHint::Http2);
    assert_eq!(h3_to_h2.version, http::Version::HTTP_2);

    // H2 -> H3 Extended CONNECT (explicit HTTP/3).
    let mut h2_to_h3 = parts(
        http::Method::CONNECT,
        "https://example.test/tunnel",
        http::Version::HTTP_2,
    );
    h2_to_h3
        .extensions
        .insert(crate::Protocol::from_static("websocket"));
    let plan = finalize(&mut h2_to_h3, ProtocolHint::Http3, false).unwrap();
    assert_eq!(plan.protocol_hint(), ProtocolHint::Http3);
    assert_eq!(h2_to_h3.version, http::Version::HTTP_3);

    // H3 -> H3 Extended CONNECT (Preferred H3 policy on Negotiated).
    let mut h3_preferred = parts(
        http::Method::CONNECT,
        "https://example.test/tunnel",
        http::Version::HTTP_3,
    );
    h3_preferred
        .extensions
        .insert(crate::Protocol::from_static("websocket"));
    let inbound_target = InboundRequestTarget::capture(&h3_preferred).unwrap();
    let rewritten: Uri = "https://example.test/base".parse().unwrap();
    let plan = ForwardDispatchPlan::finalize(
        &mut h3_preferred,
        &rewritten,
        &inbound_target,
        &TrailerPolicy::default(),
        ProtocolHint::Auto,
        false,
        None,
        false,
        super::super::ForwardH3Policy::Preferred,
        true,
        Some("websocket"),
        http::Version::HTTP_3,
        &http::Method::CONNECT,
        true,
        false,
    )
    .unwrap();
    assert_eq!(plan.protocol_hint(), ProtocolHint::Http3);

    // Ordinary CONNECT over HTTP/3 is allowed when H3 is enabled on HTTPS upstream.
    let mut plain_h3 = parts(
        http::Method::CONNECT,
        "target.example:443",
        http::Version::HTTP_2,
    );
    let plan = finalize(&mut plain_h3, ProtocolHint::Http3, false).unwrap();
    assert_eq!(plan.protocol_hint(), ProtocolHint::Http3);
    assert_eq!(plain_h3.version, http::Version::HTTP_3);
    assert_eq!(plain_h3.uri, "target.example:443");
}

#[test]
fn http10_upgrade_is_rejected() {
    let mut upgrade = parts(
        http::Method::GET,
        "https://example.test/base",
        http::Version::HTTP_10,
    );
    upgrade.headers.insert(
        http::header::CONNECTION,
        HeaderValue::from_static("upgrade"),
    );
    upgrade
        .headers
        .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));

    assert!(finalize(&mut upgrade, ProtocolHint::Auto, false).is_err());
}

#[test]
fn options_asterisk_uses_protocol_specific_wire_targets() {
    let mut negotiated = parts(http::Method::OPTIONS, "*", http::Version::HTTP_11);
    let plan = finalize(&mut negotiated, ProtocolHint::Auto, false).unwrap();
    assert_eq!(plan.protocol_hint(), ProtocolHint::Http1);
    assert_eq!(negotiated.uri, "*");
    assert_eq!(negotiated.version, http::Version::HTTP_11);
    assert!(
        negotiated
            .extensions
            .get::<DeferredForwardTarget>()
            .is_none()
    );

    let mut h2 = parts(http::Method::OPTIONS, "*", http::Version::HTTP_11);
    let error = finalize(&mut h2, ProtocolHint::Http2, false).err().unwrap();
    assert!(
        matches!(error, AioductError::Unsupported(ref message) if message.contains("cannot be represented by the HTTP/2 transport")),
        "{error}"
    );

    let mut h3 = parts(http::Method::OPTIONS, "*", http::Version::HTTP_11);
    let error = finalize(&mut h3, ProtocolHint::Http3, false).err().unwrap();
    assert!(
        matches!(error, AioductError::Unsupported(ref message) if message.contains("cannot encode authority-free OPTIONS *")),
        "{error}"
    );
}

#[test]
fn rewrite_exposes_server_wide_options_provenance_to_hooks() {
    fn hook_uri(target: Uri, version: http::Version) -> Uri {
        let mut builder = http::Request::builder()
            .method(http::Method::OPTIONS)
            .uri(target)
            .version(version);
        if version == http::Version::HTTP_11 {
            builder = builder.header(http::header::HOST, "downstream.test");
        }
        let request = builder.body(()).unwrap();
        let (mut parts, ()) = request.into_parts();
        let upstream: Uri = "https://upstream.test/base".parse().unwrap();
        rewrite_for_upstream(
            &mut parts,
            ForwardRewrite {
                upstream: &upstream,
                strip_prefix: None,
                preserve_host: false,
                forward_headers: &[],
                extra_headers: &HeaderMap::new(),
                remove_headers: &[],
            },
        )
        .unwrap();
        parts.uri
    }

    assert_eq!(hook_uri(Uri::from_static("*"), http::Version::HTTP_11), "*");

    let pathless_absolute = Uri::builder()
        .scheme("http")
        .authority("downstream.test")
        .path_and_query("*")
        .build()
        .unwrap();
    let exposed = hook_uri(pathless_absolute, http::Version::HTTP_2);
    assert_eq!(exposed.scheme_str(), Some("https"));
    assert_eq!(exposed.authority().unwrap(), "upstream.test");
    assert_eq!(exposed.path_and_query().unwrap(), "*");
}

#[test]
fn pathless_absolute_options_retains_authority_on_h2_and_h3() {
    for hint in [ProtocolHint::Http2, ProtocolHint::Http3] {
        let mut parts = parts(http::Method::OPTIONS, "/", http::Version::HTTP_11);
        let inbound_target = InboundRequestTarget::Absolute {
            authority: "downstream.test".parse().unwrap(),
            scheme: Scheme::HTTPS,
            server_wide_options: true,
        };
        let rewritten: Uri = "https://example.test/base".parse().unwrap();
        parts.uri = Uri::builder()
            .scheme("https")
            .authority("example.test")
            .path_and_query("*")
            .build()
            .unwrap();
        parts
            .headers
            .insert(http::header::HOST, HeaderValue::from_static("example.test"));

        let plan = ForwardDispatchPlan::finalize(
            &mut parts,
            &rewritten,
            &inbound_target,
            &TrailerPolicy::default(),
            hint,
            false,
            None,
            false,
            super::super::ForwardH3Policy::Enabled,
            true,
            None,
            http::Version::HTTP_11,
            &http::Method::OPTIONS,
            true,
            false,
        )
        .unwrap();
        plan.apply(&mut parts, true).unwrap();

        assert_eq!(parts.uri.scheme_str(), Some("https"));
        assert_eq!(parts.uri.authority().unwrap(), "example.test");
        assert_eq!(parts.uri.path_and_query().unwrap(), "*");
        assert_eq!(
            parts.version,
            if hint == ProtocolHint::Http2 {
                http::Version::HTTP_2
            } else {
                http::Version::HTTP_3
            }
        );
        assert_eq!(
            parts.extensions.get::<ForwardAsteriskAuthority>(),
            (hint == ProtocolHint::Http3).then_some(&ForwardAsteriskAuthority::Include)
        );
    }
}

#[test]
fn hook_request_targets_are_revalidated_without_losing_target_form() {
    let rewritten: Uri = "https://example.test/base".parse().unwrap();

    let malformed = "relative";
    let hook_uri: Uri = malformed.parse().unwrap();
    assert!(
        resolve_hook_uri(&rewritten, &hook_uri, &http::Method::OPTIONS,).is_err(),
        "accepted hook target {malformed}"
    );

    let (_, literal) =
        resolve_hook_uri(&rewritten, &Uri::from_static("*"), &http::Method::OPTIONS).unwrap();
    assert_eq!(
        literal,
        Some(ServerWideOptions {
            authority_in_target: false
        })
    );

    let absolute = Uri::builder()
        .scheme("https")
        .authority("hook.test")
        .path_and_query("*")
        .build()
        .unwrap();
    let (absolute, server_wide) =
        resolve_hook_uri(&rewritten, &absolute, &http::Method::OPTIONS).unwrap();
    assert_eq!(absolute.path_and_query().unwrap(), "*");
    assert_eq!(
        server_wide,
        Some(ServerWideOptions {
            authority_in_target: true
        })
    );
}

#[test]
fn hook_absolute_targets_normalize_only_an_empty_non_options_path() {
    let rewritten: Uri = "https://example.test/base".parse().unwrap();

    let query_only = Uri::builder()
        .scheme("https")
        .authority("hook.test")
        .path_and_query("?x=1")
        .build()
        .unwrap();
    let (resolved, server_wide) =
        resolve_hook_uri(&rewritten, &query_only, &http::Method::GET).unwrap();
    assert_eq!(resolved, "https://hook.test/?x=1");
    assert_eq!(server_wide, None);
}

#[test]
fn final_empty_host_is_rewritten_or_rejected_by_preserve_host() {
    let fallback = "upstream.test:8443".parse().unwrap();
    let mut rewritten = HeaderMap::new();
    rewritten.insert(http::header::HOST, HeaderValue::from_static(""));
    assert_eq!(
        forwarded_authority(&mut rewritten, &fallback, false, None).unwrap(),
        fallback
    );
    assert_eq!(rewritten[http::header::HOST], "upstream.test:8443");

    let mut preserved = HeaderMap::new();
    preserved.insert(http::header::HOST, HeaderValue::from_static(""));
    assert!(forwarded_authority(&mut preserved, &fallback, true, None).is_err());
    assert_eq!(preserved[http::header::HOST], "");
}

#[test]
fn method_rewrites_preserve_head_and_connect_semantic_classes() {
    for (downstream, upstream, allowed) in [
        (http::Method::GET, http::Method::POST, true),
        (http::Method::HEAD, http::Method::HEAD, true),
        (http::Method::CONNECT, http::Method::CONNECT, true),
        (http::Method::GET, http::Method::HEAD, false),
        (http::Method::HEAD, http::Method::GET, false),
        (http::Method::GET, http::Method::CONNECT, false),
        (http::Method::CONNECT, http::Method::GET, false),
    ] {
        assert_eq!(
            validate_method_rewrite(&downstream, &upstream).is_ok(),
            allowed,
            "{downstream} -> {upstream}"
        );
    }
}

#[test]
fn http11_request_framing_preserves_streamed_data_and_declared_trailers() {
    let mut unknown_length = HeaderMap::new();
    apply_http11_request_framing(&mut unknown_length, true, false).unwrap();
    assert_eq!(unknown_length[http::header::TRANSFER_ENCODING], "chunked");

    let mut fixed_length = HeaderMap::new();
    fixed_length.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("4"));
    apply_http11_request_framing(&mut fixed_length, true, false).unwrap();
    assert_eq!(fixed_length[http::header::CONTENT_LENGTH], "4");
    assert!(!fixed_length.contains_key(http::header::TRANSFER_ENCODING));

    fixed_length.insert(
        http::header::TRAILER,
        HeaderValue::from_static("x-checksum"),
    );
    apply_http11_request_framing(&mut fixed_length, true, true).unwrap();
    assert!(!fixed_length.contains_key(http::header::CONTENT_LENGTH));
    assert_eq!(fixed_length[http::header::TRANSFER_ENCODING], "chunked");
}

#[test]
fn end_stream_request_framing_removes_trailer_declarations() {
    for version in [
        http::Version::HTTP_11,
        http::Version::HTTP_2,
        http::Version::HTTP_3,
    ] {
        let framing = DeferredForwardFraming {
            has_body: false,
            has_trailer_declaration: true,
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::TRAILER,
            HeaderValue::from_static("x-checksum"),
        );
        headers.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );

        framing.apply(&mut headers, version).unwrap();

        assert!(!headers.contains_key(http::header::TRAILER));
        assert!(!headers.contains_key(http::header::TRANSFER_ENCODING));
    }
}

#[test]
fn negotiated_h2_framing_removes_http1_transfer_encoding() {
    let framing = DeferredForwardFraming {
        has_body: true,
        has_trailer_declaration: true,
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked"),
    );

    framing.apply(&mut headers, http::Version::HTTP_2).unwrap();

    assert!(!headers.contains_key(http::header::TRANSFER_ENCODING));
}

//= references/rfc/rfc9112.txt#section-3.2.1
//= type=test
//# When making a request directly to an origin server, other than a
//# CONNECT or server-wide OPTIONS request (as detailed below), a client
//# MUST send only the absolute path and query components of the target
//# URI as the request-target.  If the target URI's path component is
//# empty, the client MUST send "/" as the path within the origin-form of
//# request-target.
#[test]
fn origin_form_normalizes_empty_path_and_preserves_query() {
    let rewritten: Uri = "https://example.test/base".parse().unwrap();

    let empty_path: Uri = "https://hook.test".parse().unwrap();
    let (resolved, server_wide) =
        resolve_hook_uri(&rewritten, &empty_path, &http::Method::GET).unwrap();
    assert_eq!(resolved, "https://hook.test/");
    assert_eq!(server_wide, None);
    assert_eq!(
        request_uri(&resolved, RequestTargetForm::Origin, None).unwrap(),
        "/"
    );

    let query_only = Uri::builder()
        .scheme("https")
        .authority("hook.test")
        .path_and_query("?a=1")
        .build()
        .unwrap();
    let (resolved, server_wide) =
        resolve_hook_uri(&rewritten, &query_only, &http::Method::GET).unwrap();
    assert_eq!(resolved, "https://hook.test/?a=1");
    assert_eq!(server_wide, None);
    assert_eq!(
        request_uri(&resolved, RequestTargetForm::Origin, None).unwrap(),
        "/?a=1"
    );
}

//= references/rfc/rfc9112.txt#section-3.2.4
//= type=test
//# When a client wishes to request OPTIONS for the server as a whole, as
//# opposed to a specific named resource of that server, the client MUST
//# send only "*" (%x2A) as the request-target.
//
//= references/rfc/rfc9112.txt#section-3.2.4
//= type=test
//# If a proxy receives an OPTIONS request with an absolute-form of
//# request-target in which the URI has an empty path and no query
//# component, then the last proxy on the request chain MUST send a
//# request-target of "*" when it forwards the request to the indicated
//# origin server.
#[test]
fn pathless_absolute_options_forwards_as_asterisk_on_http11() {
    // In `http::Uri`, a pathless absolute-form OPTIONS target with authority is
    // represented by `scheme + authority + path_and_query("*")` (whose Display
    // omits the `*` per RFC 9112 §3.2.4: `http://www.example.org:8001`).
    let pathless_absolute = Uri::builder()
        .scheme("http")
        .authority("www.example.org:8001")
        .path_and_query("*")
        .build()
        .unwrap();
    assert_eq!(pathless_absolute.to_string(), "http://www.example.org:8001");

    let mut request = http::Request::builder()
        .method(http::Method::OPTIONS)
        .uri(pathless_absolute)
        .version(http::Version::HTTP_2)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let upstream: Uri = "http://origin.test:8001".parse().unwrap();
    let rewritten = rewrite_for_upstream(
        &mut request,
        ForwardRewrite {
            upstream: &upstream,
            strip_prefix: None,
            preserve_host: true,
            forward_headers: &[],
            extra_headers: &HeaderMap::new(),
            remove_headers: &[],
        },
    )
    .unwrap();

    let plan = ForwardDispatchPlan::finalize(
        &mut request,
        &rewritten.uri,
        &rewritten.inbound_target,
        &rewritten.trailer_policy,
        ProtocolHint::Http1,
        false,
        None,
        false,
        super::super::ForwardH3Policy::Enabled,
        true,
        None,
        http::Version::HTTP_2,
        &http::Method::OPTIONS,
        false,
        true,
    )
    .unwrap();
    plan.apply(&mut request, true).unwrap();

    assert_eq!(request.uri, "*");
    assert_eq!(request.headers[HOST], "www.example.org:8001");

    // Direct HTTP/1.1 `OPTIONS *` also forwards with `*` request-target.
    let mut h1_asterisk = parts(http::Method::OPTIONS, "*", http::Version::HTTP_11);
    let h1_plan = finalize(&mut h1_asterisk, ProtocolHint::Http1, false).unwrap();
    assert_eq!(h1_plan.protocol_hint(), ProtocolHint::Http1);
    assert_eq!(h1_asterisk.uri, "*");
}

//= references/rfc/rfc9110.txt#section-7.2
//= type=test
//# A user agent MUST generate a Host header field in a request
//# unless it sends that information as an ":authority" pseudo-header
//# field.
//
//= references/rfc/rfc9112.txt#section-3.2
//= type=test
//# A client MUST send a Host header field (Section 7.2 of [HTTP]) in all
//# HTTP/1.1 request messages.  If the target URI includes an authority
//# component, then a client MUST send a field value for Host that is
//# identical to that authority component, excluding any userinfo
//# subcomponent and its "@" delimiter (Section 4.2 of [HTTP]).  If the
//# authority component is missing or undefined for the target URI, then
//# a client MUST send a Host header field with an empty field value.
#[test]
fn rewrite_replaces_host_ignoring_forward_header_host_and_rejects_userinfo_upstream() {
    let mut request = parts(
        http::Method::GET,
        "http://target.example/resource",
        http::Version::HTTP_11,
    );
    request
        .headers
        .insert(HOST, HeaderValue::from_static("spoofed.example"));
    let upstream: Uri = "http://upstream.example:8080/base".parse().unwrap();

    // Even if `HOST` is listed in `forward_headers`, RFC 9112 section 3.2.2
    // requires replacing Host with the absolute-form target (when preserving)
    // or the upstream authority (when not preserving).
    let mut preserved = request.clone();
    rewrite_for_upstream(
        &mut preserved,
        ForwardRewrite {
            upstream: &upstream,
            strip_prefix: None,
            preserve_host: true,
            forward_headers: &[HOST],
            extra_headers: &HeaderMap::new(),
            remove_headers: &[],
        },
    )
    .unwrap();
    assert_eq!(preserved.headers[HOST], "target.example");

    let mut replaced = request.clone();
    rewrite_for_upstream(
        &mut replaced,
        ForwardRewrite {
            upstream: &upstream,
            strip_prefix: None,
            preserve_host: false,
            forward_headers: &[HOST],
            extra_headers: &HeaderMap::new(),
            remove_headers: &[],
        },
    )
    .unwrap();
    assert_eq!(replaced.headers[HOST], "upstream.example:8080");

    // Upstream URIs containing userinfo must be rejected before generating Host.
    let userinfo_upstream: Uri = "http://user:pass@upstream.example/base".parse().unwrap();
    assert!(
        rewrite_for_upstream(
            &mut request,
            ForwardRewrite {
                upstream: &userinfo_upstream,
                strip_prefix: None,
                preserve_host: false,
                forward_headers: &[],
                extra_headers: &HeaderMap::new(),
                remove_headers: &[],
            },
        )
        .is_err()
    );
}

#[test]
fn ordinary_connect_hook_rejects_non_authority_and_invalid_inbound_targets() {
    let rewritten: Uri = "http://upstream.example/".parse().unwrap();

    // Even when a hook rewrites `parts.uri` to a valid authority-form target,
    // an ordinary CONNECT with a non-authority inbound target must be rejected.
    let mut from_origin = parts(
        http::Method::CONNECT,
        "retarget.example:8443",
        http::Version::HTTP_11,
    );
    let invalid_inbound = InboundRequestTarget::Origin {
        authority: Some("original.example:443".parse().unwrap()),
    };
    let err = ForwardDispatchPlan::finalize(
        &mut from_origin,
        &rewritten,
        &invalid_inbound,
        &TrailerPolicy::default(),
        ProtocolHint::Http1,
        false,
        None,
        false,
        super::super::ForwardH3Policy::Enabled,
        true,
        None,
        http::Version::HTTP_11,
        &http::Method::CONNECT,
        false,
        false,
    )
    .err()
    .unwrap();
    assert!(
        matches!(err, AioductError::InvalidUrl(ref msg) if msg.contains("authority-form inbound target")),
        "{err}"
    );

    // Hook rewriting an ordinary CONNECT target to non-authority, portless, or
    // userinfo targets must be rejected.
    for bad_target in [
        "/tunnel",
        "http://retarget.example:8443/",
        "retarget.example",
        "user@retarget.example:8443",
    ] {
        let mut request = parts(
            http::Method::CONNECT,
            "original.example:443",
            http::Version::HTTP_11,
        );
        let inbound_target = InboundRequestTarget::capture(&request).unwrap();
        request.uri = bad_target.parse().unwrap();

        let err = ForwardDispatchPlan::finalize(
            &mut request,
            &rewritten,
            &inbound_target,
            &TrailerPolicy::default(),
            ProtocolHint::Http1,
            false,
            None,
            false,
            super::super::ForwardH3Policy::Enabled,
            true,
            None,
            http::Version::HTTP_11,
            &http::Method::CONNECT,
            false,
            false,
        )
        .err()
        .unwrap();
        assert!(
            matches!(
                err,
                AioductError::InvalidUrl(_) | AioductError::InvalidHeader(_)
            ),
            "accepted bad CONNECT hook target {bad_target:?}: {err}"
        );
    }
}

#[test]
fn rewrite_for_upstream_strips_inbound_alt_used_by_default_and_honors_opt_in() {
    let upstream: Uri = "https://upstream.example:8443".parse().unwrap();
    let alt_used = HeaderName::from_static("alt-used");

    let mut default_parts = parts(http::Method::GET, "/items", http::Version::HTTP_2);
    default_parts.headers.insert(
        alt_used.clone(),
        HeaderValue::from_static("edge.downstream.test:443"),
    );
    rewrite_for_upstream(
        &mut default_parts,
        ForwardRewrite {
            upstream: &upstream,
            strip_prefix: None,
            preserve_host: false,
            forward_headers: &[],
            extra_headers: &HeaderMap::new(),
            remove_headers: &[],
        },
    )
    .unwrap();
    assert!(
        !default_parts.headers.contains_key(&alt_used),
        "inbound Alt-Used must be stripped before forwarding upstream"
    );

    let mut opt_in_parts = parts(http::Method::GET, "/items", http::Version::HTTP_2);
    opt_in_parts.headers.insert(
        alt_used.clone(),
        HeaderValue::from_static("edge.downstream.test:443"),
    );
    rewrite_for_upstream(
        &mut opt_in_parts,
        ForwardRewrite {
            upstream: &upstream,
            strip_prefix: None,
            preserve_host: false,
            forward_headers: std::slice::from_ref(&alt_used),
            extra_headers: &HeaderMap::new(),
            remove_headers: &[],
        },
    )
    .unwrap();
    assert_eq!(
        opt_in_parts.headers.get(&alt_used),
        Some(&HeaderValue::from_static("edge.downstream.test:443"))
    );
}
