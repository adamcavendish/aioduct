#![no_main]

use aioduct::__fuzz::forward::{
    HeaderProtocol, ResponseHeaderPolicy, connection_options, deferred_te,
    downstream_accepts_response_trailers, h1_upgrade_offer, is_h1_upgrade, is_h2c_upgrade,
    sanitize_request, validate_final_request_headers, validate_inbound_request_headers,
    validate_inbound_response_headers,
};
use aioduct::__fuzz::h2_h3_field_policy::{
    FuzzFieldDirection as FieldDirection, is_forbidden_trailer_field,
};
use arbitrary::Unstructured;
use bytes::Bytes;
use http::header::{
    CONNECTION, CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue, TE, TRAILER, TRANSFER_ENCODING,
    UPGRADE,
};
use http::{Method, StatusCode, Version};
use http_body::Frame;
use libfuzzer_sys::fuzz_target;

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
    let _ = deferred_te(&headers, downstream_accepts_trailers);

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

const HEADER_NAMES: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade",
    "http2-settings",
    "trailer",
    "content-length",
    "content-type",
    "authorization",
    "cookie",
    "set-cookie",
    "host",
    "x-hop-secret",
    "x-checksum",
    "x-custom",
    "x-second-hop",
];

const HEADER_VALUES: &[&str] = &[
    "keep-alive",
    "close",
    "upgrade",
    "upgrade, host",
    "te, x-hop-secret",
    "x-hop-secret, bad token",
    "trailers",
    "gzip",
    "chunked",
    "websocket",
    "h2c",
    "websocket, h2c",
    "x-checksum, authorization, content-type, x-hop-secret",
    "0",
    "5",
    "5, 5",
    "5, 6",
    "AAMAAABkAAQAAP__",
    " leading-space",
    "trailing-space ",
    "",
];

fn pick_version(u: &mut Unstructured<'_>) -> Version {
    match u.int_in_range(0..=4).unwrap_or(1) {
        0 => Version::HTTP_10,
        1 => Version::HTTP_11,
        2 => Version::HTTP_2,
        3 => Version::HTTP_3,
        _ => Version::HTTP_09,
    }
}

fn pick_header_protocol(u: &mut Unstructured<'_>) -> FuzzHeaderProtocol {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => FuzzHeaderProtocol::Negotiated,
        1 => FuzzHeaderProtocol::Http10,
        2 => FuzzHeaderProtocol::Http11,
        3 => FuzzHeaderProtocol::Http2,
        _ => FuzzHeaderProtocol::Http3,
    }
}

fn pick_method(u: &mut Unstructured<'_>) -> Method {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 => Method::GET,
        1 => Method::HEAD,
        2 => Method::POST,
        3 => Method::OPTIONS,
        4 => Method::CONNECT,
        _ => Method::PUT,
    }
}

fn pick_status(u: &mut Unstructured<'_>) -> StatusCode {
    match u.int_in_range(0..=9).unwrap_or(0) {
        0 => StatusCode::CONTINUE,
        1 => StatusCode::SWITCHING_PROTOCOLS,
        2 => StatusCode::EARLY_HINTS,
        3 => StatusCode::OK,
        4 => StatusCode::CREATED,
        5 => StatusCode::NO_CONTENT,
        6 => StatusCode::RESET_CONTENT,
        7 => StatusCode::NOT_MODIFIED,
        8 => StatusCode::BAD_GATEWAY,
        _ => {
            StatusCode::from_u16(u.int_in_range(100..=599).unwrap_or(200)).unwrap_or(StatusCode::OK)
        }
    }
}

fn build_headers(u: &mut Unstructured<'_>, max: usize) -> HeaderMap {
    let mut map = HeaderMap::new();
    let count = u.int_in_range(0..=max).unwrap_or(0);
    for _ in 0..count {
        let name = if u.arbitrary::<bool>().unwrap_or(true) {
            let idx = u.int_in_range(0..=(HEADER_NAMES.len() - 1)).unwrap_or(0);
            HeaderName::from_static(HEADER_NAMES[idx])
        } else {
            let raw: Vec<u8> = u.arbitrary().unwrap_or_default();
            let Ok(n) = HeaderName::from_bytes(&raw[..raw.len().min(32)]) else {
                continue;
            };
            n
        };
        let value = if u.arbitrary::<bool>().unwrap_or(true) {
            let idx = u.int_in_range(0..=(HEADER_VALUES.len() - 1)).unwrap_or(0);
            HeaderValue::from_static(HEADER_VALUES[idx])
        } else {
            let raw: Vec<u8> = u.arbitrary().unwrap_or_default();
            let Ok(v) = HeaderValue::from_bytes(&raw[..raw.len().min(96)]) else {
                continue;
            };
            v
        };
        map.append(name, value);
    }
    map
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    // Raw mode: interpret raw bytes as lines of `name: value` headers across key protocols.
    if let Ok(text) = std::str::from_utf8(data) {
        let mut raw_headers = HeaderMap::new();
        for line in text.lines().take(24) {
            if let Some((k, v)) = line.split_once(':')
                && let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.trim().as_bytes()),
                    HeaderValue::from_bytes(v.as_bytes()),
                )
            {
                raw_headers.append(name, val);
            }
        }
        if !raw_headers.is_empty() {
            check_forward_request_headers_and_trailers(
                Version::HTTP_11,
                FuzzHeaderProtocol::Http11,
                raw_headers.clone(),
                false,
                true,
                raw_headers.clone(),
                Version::HTTP_11,
            );
            check_forward_response_headers_and_body(
                FuzzHeaderProtocol::Http11,
                Some(Version::HTTP_11),
                Method::GET,
                StatusCode::OK,
                raw_headers.clone(),
                true,
                None,
                StatusCode::OK,
                vec![Bytes::from_static(b"body")],
                raw_headers,
            );
        }
    }

    // Structured mode: systematically explore request/response sanitization and trailer policies.
    let mut u = Unstructured::new(data);
    let mode = u.int_in_range(0..=1).unwrap_or(0);
    if mode == 0 {
        let inbound_version = pick_version(&mut u);
        let egress_protocol = pick_header_protocol(&mut u);
        let headers = build_headers(&mut u, 10);
        let h1_upgrade_request = u.arbitrary::<bool>().unwrap_or(false);
        let downstream_accepts_trailers = u.arbitrary::<bool>().unwrap_or(false);
        let request_trailers = build_headers(&mut u, 6);
        let selected_egress_version = pick_version(&mut u);
        check_forward_request_headers_and_trailers(
            inbound_version,
            egress_protocol,
            headers,
            h1_upgrade_request,
            downstream_accepts_trailers,
            request_trailers,
            selected_egress_version,
        );
    } else {
        let downstream_protocol = pick_header_protocol(&mut u);
        let source_version = if u.arbitrary::<bool>().unwrap_or(true) {
            Some(pick_version(&mut u))
        } else {
            None
        };
        let request_method = pick_method(&mut u);
        let status = pick_status(&mut u);
        let headers = build_headers(&mut u, 10);
        let downstream_accepts_trailers = u.arbitrary::<bool>().unwrap_or(false);
        let upgrade_offer_headers = if u.arbitrary::<bool>().unwrap_or(false) {
            Some(build_headers(&mut u, 4))
        } else {
            None
        };
        let hook_status = pick_status(&mut u);
        let chunk_count = u.int_in_range(0..=4).unwrap_or(0);
        let mut chunks = Vec::with_capacity(chunk_count);
        for _ in 0..chunk_count {
            let bytes: Vec<u8> = u.arbitrary().unwrap_or_default();
            chunks.push(Bytes::from(bytes[..bytes.len().min(32)].to_vec()));
        }
        let response_trailers = build_headers(&mut u, 6);
        check_forward_response_headers_and_body(
            downstream_protocol,
            source_version,
            request_method,
            status,
            headers,
            downstream_accepts_trailers,
            upgrade_offer_headers,
            hook_status,
            chunks,
            response_trailers,
        );
    }
});
