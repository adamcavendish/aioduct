#![forbid(unsafe_code)]

use http::header::{
    ACCEPT, ACCEPT_ENCODING, ACCEPT_LANGUAGE, COOKIE, HOST, HeaderName, HeaderValue, IF_MATCH,
    IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE, VARY,
};
use http::{HeaderMap, Method, StatusCode, Uri};

use crate::error::AioductError;

use super::CacheEntry;
use super::headers::trim_ows;

pub(crate) fn is_stale_if_error_status(status: StatusCode) -> bool {
    //= references/rfc/rfc5861.txt#section-4
    //# In this context, an error is any situation that would result in a
    //# 500, 502, 503, or 504 HTTP response status code being returned.
    matches!(status.as_u16(), 500 | 502 | 503 | 504)
}

// Non-network configuration, capability, and local errors are not origin failures.
pub(crate) fn allows_stale_on_error(error: &AioductError) -> bool {
    match error.unwrap_context() {
        AioductError::Unsupported(_)
        | AioductError::ZeroLimit { .. }
        | AioductError::InvalidConfig { .. }
        | AioductError::InvalidMethod(_)
        | AioductError::BodyEncode { .. }
        | AioductError::BodyStream { .. }
        | AioductError::ChunkDownload(_)
        | AioductError::Entropy { .. }
        | AioductError::Internal { .. } => false,
        #[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
        AioductError::WasiHost(_) => false,
        #[cfg(feature = "wasi-p2")]
        AioductError::Wasi(
            crate::wasi_p2::WasiError::ConfigurationError
            | crate::wasi_p2::WasiError::RequestOptionUnsupported { .. }
            | crate::wasi_p2::WasiError::ResourceHandle { .. }
            | crate::wasi_p2::WasiError::RequestDenied
            | crate::wasi_p2::WasiError::RequestLengthRequired
            | crate::wasi_p2::WasiError::RequestBodySizeExceeded { .. },
        ) => false,
        AioductError::Tls(tls) => tls.is_connection_failure(),
        AioductError::Proxy(proxy) => proxy.is_connection_failure(),
        AioductError::HttpProtocol(protocol) => !matches!(
            protocol,
            crate::HttpProtocolError::RequestBody { .. }
                | crate::HttpProtocolError::BodyWriteAborted { .. }
                | crate::HttpProtocolError::UpgradeUnavailable { .. }
                | crate::HttpProtocolError::Http2Reset {
                    origin: crate::PeerOrigin::Local,
                    ..
                }
                | crate::HttpProtocolError::Http2GoAway {
                    origin: crate::PeerOrigin::Local,
                    ..
                }
                | crate::HttpProtocolError::QuicConnect {
                    kind: crate::QuicConnectErrorKind::InvalidServerName
                        | crate::QuicConnectErrorKind::InvalidRemoteAddress
                        | crate::QuicConnectErrorKind::NoDefaultClientConfig
                        | crate::QuicConnectErrorKind::UnsupportedVersion,
                    ..
                }
        ),
        _ => true,
    }
}

pub(crate) fn is_cacheable_method(method: &Method) -> bool {
    //= references/rfc/rfc9111.txt#section-3
    //# *  the request method is understood by the cache;
    *method == Method::GET || *method == Method::HEAD
}

pub(super) fn is_cacheable_status(status: StatusCode) -> bool {
    //= references/rfc/rfc9111.txt#section-3
    //# *  the response status code is final (see Section 15 of [HTTP]);
    //
    //= references/rfc/rfc9111.txt#section-3.3
    //# However, a cache MUST NOT
    //# store incomplete or partial-content responses if it does not support
    //# the Range and Content-Range header fields or if it does not
    //# understand the range units used in those fields.
    matches!(
        status.as_u16(),
        200 | 203 | 204 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501
    )
}

pub(super) fn is_unsafe_method(method: &Method) -> bool {
    !matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    )
}

pub(super) fn has_conditional_headers(headers: &HeaderMap) -> bool {
    headers.contains_key(IF_MATCH)
        || headers.contains_key(IF_NONE_MATCH)
        || headers.contains_key(IF_MODIFIED_SINCE)
        || headers.contains_key(IF_UNMODIFIED_SINCE)
        || headers.contains_key(IF_RANGE)
}

// Cache lookup precedes connection selection. A missing Host in that snapshot
// may still become an automatic Host on HTTP/1, so it is not a known absence.
pub(super) fn unresolved_host(name: &HeaderName, headers: &HeaderMap) -> bool {
    name == HOST && !headers.contains_key(HOST)
}

pub(super) fn vary_contains_star(headers: &HeaderMap) -> bool {
    for value in headers.get_all(VARY) {
        let Ok(raw) = value.to_str() else {
            return true;
        };
        if raw
            .split(',')
            .map(|field| field.trim_matches([' ', '\t']))
            .any(|field| field == "*")
        {
            return true;
        }
    }
    false
}

fn is_comma_list_request_header(name: &HeaderName) -> bool {
    *name == ACCEPT || *name == ACCEPT_ENCODING || *name == ACCEPT_LANGUAGE
}

fn normalize_unquoted_comma_ows(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut in_quotes = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quotes = true;
            out.push(b);
            i += 1;
            continue;
        }
        if b == b',' {
            while out.last().is_some_and(|prev| matches!(prev, b' ' | b'\t')) {
                out.pop();
            }
            out.extend_from_slice(b", ");
            i += 1;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            continue;
        }
        out.push(b);
        i += 1;
    }
    out
}

/// Normalize a request header's values for RFC 9111 §4.1 `Vary` comparison.
///
/// Returns `None` when the header field is absent so an absent field matches
/// only another absent field (never an empty header value).
fn normalized_vary_field_bytes<'a>(
    name: &HeaderName,
    values: impl IntoIterator<Item = &'a HeaderValue>,
) -> Option<Vec<u8>> {
    //= references/rfc/rfc9111.txt#section-4.1
    //# If (after any normalization that might take place) a header field is
    //# absent from a request, it can only match another request if it is
    //# also absent there.
    let mut iter = values.into_iter();
    let first = iter.next()?;
    let sep: &[u8] = if *name == COOKIE { b"; " } else { b", " };
    let mut combined = trim_ows(first.as_bytes()).to_vec();
    for value in iter {
        combined.extend_from_slice(sep);
        combined.extend_from_slice(trim_ows(value.as_bytes()));
    }
    if is_comma_list_request_header(name) {
        Some(normalize_unquoted_comma_ows(&combined))
    } else {
        Some(combined)
    }
}

pub(super) fn vary_matches(entry: &CacheEntry, request_headers: &HeaderMap) -> bool {
    //= references/rfc/rfc9111.txt#section-4.1
    //# A stored response with a Vary header field value containing a member
    //# "*" always fails to match.
    if vary_contains_star(&entry.headers) {
        return false;
    }
    //= references/rfc/rfc9111.txt#section-4.1
    //# When a cache receives a request that can be satisfied by a stored
    //# response and that stored response contains a Vary header field
    //# (Section 12.5.5 of [HTTP]), the cache MUST NOT use that stored
    //# response without revalidation unless all the presented request header
    //# fields nominated by that Vary field value match those fields in the
    //# original request (i.e., the request that caused the cached response
    //# to be stored).
    entry.request_vary_headers.iter().all(|(name, stored)| {
        !unresolved_host(name, request_headers)
            && normalized_vary_field_bytes(name, request_headers.get_all(name).iter())
                == normalized_vary_field_bytes(name, stored.iter())
    })
}

pub(super) fn same_vary_key(
    a: &[(HeaderName, Vec<HeaderValue>)],
    b: &[(HeaderName, Vec<HeaderValue>)],
) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|((na, va), (nb, vb))| {
            na == nb
                && normalized_vary_field_bytes(na, va.iter())
                    == normalized_vary_field_bytes(nb, vb.iter())
        })
}

fn effective_port(uri: &Uri) -> Option<u16> {
    if let Some(port) = uri.port_u16() {
        return Some(port);
    }
    match uri.scheme_str()? {
        s if s.eq_ignore_ascii_case("http") => Some(80),
        s if s.eq_ignore_ascii_case("https") => Some(443),
        _ => None,
    }
}

pub(super) fn same_origin(a: &Uri, b: &Uri) -> bool {
    let (Some(sa), Some(sb)) = (a.scheme_str(), b.scheme_str()) else {
        return false;
    };
    let (Some(ha), Some(hb)) = (a.host(), b.host()) else {
        return false;
    };
    let (Some(pa), Some(pb)) = (effective_port(a), effective_port(b)) else {
        return false;
    };
    sa.eq_ignore_ascii_case(sb) && ha.eq_ignore_ascii_case(hb) && pa == pb
}

/// Resolve a `Location` or `Content-Location` URI reference against the request
/// target URI and return it only if its RFC 9110 §4.3.1 origin matches `base`.
pub(super) fn resolve_same_origin_invalidation_uri(base: &Uri, reference: &str) -> Option<Uri> {
    let reference = reference.trim_matches([' ', '\t']);
    if reference.is_empty() || reference.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let base_url = url::Url::parse(&base.to_string()).ok()?;
    let mut resolved = base_url.join(reference).ok()?;
    if !matches!(resolved.scheme(), "http" | "https") {
        return None;
    }
    resolved.set_fragment(None);
    let candidate: Uri = resolved.as_str().parse().ok()?;
    //= references/rfc/rfc9111.txt#section-4.4
    //# However, a cache MUST NOT trigger an
    //# invalidation under these conditions if the origin (Section 4.3.1 of
    //# [HTTP]) of the URI to be invalidated differs from that of the target
    //# URI (Section 7.1 of [HTTP]).
    same_origin(base, &candidate).then_some(candidate)
}

#[cfg(any(not(target_arch = "wasm32"), test, feature = "__fuzz"))]
pub(crate) fn is_response_cacheable(status: StatusCode, headers: &HeaderMap) -> bool {
    if !is_cacheable_status(status) || vary_contains_star(headers) {
        return false;
    }
    let directives = super::headers::parse_cache_control(headers);
    //= references/rfc/rfc9111.txt#section-5.2.2.5
    //# The no-store response directive indicates that a cache MUST NOT store
    //# any part of either the immediate request or the response and MUST NOT
    //# use the response to satisfy any other request.
    //
    //= references/rfc/rfc9111.txt#section-5.2.2.7
    //# The unqualified private response directive indicates that a shared
    //# cache MUST NOT store the response (i.e., the response is intended for
    //# a single user).
    if directives.no_store || directives.private {
        return false;
    }
    directives.max_age.is_some()
        || headers.contains_key(http::header::EXPIRES)
        || headers.contains_key(http::header::ETAG)
        || headers.contains_key(http::header::LAST_MODIFIED)
}

#[cfg(any(not(target_arch = "wasm32"), test, feature = "__fuzz"))]
pub(crate) fn can_store_response(
    status: StatusCode,
    response_headers: &HeaderMap,
    request_headers: &HeaderMap,
) -> bool {
    if !is_response_cacheable(status, response_headers) {
        return false;
    }
    if request_headers.contains_key(http::header::AUTHORIZATION)
        && !super::headers::parse_cache_control(response_headers)
            .allows_shared_authenticated_storage()
    {
        return false;
    }
    true
}
