//! RFC 9114 §§4.1.2, 4.2, 4.3, 4.4, and 4.5 and RFC 9220 §3 HTTP/3 request
//! header encoding and strict response header / trailer decoding.

use std::borrow::Cow;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Response, StatusCode, Uri, Version};

use crate::error::{AioductError, HttpProtocolError, HttpProtocolVersion};
use crate::h2_h3_field_policy::{
    AsteriskPath, FieldDirection, FieldProtocol, H2H3FieldPolicy, concatenate_cookie_headers,
    is_connection_specific_lowercase_bytes, is_forbidden_trailer_field, is_sensitive_h2_h3_header,
    is_valid_h2_h3_field_name, is_valid_h2_h3_field_value, normalize_h2_h3_outgoing_path,
    parse_strict_content_length_value,
};
use crate::http_field::is_token;
use crate::http2::Protocol;

use super::error::H3StreamRejection;
use super::frame::encode_headers_frame;
use super::qpack::{
    FIELD_LINE_OVERHEAD, Indexing, decode_field_section, encode_empty_prefix, encode_field_line,
};

/// Validated incoming HTTP/3 response header section (`1xx` or final).
#[derive(Clone, Debug)]
pub(crate) struct DecodedResponseHead {
    pub(crate) response: Response<()>,
    /// Validated expected response body length (`Some(0)` when the response
    /// forbids content, such as `HEAD`, `204`, `205`, `304`, or `1xx`).
    pub(crate) expected_body_len: Option<u64>,
}

/// Validates an HTTP/3 request head (method, URI, optional RFC 9220 `:protocol`,
/// headers, and optional exact body length) against RFC 9114 §§3.1.2, 4.2,
/// 4.3.1, 4.4 and RFC 9220 §3 before opening a QUIC request stream.
pub(crate) fn validate_h3_request_head(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    protocol: Option<&Protocol>,
    exact_body_len: Option<u64>,
) -> Result<Option<u64>, AioductError> {
    if method == Method::CONNECT {
        return validate_h3_connect_request_head(uri, headers, protocol, exact_body_len);
    }

    if protocol.is_some() {
        return Err(AioductError::Unsupported(
            "HTTP/3 :protocol pseudo-header requires the CONNECT method".to_owned(),
        ));
    }

    //= references/rfc/rfc9114.txt#section-3.1.2
    //# Prior to making requests for an origin whose scheme is not "https",
    //# the client MUST ensure the server is willing to serve that scheme.
    if let Some(scheme) = uri.scheme()
        && !scheme.as_str().eq_ignore_ascii_case("https")
    {
        return Err(AioductError::Unsupported(
            "HTTP/3 requires an HTTPS origin".to_owned(),
        ));
    }

    //= references/rfc/rfc9114.txt#section-4.3.1
    //# This pseudo-header field MUST NOT be empty for "http" or "https"
    //# URIs; "http" or "https" URIs that do not contain a path component
    //# MUST include a value of / (ASCII 0x2f).  An OPTIONS request that
    //# does not include a path component includes the value * (ASCII
    //# 0x2a) for the :path pseudo-header field; see Section 7.1 of
    //# [HTTP].
    let asterisk = if method == Method::OPTIONS {
        AsteriskPath::Allow
    } else {
        AsteriskPath::Forbid
    };
    let _ = normalize_outgoing_path(
        uri.path_and_query().map(http::uri::PathAndQuery::as_str),
        asterisk,
    )?;

    //= references/rfc/rfc9114.txt#section-4.3.1
    //# The authority MUST NOT include the
    //# deprecated userinfo subcomponent for URIs of scheme "http" or
    //# "https".
    //
    //= references/rfc/rfc9114.txt#section-4.3.1
    //# If the :scheme pseudo-header field identifies a scheme that has a
    //# mandatory authority component (including "http" and "https"), the
    //# request MUST contain either an :authority pseudo-header field or a
    //# Host header field.  If these fields are present, they MUST NOT be
    //# empty.  If both fields are present, they MUST contain the same value.
    let single_host = parse_optional_single_nonempty_host(headers)?;
    match (uri.authority(), single_host) {
        (None, None) => {
            return Err(AioductError::InvalidHeader(
                "HTTP/3 request requires an authority or Host field".to_owned(),
            ));
        }
        (Some(authority), Some(host)) => {
            validate_authority_syntax(authority.as_str())?;
            if authority.as_str().as_bytes() != host.as_bytes() {
                return Err(AioductError::InvalidHeader(
                    "HTTP/3 authority and Host field disagree".to_owned(),
                ));
            }
        }
        (Some(authority), None) => {
            validate_authority_syntax(authority.as_str())?;
        }
        (None, Some(host)) => {
            let raw = host.to_str().map_err(|_| {
                AioductError::InvalidHeader("HTTP/3 Host must be valid ASCII".to_owned())
            })?;
            if raw.contains('@') {
                return Err(AioductError::InvalidUrl(
                    "HTTP/3 :authority must not contain userinfo".to_owned(),
                ));
            }
            let parsed: http::uri::Authority = raw.parse().map_err(|_| {
                AioductError::InvalidHeader("HTTP/3 Host must be a valid authority".to_owned())
            })?;
            validate_authority_syntax(parsed.as_str()).map_err(|e| match e {
                AioductError::InvalidUrl(msg) => AioductError::InvalidHeader(msg),
                other => other,
            })?;
        }
    }

    H2H3FieldPolicy::new(FieldProtocol::Http3, FieldDirection::Request)
        .validate_headers(headers)?;

    let expected_length = parse_strict_outgoing_content_length(headers)?;
    if let Some(expected) = expected_length
        && let Some(exact) = exact_body_len
        && exact != expected
    {
        return Err(AioductError::InvalidHeader(format!(
            "HTTP/3 request body length {exact} does not match Content-Length {expected}"
        )));
    }
    Ok(expected_length)
}

fn validate_h3_connect_request_head(
    uri: &Uri,
    headers: &HeaderMap,
    protocol: Option<&Protocol>,
    exact_body_len: Option<u64>,
) -> Result<Option<u64>, AioductError> {
    let authority = if let Some(protocol) = protocol {
        //= references/rfc/rfc9220.txt#section-3
        //# The semantics of the pseudo-header fields and setting are identical
        //# to those in HTTP/2 as defined in [RFC8441].
        if !is_token(protocol.as_str()) {
            return Err(AioductError::InvalidHeader(
                "HTTP/3 extended CONNECT :protocol must be a non-empty HTTP token".to_owned(),
            ));
        }
        let Some(scheme) = uri.scheme() else {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 extended CONNECT request requires :scheme".to_owned(),
            ));
        };
        if !scheme.as_str().eq_ignore_ascii_case("https") {
            return Err(AioductError::Unsupported(
                "HTTP/3 requires an HTTPS origin".to_owned(),
            ));
        }
        let Some(authority) = uri.authority() else {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 extended CONNECT request requires :authority".to_owned(),
            ));
        };
        validate_authority_syntax(authority.as_str())?;
        if uri
            .path_and_query()
            .is_none_or(|pq| !pq.as_str().starts_with('/'))
        {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 extended CONNECT request requires :path".to_owned(),
            ));
        }
        let _ = normalize_outgoing_path(
            uri.path_and_query().map(http::uri::PathAndQuery::as_str),
            AsteriskPath::Forbid,
        )?;
        authority
    } else {
        //= references/rfc/rfc9114.txt#section-4.4
        //# A CONNECT request MUST be constructed as follows:
        //#
        //# *  The :method pseudo-header field is set to "CONNECT"
        //#
        //# *  The :scheme and :path pseudo-header fields are omitted
        //#
        //# *  The :authority pseudo-header field contains the host and port to
        //#    connect to (equivalent to the authority-form of the request-target
        //#    of CONNECT requests; see Section 7.1 of [HTTP]).
        if uri.scheme().is_some() || uri.path_and_query().is_some() {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 CONNECT request must omit :scheme and :path".to_owned(),
            ));
        }
        let Some(authority) = uri.authority() else {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 CONNECT request requires :authority".to_owned(),
            ));
        };
        if matches!(
            validate_authority_syntax(authority.as_str())?,
            None | Some(0)
        ) {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 CONNECT :authority requires an explicit non-zero port".to_owned(),
            ));
        }
        authority
    };

    if let Some(host) = parse_optional_single_nonempty_host(headers)?
        && authority.as_str().as_bytes() != host.as_bytes()
    {
        return Err(AioductError::InvalidHeader(
            "HTTP/3 authority and Host field disagree".to_owned(),
        ));
    }

    H2H3FieldPolicy::new(FieldProtocol::Http3, FieldDirection::Request)
        .validate_headers(headers)?;

    if exact_body_len.is_some_and(|len| len > 0) {
        return Err(AioductError::InvalidHeader(
            "HTTP/3 CONNECT request must not have a non-empty request body".to_owned(),
        ));
    }
    if let Some(explicit_cl) = parse_strict_outgoing_content_length(headers)?
        && explicit_cl != 0
    {
        return Err(AioductError::InvalidHeader(
            "HTTP/3 CONNECT request with non-zero Content-Length is not supported".to_owned(),
        ));
    }
    Ok(None)
}

/// Validate and encode an outgoing HTTP/3 request head into a complete wire
/// `HEADERS` frame (`0x01` + length + QPACK payload), checking
/// `peer_max_field_section_size` BEFORE a QUIC request stream is opened
/// (RFC 9114 §4.2.2).
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) fn encode_request_headers(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    protocol: Option<&Protocol>,
    exact_body_len: Option<u64>,
    peer_max_field_section_size: Option<u64>,
) -> Result<Bytes, AioductError> {
    let _ = validate_h3_request_head(method, uri, headers, protocol, exact_body_len)?;
    encode_validated_request_headers(method, uri, headers, protocol, peer_max_field_section_size)
}

/// Encode an already-validated outgoing HTTP/3 request head into a complete
/// wire `HEADERS` frame (`0x01` + length + QPACK payload), enforcing
/// `peer_max_field_section_size` BEFORE a QUIC stream is opened (RFC 9114 §4.2.2).
pub(crate) fn encode_validated_request_headers(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    protocol: Option<&Protocol>,
    peer_max_field_section_size: Option<u64>,
) -> Result<Bytes, AioductError> {
    enum PseudoHeaders<'a> {
        ExtendedConnect {
            protocol: &'a str,
            scheme: Cow<'a, str>,
            authority: &'a str,
            path: Cow<'a, str>,
        },
        Connect {
            authority: &'a str,
        },
        Standard {
            scheme: Cow<'a, str>,
            authority: Option<&'a str>,
            path: Cow<'a, str>,
        },
    }

    impl PseudoHeaders<'_> {
        fn for_each(&self, method: &Method, mut visit: impl FnMut(&[u8], &[u8])) {
            visit(b":method", method.as_str().as_bytes());
            match self {
                Self::ExtendedConnect {
                    protocol,
                    scheme,
                    authority,
                    path,
                } => {
                    visit(b":protocol", protocol.as_bytes());
                    visit(b":scheme", scheme.as_bytes());
                    visit(b":authority", authority.as_bytes());
                    visit(b":path", path.as_bytes());
                }
                Self::Connect { authority } => {
                    visit(b":authority", authority.as_bytes());
                }
                Self::Standard {
                    scheme,
                    authority,
                    path,
                } => {
                    visit(b":scheme", scheme.as_bytes());
                    if let Some(authority) = authority {
                        visit(b":authority", authority.as_bytes());
                    }
                    visit(b":path", path.as_bytes());
                }
            }
        }
    }

    let normalized_scheme = || -> Cow<'_, str> {
        match uri.scheme_str() {
            Some(raw) if raw.bytes().all(|b| !b.is_ascii_uppercase()) => Cow::Borrowed(raw),
            Some(raw) => Cow::Owned(raw.to_ascii_lowercase()),
            None => Cow::Borrowed("https"),
        }
    };

    let is_connect = method == Method::CONNECT;
    let pseudo = if is_connect {
        let authority = uri
            .authority()
            .map(http::uri::Authority::as_str)
            .ok_or_else(|| {
                AioductError::InvalidUrl("HTTP/3 CONNECT request requires :authority".to_owned())
            })?;
        if let Some(proto) = protocol {
            let path = normalize_outgoing_path(
                uri.path_and_query().map(http::uri::PathAndQuery::as_str),
                AsteriskPath::Forbid,
            )?;
            PseudoHeaders::ExtendedConnect {
                protocol: proto.as_str(),
                scheme: normalized_scheme(),
                authority,
                path,
            }
        } else {
            PseudoHeaders::Connect { authority }
        }
    } else {
        let authority = uri.authority().map(http::uri::Authority::as_str);
        let asterisk = if method == Method::OPTIONS {
            AsteriskPath::Allow
        } else {
            AsteriskPath::Forbid
        };
        let path = normalize_outgoing_path(
            uri.path_and_query().map(http::uri::PathAndQuery::as_str),
            asterisk,
        )?;
        PseudoHeaders::Standard {
            scheme: normalized_scheme(),
            authority,
            path,
        }
    };

    // Enforce RFC 9114 §4.2.2 peer `SETTINGS_MAX_FIELD_SECTION_SIZE` BEFORE
    // allocating or opening a QUIC stream slot.
    if let Some(max_size) = peer_max_field_section_size {
        let mut actual_size = 0u64;
        pseudo.for_each(method, |name, value| {
            actual_size = actual_size.saturating_add(field_line_size(name.len(), value.len()));
        });
        actual_size = actual_size.saturating_add(compute_regular_request_field_section_size(
            headers, is_connect,
        ));
        if actual_size > max_size {
            return Err(AioductError::HttpProtocol(
                HttpProtocolError::HeaderTooLarge {
                    version: Some(HttpProtocolVersion::Http3),
                    message: format!("header block size {actual_size} exceeds maximum {max_size}"),
                },
            ));
        }
    }

    let mut qpack = Vec::with_capacity(128 + headers.len() * 32);
    encode_empty_prefix(&mut qpack);
    pseudo.for_each(method, |name, value| {
        encode_field_line(&mut qpack, name, value, Indexing::Default);
    });

    encode_regular_request_fields(&mut qpack, headers, is_connect);

    let wire_frame = encode_headers_frame(&qpack).ok_or_else(|| {
        AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
            version: Some(HttpProtocolVersion::Http3),
            message: "HTTP/3 encoded HEADERS frame exceeds QUIC variable-length integer limit"
                .to_owned(),
        })
    })?;

    Ok(wire_frame)
}

/// Validate outgoing HTTP/3 request trailers against [`H2H3FieldPolicy`] and
/// the peer's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §§4.2,
/// 4.2.2, 4.3; RFC 9110 §6.5).
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
pub(crate) fn validate_h3_request_trailers(
    trailers: &HeaderMap,
    peer_max_field_section_size: Option<u64>,
) -> Result<(), AioductError> {
    H2H3FieldPolicy::new(FieldProtocol::Http3, FieldDirection::Request)
        .validate_trailers(None, trailers)?;

    if let Some(max_size) = peer_max_field_section_size {
        let actual_size = compute_field_map_section_size(trailers);
        if actual_size > max_size {
            return Err(AioductError::HttpProtocol(
                HttpProtocolError::HeaderTooLarge {
                    version: Some(HttpProtocolVersion::Http3),
                    message: format!("trailer block size {actual_size} exceeds maximum {max_size}"),
                },
            ));
        }
    }

    Ok(())
}

/// Validate and encode outgoing HTTP/3 request trailers into a complete wire
/// `HEADERS` frame (`0x01` + length + QPACK payload), enforcing
/// [`H2H3FieldPolicy`] and the peer's advertised
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §§4.1, 4.2, 4.2.2).
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
pub(crate) fn encode_request_trailers(
    trailers: &HeaderMap,
    peer_max_field_section_size: Option<u64>,
) -> Result<Bytes, AioductError> {
    validate_h3_request_trailers(trailers, peer_max_field_section_size)?;

    let mut qpack = Vec::with_capacity(2 + trailers.len() * 32);
    encode_empty_prefix(&mut qpack);
    encode_regular_fields(&mut qpack, trailers);

    encode_headers_frame(&qpack).ok_or_else(|| {
        AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
            version: Some(HttpProtocolVersion::Http3),
            message:
                "HTTP/3 encoded trailer HEADERS frame exceeds QUIC variable-length integer limit"
                    .to_owned(),
        })
    })
}

fn encode_regular_request_fields(qpack: &mut Vec<u8>, fields: &HeaderMap, is_connect: bool) {
    for (name, value) in fields {
        // RFC 9110 §9.3.6: a CONNECT request message does not have content, so
        // omit any validated `Content-Length: 0` field on the wire (matching H2).
        if is_connect && *name == CONTENT_LENGTH {
            continue;
        }
        let name_bytes = name.as_str().as_bytes();
        let value_bytes = value.as_bytes();
        //= references/rfc/rfc9204.txt#section-7.1.3
        //# An encoder might also choose not to index values for fields that are
        //# considered to be highly valuable or sensitive to recovery, such as
        //# the Cookie or Authorization header fields.
        let indexing = if is_sensitive_h2_h3_header(name, value) {
            Indexing::NeverIndexed
        } else {
            Indexing::Default
        };
        encode_field_line(qpack, name_bytes, value_bytes, indexing);
    }
}

#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
fn encode_regular_fields(qpack: &mut Vec<u8>, fields: &HeaderMap) {
    encode_regular_request_fields(qpack, fields, false);
}

#[inline]
fn field_line_size(name_len: usize, value_len: usize) -> u64 {
    (name_len as u64)
        .saturating_add(value_len as u64)
        .saturating_add(FIELD_LINE_OVERHEAD)
}

#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
fn compute_field_map_section_size(fields: &HeaderMap) -> u64 {
    compute_regular_request_field_section_size(fields, false)
}

fn compute_regular_request_field_section_size(fields: &HeaderMap, is_connect: bool) -> u64 {
    let mut total = 0u64;
    for (name, value) in fields {
        if is_connect && *name == CONTENT_LENGTH {
            continue;
        }
        total = total.saturating_add(field_line_size(name.as_str().len(), value.len()));
    }
    total
}

fn parse_optional_single_nonempty_host(
    headers: &HeaderMap,
) -> Result<Option<&HeaderValue>, AioductError> {
    let mut hosts = headers.get_all(http::header::HOST).iter();
    let Some(host) = hosts.next() else {
        return Ok(None);
    };
    if host.is_empty() || hosts.next().is_some() {
        return Err(AioductError::InvalidHeader(
            "HTTP/3 Host must be a single nonempty field".to_owned(),
        ));
    }
    Ok(Some(host))
}

/// Returns `true` when an HTTP/3 response is defined as never carrying content
/// or trailers (RFC 9110 §§15.2, 15.3.5, 15.3.6, 15.4.5; RFC 9114 §4.1.2).
#[inline]
pub(crate) fn response_forbids_content(method: &Method, status: StatusCode) -> bool {
    *method == Method::HEAD
        || status.is_informational()
        || matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
        )
}

/// Strictly decode and validate an incoming HTTP/3 response `HEADERS` frame
/// payload per RFC 9114 §§4.1.2, 4.2, 4.3, 4.3.2, and 4.5.
pub(crate) fn decode_response_headers(
    payload: &[u8],
    request_method: &Method,
    max_field_section_size: u64,
) -> Result<DecodedResponseHead, H3StreamRejection> {
    let mut status: Option<StatusCode> = None;
    let mut saw_regular = false;
    let mut cookie_count = 0usize;
    let mut headers = HeaderMap::new();

    //= references/rfc/rfc9114.txt#section-4.1.2
    //# Clients MUST NOT
    //# accept a malformed response.
    //
    //= references/rfc/rfc9114.txt#section-4.3
    //# Pseudo-header fields MUST NOT appear in trailer
    //# sections.  Endpoints MUST treat a request or response that contains
    //# undefined or invalid pseudo-header fields as malformed.
    decode_field_section(payload, max_field_section_size, |name, value, indexing| {
        if name.starts_with(b":") {
            if saw_regular {
                return Err(Cow::Borrowed(
                    "pseudo-header appeared after regular header field",
                ));
            }
            if name != b":status" {
                return Err(Cow::Borrowed(
                    "invalid or request-only pseudo-header in HTTP/3 response",
                ));
            }
            if status.is_some() {
                return Err(Cow::Borrowed(
                    "duplicate :status pseudo-header in HTTP/3 response",
                ));
            }
            let parsed = parse_status_code(value)?;
            status = Some(parsed);
            return Ok(());
        }

        saw_regular = true;
        if name == b"cookie" {
            cookie_count += 1;
        }
        validate_and_append_regular_field(
            name,
            value,
            indexing,
            &mut headers,
            HeaderSectionKind::ResponseHead,
        )
    })
    .map_err(|outcome| outcome.into_stream_rejection())?;

    let status = status.ok_or_else(|| {
        H3StreamRejection::message_error("missing :status pseudo-header in HTTP/3 response")
    })?;

    //= references/rfc/rfc9114.txt#section-4.5
    //# HTTP/3 does not support the HTTP Upgrade mechanism (Section 7.8 of
    //# [HTTP]) or the 101 (Switching Protocols) informational status code
    //# (Section 15.2.2 of [HTTP]).
    if status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(H3StreamRejection::message_error(
            "HTTP/3 does not support 101 Switching Protocols",
        ));
    }

    //= references/rfc/rfc9114.txt#section-4.1.2
    //# A request or response that is defined as having content when it
    //# contains a Content-Length header field (Section 8.6 of [HTTP]) is
    //# malformed if the value of the Content-Length header field does not
    //# equal the sum of the DATA frame lengths received.  A response that is
    //# defined as never having content, even when a Content-Length is
    //# present, can have a non-zero Content-Length header field even though
    //# no content is included in DATA frames.
    let content_length =
        parse_and_normalize_response_content_length(request_method, status, &mut headers)?;

    // RFC 9114 §4.2.1: concatenate multiple Cookie header fields with `"; "`.
    if cookie_count > 1 {
        concatenate_cookie_headers(&mut headers)
            .map_err(|e| H3StreamRejection::message_error(e.to_string()))?;
    }

    let expected_body_len = if response_forbids_content(request_method, status) {
        Some(0)
    } else {
        content_length
    };

    let mut response = Response::new(());
    *response.status_mut() = status;
    *response.version_mut() = Version::HTTP_3;
    *response.headers_mut() = headers;

    Ok(DecodedResponseHead {
        response,
        expected_body_len,
    })
}

/// Strictly decode and validate an incoming HTTP/3 response trailer `HEADERS`
/// frame payload per RFC 9114 §§4.1, 4.1.2, 4.2, and RFC 9110 §6.5.
pub(crate) fn decode_response_trailers(
    payload: &[u8],
    request_method: &Method,
    status: StatusCode,
    max_field_section_size: u64,
) -> Result<HeaderMap, H3StreamRejection> {
    if response_forbids_content(request_method, status) {
        return Err(H3StreamRejection::message_error(format!(
            "HTTP/3 {} response for {request_method} must not contain trailers",
            status.as_u16()
        )));
    }

    let mut trailers = HeaderMap::new();
    //= references/rfc/rfc9114.txt#section-4.1.2
    //# Clients MUST NOT
    //# accept a malformed response.
    //
    //= references/rfc/rfc9114.txt#section-4.3
    //# Pseudo-header fields MUST NOT appear in trailer
    //# sections.  Endpoints MUST treat a request or response that contains
    //# undefined or invalid pseudo-header fields as malformed.
    decode_field_section(payload, max_field_section_size, |name, value, indexing| {
        if name.starts_with(b":") {
            return Err(Cow::Borrowed(
                "pseudo-header is prohibited in HTTP/3 trailers",
            ));
        }
        validate_and_append_regular_field(
            name,
            value,
            indexing,
            &mut trailers,
            HeaderSectionKind::ResponseTrailers,
        )
    })
    .map_err(|outcome| outcome.into_stream_rejection())?;

    Ok(trailers)
}

pub(super) fn normalize_outgoing_path(
    path_and_query: Option<&str>,
    asterisk: AsteriskPath,
) -> Result<Cow<'_, str>, AioductError> {
    normalize_h2_h3_outgoing_path(FieldProtocol::Http3, path_and_query, asterisk)
}

fn parse_status_code(value: &[u8]) -> Result<StatusCode, Cow<'static, str>> {
    if value.len() != 3 || !value.iter().all(u8::is_ascii_digit) {
        return Err(Cow::Borrowed(
            "invalid :status pseudo-header in HTTP/3 response",
        ));
    }
    let code = u16::from(value[0] - b'0') * 100
        + u16::from(value[1] - b'0') * 10
        + u16::from(value[2] - b'0');
    if !(100..=599).contains(&code) {
        return Err(Cow::Borrowed(
            "out-of-range :status pseudo-header in HTTP/3 response",
        ));
    }
    StatusCode::from_u16(code)
        .map_err(|_| Cow::Borrowed("invalid :status pseudo-header in HTTP/3 response"))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum HeaderSectionKind {
    ResponseHead,
    ResponseTrailers,
}

fn validate_and_append_regular_field(
    name: &[u8],
    value: &[u8],
    indexing: Indexing,
    out: &mut HeaderMap,
    section: HeaderSectionKind,
) -> Result<(), Cow<'static, str>> {
    if !is_valid_h2_h3_field_name(name) {
        return Err(Cow::Borrowed("invalid HTTP/3 field name"));
    }
    if !is_valid_h2_h3_field_value(value) {
        return Err(Cow::Borrowed(
            "HTTP/3 field value contains prohibited characters",
        ));
    }
    if matches!(value.first(), Some(b' ' | b'\t')) || matches!(value.last(), Some(b' ' | b'\t')) {
        return Err(Cow::Borrowed(
            "HTTP/3 field value has leading or trailing whitespace",
        ));
    }
    //= references/rfc/rfc9114.txt#section-4.2
    //# An endpoint MUST NOT generate
    //# an HTTP/3 field section containing connection-specific fields; any
    //# message containing connection-specific fields MUST be treated as
    //# malformed.
    if is_connection_specific_lowercase_bytes(name) {
        return Err(Cow::Borrowed(
            "HTTP/3 response contains connection-specific header field",
        ));
    }
    if name == b"te" {
        return Err(Cow::Borrowed("HTTP/3 response must not contain `te`"));
    }

    let header_name =
        HeaderName::from_bytes(name).map_err(|_| Cow::Borrowed("invalid HTTP/3 header name"))?;
    if section == HeaderSectionKind::ResponseTrailers
        && is_forbidden_trailer_field(FieldDirection::Response, &header_name)
    {
        return Err(Cow::Borrowed(
            "HTTP/3 response trailer contains forbidden field",
        ));
    }
    let mut header_value =
        HeaderValue::from_bytes(value).map_err(|_| Cow::Borrowed("invalid HTTP/3 header value"))?;
    if indexing == Indexing::NeverIndexed {
        header_value.set_sensitive(true);
    }
    // Use `try_append` instead of `append` so a peer sending > 32,768 static
    // QPACK entries under a large `max_field_section_size` cannot panic
    // `http::HeaderMap` (MAX_SIZE = 1 << 15).
    out.try_append(header_name, header_value)
        .map_err(|_| Cow::Borrowed("HTTP/3 field section exceeds maximum header field count"))?;
    Ok(())
}

fn validate_authority_syntax(raw: &str) -> Result<Option<u16>, AioductError> {
    if raw.contains('@') {
        return Err(AioductError::InvalidUrl(
            "HTTP/3 :authority must not contain userinfo".to_owned(),
        ));
    }
    let raw_port = if let Some(bracketed) = raw.strip_prefix('[') {
        let Some(closing) = bracketed.find(']') else {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 :authority has unclosed IPv6 literal".to_owned(),
            ));
        };
        if closing == 0 || bracketed[..closing].parse::<std::net::Ipv6Addr>().is_err() {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 :authority has invalid IPv6 literal".to_owned(),
            ));
        }
        match &bracketed[closing + 1..] {
            "" => None,
            suffix if suffix.starts_with(':') => Some(&suffix[1..]),
            _ => {
                return Err(AioductError::InvalidUrl(
                    "HTTP/3 :authority has trailing characters after IPv6 literal".to_owned(),
                ));
            }
        }
    } else {
        if raw.is_empty() || raw.contains('[') || raw.contains(']') {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 :authority has malformed host".to_owned(),
            ));
        }
        match raw.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && !host.contains(':') => Some(port),
            Some(_) => {
                return Err(AioductError::InvalidUrl(
                    "HTTP/3 :authority has malformed host or port".to_owned(),
                ));
            }
            None => None,
        }
    };
    let port = if let Some(port) = raw_port {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 :authority port must be non-empty ASCII digits".to_owned(),
            ));
        }
        let parsed = port.parse::<u16>().map_err(|_| {
            AioductError::InvalidUrl("HTTP/3 :authority port out of u16 range".to_owned())
        })?;
        Some(parsed)
    } else {
        None
    };
    Ok(port)
}

/// Strictly parse an optional outgoing HTTP/3 request `Content-Length` per
/// RFC 9110 §§5.3, 8.6 and RFC 9114 §4.1.2 (`1*DIGIT`; rejects multiple
/// `Content-Length` field lines and HTTP/1.1 comma-separated lists).
fn parse_strict_outgoing_content_length(headers: &HeaderMap) -> Result<Option<u64>, AioductError> {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AioductError::InvalidHeader(
            "HTTP/3 request must not contain multiple Content-Length headers".to_owned(),
        ));
    }
    let len = parse_strict_content_length_value(first)
        .map_err(|msg| AioductError::InvalidHeader(format!("{msg} in HTTP/3 request")))?;
    Ok(Some(len))
}

/// Strictly parse and normalize HTTP/3 response `Content-Length` per RFC 9110
/// §8.6 and RFC 9114 §4.1.2 (`1*DIGIT`; rejects comma-separated lists and
/// conflicting values, forbids `Content-Length` on `1xx`/`204`, and requires
/// zero on `205`).
fn parse_and_normalize_response_content_length(
    request_method: &Method,
    status: StatusCode,
    headers: &mut HeaderMap,
) -> Result<Option<u64>, H3StreamRejection> {
    //= references/rfc/rfc9110.txt#section-9.3.6
    //# A server MUST NOT send any Transfer-Encoding or Content-Length header
    //# fields in a 2xx (Successful) response to CONNECT.  A client MUST
    //# ignore any Content-Length or Transfer-Encoding header fields received
    //# in a successful response to CONNECT.
    if *request_method == Method::CONNECT && status.is_success() {
        headers.remove(CONTENT_LENGTH);
        return Ok(None);
    }

    let mut parsed: Option<u64> = None;
    let mut count = 0usize;
    for value in headers.get_all(CONTENT_LENGTH) {
        count += 1;
        let len = parse_strict_content_length_value(value)
            .map_err(|msg| H3StreamRejection::message_error(format!("{msg} in HTTP/3 response")))?;
        if let Some(prev) = parsed
            && prev != len
        {
            return Err(H3StreamRejection::message_error(
                "conflicting Content-Length fields in HTTP/3 response",
            ));
        }
        parsed = Some(len);
    }

    if parsed.is_some() && (status.is_informational() || status == StatusCode::NO_CONTENT) {
        return Err(H3StreamRejection::message_error(format!(
            "HTTP/3 response must not contain Content-Length for {request_method} {status}"
        )));
    }
    if status == StatusCode::RESET_CONTENT && parsed.is_some_and(|len| len != 0) {
        return Err(H3StreamRejection::message_error(
            "HTTP/3 205 response Content-Length must be zero",
        ));
    }
    if let Some(len) = parsed
        && count > 1
        && let Ok(normalized) = HeaderValue::try_from(len.to_string())
    {
        headers.remove(CONTENT_LENGTH);
        headers.insert(CONTENT_LENGTH, normalized);
    }
    Ok(parsed)
}
