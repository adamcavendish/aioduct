//! RFC 9113 §8 and RFC 8441 §4 HTTP/2 header block encoding and strict decoding.

use std::borrow::Cow;
use std::net::IpAddr;

use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, COOKIE, HOST, HeaderName, HeaderValue,
    PROXY_AUTHORIZATION, TE,
};
use http::uri::{Authority, PathAndQuery};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};

use crate::error::AioductError;
use crate::h2_h3_field_policy::{
    FieldDirection, FieldProtocol, H2H3FieldPolicy, concatenate_cookie_headers,
    has_only_te_trailers, is_connection_specific_lowercase_bytes, is_forbidden_trailer_field,
    is_valid_h2_h3_field_name, is_valid_h2_h3_field_value,
};
use crate::http_field::is_token;
use crate::http2::Protocol;

use super::hpack::{CachedHeader, DecodedHeaderField, Decoder, Encoder, HpackRejection, Indexing};

/// Per-field HPACK / RFC 9113 §6.5.2 header list accounting overhead (octets).
const HEADER_FIELD_OVERHEAD: usize = 32;

/// RFC 7541 §7.1.3 threshold at or below which `Cookie` header values are
/// encoded as never-indexed to avoid length side-channel leakage.
const SENSITIVE_SHORT_COOKIE_MAX_LEN: usize = 20;

/// Metadata extracted from a validated incoming response `HEADERS` block.
#[derive(Clone, Debug)]
pub(crate) struct DecodedResponseHead {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) content_length: Option<u64>,
}

/// Rejection while decoding an incoming response header or trailer block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum HeaderBlockRejection {
    /// Connection-wide HPACK compression error (`COMPRESSION_ERROR`).
    Compression(&'static str),
    /// Decoded header block exceeded `SETTINGS_MAX_HEADER_LIST_SIZE`.
    TooLarge,
    /// Malformed HTTP/2 message headers or trailers (RFC 9113 §8.1.1 -> stream `PROTOCOL_ERROR`).
    Malformed(Cow<'static, str>),
}

/// Caller-known outgoing request body framing passed to
/// [`encode_request_headers`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OutgoingBodyLength {
    /// Exact byte length known ahead of time; validates any surviving explicit
    /// `Content-Length` and synthesizes one when absent (if non-zero or for
    /// payload-bearing methods).
    Exact(u64),
    /// Request stream ends on `HEADERS` (`END_STREAM`) without a caller size
    /// hint; validates any surviving explicit `Content-Length` equals `0`
    /// without synthesizing a header.
    EmptyHeadersOnly,
    /// Streaming body whose total byte length is not known upfront; validates
    /// explicit `Content-Length` syntax/consistency and returns it so the
    /// connection enforces exact length as `DATA` frames are queued.
    Streaming,
}

impl OutgoingBodyLength {
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) const fn from_exact(exact_body_len: Option<u64>) -> Self {
        match exact_body_len {
            Some(len) => Self::Exact(len),
            None => Self::Streaming,
        }
    }
}

/// Encode an outgoing HTTP/2 request header block into `out` using `encoder`,
/// returning any validated wire `Content-Length` bound to the request body.
pub(crate) fn encode_request_headers(
    encoder: &mut Encoder,
    request: &Request<()>,
    body_length: OutgoingBodyLength,
    peer_max_header_list_size: Option<u32>,
    out: &mut Vec<u8>,
) -> Result<Option<u64>, AioductError> {
    let method = request.method();
    let uri = request.uri();
    let is_connect = method == Method::CONNECT;
    let protocol = request.extensions().get::<Protocol>();

    // Validate all fallible inputs BEFORE mutating the HPACK encoder
    // (`begin_block` consumes pending RFC 7541 §4.2 table size updates).
    enum PseudoHeaders<'a> {
        ExtendedConnect {
            protocol: &'a str,
            scheme: &'a str,
            authority: &'a str,
            path: Cow<'a, str>,
        },
        Connect {
            authority: &'a str,
        },
        Standard {
            scheme: &'a str,
            authority: Option<&'a str>,
            path: Cow<'a, str>,
        },
    }

    let pseudo = if is_connect {
        let Some(authority) = uri.authority() else {
            return Err(AioductError::InvalidUrl(
                "HTTP/2 CONNECT request requires :authority".to_owned(),
            ));
        };
        let validated = ValidatedAuthority::validate(authority, UserinfoPolicy::Forbid)?;
        if let Some(proto) = protocol {
            if !is_token(proto.as_str()) {
                return Err(AioductError::InvalidHeader(
                    "HTTP/2 extended CONNECT :protocol must be a non-empty HTTP token".to_owned(),
                ));
            }
            let Some(scheme) = uri.scheme() else {
                return Err(AioductError::InvalidUrl(
                    "HTTP/2 extended CONNECT request requires :scheme".to_owned(),
                ));
            };
            let path = normalize_outgoing_path(uri.path_and_query(), AsteriskPath::Forbid)?;
            validate_outgoing_host(request.headers(), validated, Some(scheme.as_str()))?;
            PseudoHeaders::ExtendedConnect {
                protocol: proto.as_str(),
                scheme: scheme.as_str(),
                authority: validated.as_str(),
                path,
            }
        } else {
            // RFC 9110 §9.3.6 & RFC 9113 §8.5: plain CONNECT authority-form
            // MUST include a valid explicit non-empty port.
            if validated.port.is_none() {
                return Err(AioductError::InvalidUrl(
                    "HTTP/2 CONNECT :authority requires an explicit port".to_owned(),
                ));
            }
            validate_outgoing_host(request.headers(), validated, None)?;
            PseudoHeaders::Connect {
                authority: validated.as_str(),
            }
        }
    } else {
        let scheme = if let Some(scheme) = uri.scheme() {
            scheme.as_str()
        } else if uri.authority().is_none() && request.version() != Version::HTTP_2 {
            // HTTP/1.1 translation mode (e.g. origin-form or authority-omitted `OPTIONS *`).
            "http"
        } else {
            return Err(AioductError::InvalidUrl(
                "HTTP/2 request requires :scheme".to_owned(),
            ));
        };
        let asterisk = if method == Method::OPTIONS {
            AsteriskPath::Allow
        } else {
            AsteriskPath::Forbid
        };
        let path = normalize_outgoing_path(uri.path_and_query(), asterisk)?;
        let authority = if let Some(authority) = uri.authority() {
            let userinfo =
                if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
                    UserinfoPolicy::Forbid
                } else {
                    UserinfoPolicy::Allow
                };
            let validated = ValidatedAuthority::validate(authority, userinfo)?;
            validate_outgoing_host(request.headers(), validated, Some(scheme))?;
            Some(validated.as_str())
        } else if path == "*" {
            // RFC 9113 §8.3.1: asterisk-form `OPTIONS *` has no target URI
            // authority even when `Host` is present, so validate `Host`
            // without synthesizing `:authority`.
            validate_outgoing_host_syntax(request.headers())?;
            None
        } else {
            // RFC 9113 §8.3.1 & RFC 9112 §3.2.1: derive `:authority` from a
            // validated non-empty `Host` header for origin-form translation.
            resolve_outgoing_host_authority(request.headers())?
        };
        PseudoHeaders::Standard {
            scheme,
            authority,
            path,
        }
    };

    // Compute RFC 9113 §6.5.2 header list size before touching HPACK encoder state.
    let mut header_list_size: usize = header_field_size(b":method".len(), method.as_str().len());
    match &pseudo {
        PseudoHeaders::ExtendedConnect {
            protocol,
            scheme,
            authority,
            path,
        } => {
            header_list_size = header_list_size
                .saturating_add(header_field_size(b":protocol".len(), protocol.len()))
                .saturating_add(header_field_size(b":scheme".len(), scheme.len()))
                .saturating_add(header_field_size(b":authority".len(), authority.len()))
                .saturating_add(header_field_size(b":path".len(), path.len()));
        }
        PseudoHeaders::Connect { authority } => {
            header_list_size = header_list_size
                .saturating_add(header_field_size(b":authority".len(), authority.len()));
        }
        PseudoHeaders::Standard {
            scheme,
            authority,
            path,
        } => {
            if let Some(authority) = authority {
                header_list_size = header_list_size
                    .saturating_add(header_field_size(b":authority".len(), authority.len()));
            }
            header_list_size = header_list_size
                .saturating_add(header_field_size(b":scheme".len(), scheme.len()))
                .saturating_add(header_field_size(b":path".len(), path.len()));
        }
    }

    // Collect `Connection`-nominated headers before checking whether an
    // explicit `Content-Length` header will actually survive onto the wire.
    let mut nominated_connection_headers: Vec<&str> = Vec::new();
    for value in request.headers().get_all(CONNECTION) {
        if let Ok(s) = value.to_str() {
            for token in s.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    nominated_connection_headers.push(trimmed);
                }
            }
        }
    }
    // RFC 9110 §5.3 & RFC 9113 §8.2.2: evaluate all `TE` field lines together;
    // preserve `te: trailers` even when HTTP/1.1 `Connection: TE` nominated `te`.
    let mut te_iter = request.headers().get_all(TE).iter().peekable();
    let emit_te_trailers = te_iter.peek().is_some() && has_only_te_trailers(te_iter);

    let has_emitted_content_length = request.headers().contains_key(CONTENT_LENGTH)
        && !nominated_connection_headers
            .iter()
            .any(|nominated| nominated.eq_ignore_ascii_case("content-length"));
    let mut cl_buf = [0u8; 20];
    let (synthesized_content_length, emitted_content_length) = if has_emitted_content_length {
        // RFC 9110 §5.3, §8.6 & RFC 9113 §8.1.1: validate surviving outgoing
        // `Content-Length` syntax, single-header uniqueness, and body-length match.
        let explicit_cl = parse_strict_outgoing_content_length(request.headers())?;
        if is_connect {
            if explicit_cl != 0 {
                return Err(AioductError::InvalidHeader(
                    "HTTP/2 CONNECT request with non-zero Content-Length is not supported"
                        .to_owned(),
                ));
            }
            (None, None)
        } else {
            match body_length {
                OutgoingBodyLength::Exact(exact) if exact != explicit_cl => {
                    return Err(AioductError::InvalidHeader(format!(
                        "HTTP/2 request body length {exact} does not match Content-Length {explicit_cl}"
                    )));
                }
                OutgoingBodyLength::EmptyHeadersOnly if explicit_cl != 0 => {
                    return Err(AioductError::InvalidHeader(format!(
                        "HTTP/2 empty request cannot send non-zero Content-Length {explicit_cl}"
                    )));
                }
                OutgoingBodyLength::Exact(_)
                | OutgoingBodyLength::EmptyHeadersOnly
                | OutgoingBodyLength::Streaming => {}
            }
            (None, Some(explicit_cl))
        }
    } else if !is_connect
        && let OutgoingBodyLength::Exact(len) = body_length
        && (len != 0 || method_has_payload_semantics(method))
    {
        let rendered = format_u64(len, &mut cl_buf);
        header_list_size = header_list_size
            .saturating_add(header_field_size(b"content-length".len(), rendered.len()));
        (Some(rendered), Some(len))
    } else {
        (None, None)
    };

    let header_filter = OutgoingHeaderFilter {
        is_connect,
        emit_te_trailers,
        nominated_connection_headers: &nominated_connection_headers,
    };

    // Pre-validate every emitted regular header and check peer
    // SETTINGS_MAX_HEADER_LIST_SIZE before calling `encoder.begin_block(out)`.
    for (name, value) in request.headers() {
        if !header_filter.allows(name) {
            continue;
        }
        validate_outgoing_regular_field(name, value)?;
        header_list_size =
            header_list_size.saturating_add(header_field_size(name.as_str().len(), value.len()));
    }
    check_peer_header_list_size(header_list_size, peer_max_header_list_size, "headers")?;

    encoder.begin_block(out);

    // 1. Pseudo-header fields (RFC 9113 §8.3.1, §8.5, RFC 8441 §4).
    encoder.encode_field(
        b":method",
        method.as_str().as_bytes(),
        Indexing::Incremental,
        out,
    );

    match &pseudo {
        PseudoHeaders::ExtendedConnect {
            protocol,
            scheme,
            authority,
            path,
        } => {
            encoder.encode_field(
                b":protocol",
                protocol.as_bytes(),
                Indexing::Incremental,
                out,
            );
            encoder.encode_field(b":scheme", scheme.as_bytes(), Indexing::Incremental, out);
            encoder.encode_field(
                b":authority",
                authority.as_bytes(),
                Indexing::Incremental,
                out,
            );
            let path_indexing = path_field_indexing(path);
            encoder.encode_field(b":path", path.as_bytes(), path_indexing, out);
        }
        PseudoHeaders::Connect { authority } => {
            //= references/rfc/rfc9113.txt#section-8.5
            //# *  The ":method" pseudo-header field is set to CONNECT.
            //#
            //# *  The ":scheme" and ":path" pseudo-header fields MUST be omitted.
            //#
            //# *  The ":authority" pseudo-header field contains the host and port to
            //#    connect to (equivalent to the authority-form of the request-target
            //#    of CONNECT requests; see Section 3.2.3 of [HTTP/1.1]).
            encoder.encode_field(
                b":authority",
                authority.as_bytes(),
                Indexing::Incremental,
                out,
            );
        }
        PseudoHeaders::Standard {
            scheme,
            authority,
            path,
        } => {
            encoder.encode_field(b":scheme", scheme.as_bytes(), Indexing::Incremental, out);
            if let Some(authority) = authority {
                encoder.encode_field(
                    b":authority",
                    authority.as_bytes(),
                    Indexing::Incremental,
                    out,
                );
            }
            let path_indexing = path_field_indexing(path);
            encoder.encode_field(b":path", path.as_bytes(), path_indexing, out);
        }
    }

    // 2. Synthesize Content-Length if missing and body has an exact size hint
    //    (excluding CONNECT and zero-length payloadless methods like GET/HEAD/OPTIONS).
    if let Some(rendered) = synthesized_content_length {
        encoder.encode_field(b"content-length", rendered, Indexing::Without, out);
    }

    // 3. Regular request headers: strip hop-by-hop connection headers (and any
    //    headers nominated in `Connection`), omit validated `Content-Length: 0`
    //    on `CONNECT` (RFC 9110 §9.3.6 / §8.6), keep `te: trailers`, and
    //    preserve explicit validated `Host` headers (e.g. forwarded/signed
    //    requests).
    for (name, value) in request.headers() {
        if !header_filter.allows(name) {
            continue;
        }
        let indexing = request_field_indexing(name, value);
        encoder.encode_field(name.as_str().as_bytes(), value.as_bytes(), indexing, out);
    }

    Ok(emitted_content_length)
}

/// Validate outgoing HTTP/2 request trailers against [`H2H3FieldPolicy`] and
/// the peer's advertised `SETTINGS_MAX_HEADER_LIST_SIZE`.
pub(crate) fn validate_request_trailers(
    trailers: &HeaderMap,
    peer_max_header_list_size: Option<u32>,
) -> Result<(), AioductError> {
    H2H3FieldPolicy::new(FieldProtocol::Http2, FieldDirection::Request)
        .validate_trailers(None, trailers)?;
    let mut total_size: usize = 0;
    for (name, value) in trailers {
        total_size = total_size.saturating_add(header_field_size(name.as_str().len(), value.len()));
    }
    check_peer_header_list_size(total_size, peer_max_header_list_size, "trailers")
}

/// Encode pre-validated HTTP/2 request trailers into `out` without
/// re-validating policy rules.
pub(crate) fn encode_validated_request_trailers(
    encoder: &mut Encoder,
    trailers: &HeaderMap,
    out: &mut Vec<u8>,
) {
    encoder.begin_block(out);
    for (name, value) in trailers {
        let indexing = request_field_indexing(name, value);
        encoder.encode_field(name.as_str().as_bytes(), value.as_bytes(), indexing, out);
    }
}

/// Encode outgoing HTTP/2 request trailers into `out` after validating them
/// against [`H2H3FieldPolicy`] and `peer_max_header_list_size`.
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) fn encode_request_trailers(
    encoder: &mut Encoder,
    trailers: &HeaderMap,
    peer_max_header_list_size: Option<u32>,
    out: &mut Vec<u8>,
) -> Result<(), AioductError> {
    validate_request_trailers(trailers, peer_max_header_list_size)?;
    encode_validated_request_trailers(encoder, trailers, out);
    Ok(())
}

/// Decode and strictly validate an incoming HTTP/2 response `HEADERS` block
/// (RFC 9113 §§8.1–8.3).
pub(crate) fn decode_response_headers(
    decoder: &mut Decoder,
    block: &[u8],
    max_header_list_size: usize,
    is_head: bool,
    is_connect: bool,
) -> Result<DecodedResponseHead, HeaderBlockRejection> {
    let mut status: Option<StatusCode> = None;
    let mut saw_regular = false;
    let mut saw_content_length = false;
    let mut cookie_count: usize = 0;
    let mut headers = HeaderMap::with_capacity(16);
    let mut malformed: Option<&'static str> = None;

    // Decode directly into `HeaderMap` without allocating an intermediate Vec.
    // On a malformed field, latch the error and keep draining the HPACK block
    // so the connection-wide dynamic table stays synchronized with the peer.
    if let Err(err) = decoder.decode_with_cache(block, max_header_list_size, |field| {
        if malformed.is_some() {
            return None;
        }
        match apply_response_header_field(
            field,
            &mut status,
            &mut saw_regular,
            &mut saw_content_length,
            &mut cookie_count,
            &mut headers,
        ) {
            Ok(cached) => cached,
            Err(msg) => {
                malformed = Some(msg);
                None
            }
        }
    }) {
        return Err(map_hpack_rejection(err));
    }
    if let Some(msg) = malformed {
        return Err(HeaderBlockRejection::Malformed(Cow::Borrowed(msg)));
    }

    let Some(status) = status else {
        return Err(HeaderBlockRejection::Malformed(Cow::Borrowed(
            "HTTP/2 response missing :status pseudo-header",
        )));
    };

    // RFC 9113 §8.1.1 / §8.6: 101 Switching Protocols is forbidden in HTTP/2.
    //= references/rfc/rfc9113.txt#section-8.6
    //# HTTP/2 does not support the 101 (Switching Protocols) informational
    //# status code (Section 15.2.2 of [HTTP]).
    if status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(HeaderBlockRejection::Malformed(Cow::Borrowed(
            "101 Switching Protocols is not permitted in HTTP/2",
        )));
    }

    // RFC 9110 §9.3.6: ignore and strip any Content-Length header field in a
    // 2xx response to CONNECT. Otherwise enforce RFC 9110 §8.6 (no
    // Content-Length on 1xx/204), RFC 9110 §15.3.6 (205 Content-Length must be
    // 0 if present), and strict Content-Length syntax/consistency on all other
    // responses, binding body length only when the response carries content.
    //= references/rfc/rfc9110.txt#section-9.3.6
    //# A server MUST NOT send any Transfer-Encoding or Content-Length header
    //# fields in a 2xx (Successful) response to CONNECT.  A client MUST
    //# ignore any Content-Length or Transfer-Encoding header fields received
    //# in a successful response to CONNECT.
    let content_length = if is_connect && status.is_success() {
        headers.remove(CONTENT_LENGTH);
        None
    } else if !saw_content_length {
        None
    } else if status.is_informational() || status == StatusCode::NO_CONTENT {
        //= references/rfc/rfc9110.txt#section-8.6
        //# A server MUST NOT send a Content-Length header field in any response
        //# with a status code of 1xx (Informational) or 204 (No Content).
        return Err(HeaderBlockRejection::Malformed(Cow::Borrowed(
            "1xx/204 HTTP/2 response must not contain Content-Length",
        )));
    } else {
        let parsed_content_length = parse_strict_response_content_length(&headers)?;
        //= references/rfc/rfc9110.txt#section-15.3.6
        //# Since the 205 status code implies that no additional content will be
        //# provided, a server MUST NOT generate content in a 205 response.
        if status == StatusCode::RESET_CONTENT && parsed_content_length.is_some_and(|len| len != 0)
        {
            return Err(HeaderBlockRejection::Malformed(Cow::Borrowed(
                "205 Reset Content HTTP/2 response Content-Length must be zero",
            )));
        }
        if is_head || status == StatusCode::NOT_MODIFIED {
            None
        } else {
            parsed_content_length
        }
    };

    if cookie_count > 1 {
        concatenate_cookie_headers(&mut headers).map_err(|_| {
            HeaderBlockRejection::Malformed(Cow::Borrowed(
                "invalid concatenated Cookie header value",
            ))
        })?;
    }

    Ok(DecodedResponseHead {
        status,
        headers,
        content_length,
    })
}

enum DecodedValueSource<'a> {
    Static(&'static [u8]),
    Dynamic(&'a Bytes),
    Literal(&'a [u8]),
}

impl DecodedValueSource<'_> {
    #[inline]
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Static(s) => s,
            Self::Dynamic(b) => b.as_ref(),
            Self::Literal(s) => s,
        }
    }

    #[inline]
    fn into_header_value(self, sensitive: bool) -> Result<HeaderValue, &'static str> {
        let mut header_value = match self {
            Self::Static(s) => HeaderValue::from_maybe_shared(Bytes::from_static(s)),
            Self::Dynamic(b) => HeaderValue::from_maybe_shared(b.clone()),
            Self::Literal(s) => HeaderValue::from_bytes(s),
        }
        .map_err(|_| "invalid HTTP/2 field value")?;
        debug_assert!(is_valid_h2_h3_field_value(header_value.as_bytes()));
        if sensitive {
            header_value.set_sensitive(true);
        }
        Ok(header_value)
    }
}

struct UncachedField<'a> {
    name: &'a [u8],
    value_src: DecodedValueSource<'a>,
    sensitive: bool,
    will_index: bool,
}

impl<'a> UncachedField<'a> {
    #[inline]
    fn from_decoded(field: DecodedHeaderField<'a>) -> Result<Self, &'a CachedHeader> {
        match field {
            DecodedHeaderField::Cached(cached) => Err(cached),
            DecodedHeaderField::Static { name, value } => Ok(Self {
                name,
                value_src: DecodedValueSource::Static(value),
                sensitive: false,
                will_index: false,
            }),
            DecodedHeaderField::DynamicRaw { name, value } => Ok(Self {
                name,
                value_src: DecodedValueSource::Dynamic(value),
                sensitive: false,
                will_index: false,
            }),
            DecodedHeaderField::Literal {
                name,
                value,
                sensitive,
                will_index,
            } => Ok(Self {
                name,
                value_src: DecodedValueSource::Literal(value),
                sensitive,
                will_index,
            }),
        }
    }
}

#[inline]
fn cache_entry_if_indexable(
    will_index: bool,
    sensitive: bool,
    name: &HeaderName,
    value: &HeaderValue,
) -> Option<CachedHeader> {
    (will_index && !sensitive).then(|| CachedHeader {
        name: name.clone(),
        value: value.clone(),
    })
}

fn apply_response_header_field(
    field: DecodedHeaderField<'_>,
    status: &mut Option<StatusCode>,
    saw_regular: &mut bool,
    saw_content_length: &mut bool,
    cookie_count: &mut usize,
    headers: &mut HeaderMap,
) -> Result<Option<CachedHeader>, &'static str> {
    let raw = match UncachedField::from_decoded(field) {
        Ok(raw) => raw,
        Err(cached) => {
            *saw_regular = true;
            if cached.name == CONTENT_LENGTH {
                *saw_content_length = true;
            } else if cached.name == COOKIE {
                *cookie_count += 1;
            }
            headers.append(cached.name.clone(), cached.value.clone());
            return Ok(None);
        }
    };
    let value_bytes = raw.value_src.as_bytes();

    if raw.name.starts_with(b":") {
        //= references/rfc/rfc9113.txt#section-8.3
        //# All pseudo-header fields MUST appear in a field block before all
        //# regular field lines.  Any request or response that contains a
        //# pseudo-header field that appears in a field block after a regular
        //# field line MUST be treated as malformed (Section 8.1.1).
        if *saw_regular {
            return Err("pseudo-header appeared after regular header");
        }
        //= references/rfc/rfc9113.txt#section-8.3
        //# Pseudo-header fields are only valid in the context in which they are
        //# defined.  Pseudo-header fields defined for requests MUST NOT appear
        //# in responses; pseudo-header fields defined for responses MUST NOT
        //# appear in requests.  Pseudo-header fields MUST NOT appear in a
        //# trailer section.  Endpoints MUST treat a request or response that
        //# contains undefined or invalid pseudo-header fields as malformed
        //# (Section 8.1.1).
        //
        //= references/rfc/rfc9113.txt#section-8.3.2
        //# For HTTP/2 responses, a single ":status" pseudo-header field is
        //# defined that carries the HTTP status code field (see Section 15 of
        //# [HTTP]).  This pseudo-header field MUST be included in all responses,
        //# including interim responses; otherwise, the response is malformed
        //# (Section 8.1.1).
        if raw.name != b":status" {
            return Err("unexpected pseudo-header in HTTP/2 response");
        }
        //= references/rfc/rfc9113.txt#section-8.3
        //# The same pseudo-header field name MUST NOT appear more than once in a
        //# field block.  A field block for an HTTP request or response that
        //# contains a repeated pseudo-header field name MUST be treated as
        //# malformed (Section 8.1.1).
        if status.is_some() {
            return Err("duplicate :status pseudo-header in HTTP/2 response");
        }
        if value_bytes.len() != 3 || !value_bytes.iter().all(u8::is_ascii_digit) {
            return Err("invalid :status pseudo-header value");
        }
        let parsed =
            StatusCode::from_bytes(value_bytes).map_err(|_| "invalid :status status code")?;
        *status = Some(parsed);
        return Ok(None);
    }

    *saw_regular = true;
    validate_incoming_field(raw.name, value_bytes, false)?;
    let header_name = HeaderName::from_bytes(raw.name).map_err(|_| "invalid HTTP/2 header name")?;
    let header_value = raw
        .value_src
        .into_header_value(raw.sensitive)
        .map_err(|_| "invalid HTTP/2 header value")?;
    if header_name == CONTENT_LENGTH {
        *saw_content_length = true;
    } else if header_name == COOKIE {
        *cookie_count += 1;
    }
    let cached =
        cache_entry_if_indexable(raw.will_index, raw.sensitive, &header_name, &header_value);
    headers.append(header_name, header_value);
    Ok(cached)
}

/// Decode and strictly validate an incoming HTTP/2 response trailer block.
pub(crate) fn decode_response_trailers(
    decoder: &mut Decoder,
    block: &[u8],
    max_header_list_size: usize,
) -> Result<HeaderMap, HeaderBlockRejection> {
    let mut trailers = HeaderMap::new();
    let mut malformed: Option<Cow<'static, str>> = None;
    if let Err(err) = decoder.decode_with_cache(block, max_header_list_size, |field| {
        if malformed.is_some() {
            return None;
        }
        match apply_response_trailer_field(field, &mut trailers) {
            Ok(cached) => cached,
            Err(msg) => {
                malformed = Some(msg);
                None
            }
        }
    }) {
        return Err(map_hpack_rejection(err));
    }
    if let Some(msg) = malformed {
        return Err(HeaderBlockRejection::Malformed(msg));
    }
    Ok(trailers)
}

fn apply_response_trailer_field(
    field: DecodedHeaderField<'_>,
    trailers: &mut HeaderMap,
) -> Result<Option<CachedHeader>, Cow<'static, str>> {
    let raw = match UncachedField::from_decoded(field) {
        Ok(raw) => raw,
        Err(cached) => {
            if is_forbidden_trailer_field(FieldDirection::Response, &cached.name) {
                return Err(Cow::Owned(format!(
                    "HTTP/2 response trailers contain forbidden field `{}`",
                    cached.name
                )));
            }
            trailers.append(cached.name.clone(), cached.value.clone());
            return Ok(None);
        }
    };
    let value_bytes = raw.value_src.as_bytes();

    //= references/rfc/rfc9113.txt#section-8.1
    //# Trailers MUST NOT
    //# include pseudo-header fields (Section 8.3).  An endpoint that
    //# receives pseudo-header fields in trailers MUST treat the request or
    //# response as malformed (Section 8.1.1).
    if raw.name.starts_with(b":") {
        return Err(Cow::Borrowed(
            "pseudo-header not permitted in HTTP/2 trailers",
        ));
    }
    validate_incoming_field(raw.name, value_bytes, true).map_err(Cow::Borrowed)?;
    let header_name = HeaderName::from_bytes(raw.name)
        .map_err(|_| Cow::Borrowed("invalid HTTP/2 trailer name"))?;
    if is_forbidden_trailer_field(FieldDirection::Response, &header_name) {
        return Err(Cow::Owned(format!(
            "HTTP/2 response trailers contain forbidden field `{header_name}`"
        )));
    }
    let header_value = raw
        .value_src
        .into_header_value(raw.sensitive)
        .map_err(|_| Cow::Borrowed("invalid HTTP/2 trailer value"))?;
    let cached =
        cache_entry_if_indexable(raw.will_index, raw.sensitive, &header_name, &header_value);
    trailers.append(header_name, header_value);
    Ok(cached)
}

/// Convert a [`DecodedResponseHead`] into an `http::Response<()>`.
pub(crate) fn build_response_head(decoded: DecodedResponseHead) -> Response<()> {
    let mut response = Response::new(());
    *response.status_mut() = decoded.status;
    *response.version_mut() = Version::HTTP_2;
    *response.headers_mut() = decoded.headers;
    response
}

fn validate_incoming_field(
    name: &[u8],
    value: &[u8],
    is_trailer: bool,
) -> Result<(), &'static str> {
    if !is_valid_h2_h3_field_name(name) {
        return Err("HTTP/2 field name contains prohibited characters");
    }
    // `HeaderValue::from_maybe_shared` strictly rejects NUL (0x00), LF (0x0a),
    // CR (0x0d), and all other non-HTAB control bytes in one pass; we only
    // need the O(1) RFC 9113 §8.2.1 boundary-whitespace check here.
    if matches!(value.first(), Some(b' ' | b'\t')) || matches!(value.last(), Some(b' ' | b'\t')) {
        return Err("HTTP/2 field value has leading or trailing whitespace");
    }
    // `is_valid_h2_h3_field_name` already guaranteed `name` is lowercase ASCII.
    if name == b"te" {
        return Err(if is_trailer {
            "HTTP/2 trailers contain forbidden field `te`"
        } else {
            "HTTP/2 response contains connection-specific field"
        });
    }
    if is_connection_specific_lowercase_bytes(name) {
        return Err(if is_trailer {
            "HTTP/2 trailer contains connection-specific field"
        } else {
            "HTTP/2 response contains connection-specific field"
        });
    }
    Ok(())
}

fn parse_single_content_length_value(value: &HeaderValue) -> Result<u64, &'static str> {
    let s = value
        .to_str()
        .map_err(|_| "non-ASCII Content-Length in HTTP/2 message")?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid Content-Length in HTTP/2 message");
    }
    s.parse::<u64>()
        .map_err(|_| "Content-Length overflow in HTTP/2 message")
}

fn parse_strict_response_content_length(
    headers: &HeaderMap,
) -> Result<Option<u64>, HeaderBlockRejection> {
    let mut parsed: Option<u64> = None;
    for value in headers.get_all(CONTENT_LENGTH) {
        let len = parse_single_content_length_value(value)
            .map_err(|msg| HeaderBlockRejection::Malformed(Cow::Borrowed(msg)))?;
        if let Some(prev) = parsed
            && prev != len
        {
            return Err(HeaderBlockRejection::Malformed(Cow::Borrowed(
                "conflicting Content-Length fields in HTTP/2 response",
            )));
        }
        parsed = Some(len);
    }
    Ok(parsed)
}

fn parse_strict_outgoing_content_length(headers: &HeaderMap) -> Result<u64, AioductError> {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    let Some(first) = values.next() else {
        return Err(AioductError::InvalidHeader(
            "missing Content-Length in HTTP/2 request".to_owned(),
        ));
    };
    // RFC 9110 §5.3 & §8.6: a sender MUST NOT generate multiple Content-Length
    // field lines (even with identical values).
    if values.next().is_some() {
        return Err(AioductError::InvalidHeader(
            "HTTP/2 request must not contain multiple Content-Length headers".to_owned(),
        ));
    }
    parse_single_content_length_value(first)
        .map_err(|msg| AioductError::InvalidHeader(msg.to_owned()))
}

#[inline]
fn header_field_size(name_len: usize, value_len: usize) -> usize {
    name_len
        .saturating_add(value_len)
        .saturating_add(HEADER_FIELD_OVERHEAD)
}

fn check_peer_header_list_size(
    total_size: usize,
    peer_max_header_list_size: Option<u32>,
    section: &str,
) -> Result<(), AioductError> {
    if let Some(limit) = peer_max_header_list_size
        && total_size > (limit as usize)
    {
        return Err(AioductError::InvalidHeader(format!(
            "HTTP/2 request {section} size ({total_size} octets) exceeds peer SETTINGS_MAX_HEADER_LIST_SIZE ({limit} octets)"
        )));
    }
    Ok(())
}

/// Avoid inserting high-cardinality query-parameterized `:path` values into
/// the HPACK dynamic table so reusable headers are not evicted.
#[inline]
fn path_field_indexing(path: &str) -> Indexing {
    if path.as_bytes().contains(&b'?') {
        Indexing::Without
    } else {
        Indexing::Incremental
    }
}

fn request_field_indexing(name: &HeaderName, value: &HeaderValue) -> Indexing {
    if value.is_sensitive()
        || name == AUTHORIZATION
        || name == PROXY_AUTHORIZATION
        || (name == COOKIE && value.len() <= SENSITIVE_SHORT_COOKIE_MAX_LEN)
    {
        Indexing::NeverIndexed
    } else {
        Indexing::Incremental
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum AsteriskPath {
    Forbid,
    Allow,
}

struct OutgoingHeaderFilter<'a> {
    is_connect: bool,
    emit_te_trailers: bool,
    nominated_connection_headers: &'a [&'a str],
}

impl OutgoingHeaderFilter<'_> {
    #[inline]
    fn allows(&self, name: &HeaderName) -> bool {
        if self.is_connect && name == CONTENT_LENGTH {
            // RFC 9110 §9.3.6 & §8.6: `CONNECT` requests have no content; a
            // surviving single `Content-Length: 0` was validated above and is
            // stripped so tunnel `DATA` frames never conflict with it on the wire.
            return false;
        }
        if name == TE {
            return self.emit_te_trailers;
        }
        let name_str = name.as_str();
        if is_connection_specific_lowercase_bytes(name_str.as_bytes()) {
            return false;
        }
        if !self.nominated_connection_headers.is_empty()
            && self
                .nominated_connection_headers
                .iter()
                .any(|nominated| name_str.eq_ignore_ascii_case(nominated))
        {
            return false;
        }
        true
    }
}

fn validate_outgoing_regular_field(
    name: &HeaderName,
    value: &HeaderValue,
) -> Result<(), AioductError> {
    // `http::HeaderName` and `http::HeaderValue` already guarantee lowercase
    // token names and exclude NUL/CR/LF bytes; RFC 9113 §8.2.1 additionally
    // forbids leading or trailing ASCII SP / HTAB in field values.
    debug_assert!(is_valid_h2_h3_field_name(name.as_str().as_bytes()));
    let bytes = value.as_bytes();
    debug_assert!(is_valid_h2_h3_field_value(bytes));
    if matches!(bytes.first(), Some(b' ' | b'\t')) || matches!(bytes.last(), Some(b' ' | b'\t')) {
        return Err(AioductError::InvalidHeader(format!(
            "HTTP/2 request header `{name}` has leading or trailing whitespace"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UserinfoPolicy {
    Forbid,
    Allow,
}

#[derive(Clone, Copy)]
struct ValidatedAuthority<'a> {
    authority: &'a Authority,
    port: Option<u16>,
}

impl<'a> ValidatedAuthority<'a> {
    fn validate(authority: &'a Authority, userinfo: UserinfoPolicy) -> Result<Self, AioductError> {
        if userinfo == UserinfoPolicy::Forbid && authority.as_str().contains('@') {
            return Err(AioductError::InvalidUrl(
                "HTTP/2 :authority must not contain userinfo".to_owned(),
            ));
        }
        let port = parse_authority_port(authority)
            .map_err(|msg| AioductError::InvalidUrl(format!("invalid HTTP/2 :authority: {msg}")))?;
        Ok(Self { authority, port })
    }

    fn as_str(self) -> &'a str {
        self.authority.as_str()
    }
}

fn normalize_outgoing_path<'a>(
    path_and_query: Option<&'a PathAndQuery>,
    asterisk: AsteriskPath,
) -> Result<Cow<'a, str>, AioductError> {
    let default_path = if asterisk == AsteriskPath::Allow {
        "*"
    } else {
        "/"
    };
    let Some(pq) = path_and_query.map(PathAndQuery::as_str) else {
        return Ok(Cow::Borrowed(default_path));
    };
    if pq.is_empty() {
        return Ok(Cow::Borrowed(default_path));
    }
    if pq == "*" {
        return if asterisk == AsteriskPath::Allow {
            Ok(Cow::Borrowed("*"))
        } else {
            Err(AioductError::InvalidUrl(
                "HTTP/2 asterisk `:path` is permitted only for OPTIONS requests".to_owned(),
            ))
        };
    }
    if pq.starts_with('/') {
        return Ok(Cow::Borrowed(pq));
    }
    if pq.starts_with('?') {
        return Ok(Cow::Owned(format!("/{pq}")));
    }
    Err(AioductError::InvalidUrl(
        "HTTP/2 `:path` must start with `/`".to_owned(),
    ))
}

struct ParsedOutgoingHost<'a> {
    raw: &'a str,
    authority: Authority,
    port: Option<u16>,
}

enum OutgoingHostPresence<'a> {
    Absent,
    Empty,
    Present(ParsedOutgoingHost<'a>),
}

fn parse_single_outgoing_host(
    headers: &HeaderMap,
) -> Result<OutgoingHostPresence<'_>, AioductError> {
    let mut hosts = headers.get_all(HOST).iter();
    let Some(host_val) = hosts.next() else {
        return Ok(OutgoingHostPresence::Absent);
    };
    if hosts.next().is_some() {
        return Err(AioductError::InvalidHeader(
            "HTTP/2 request must not contain multiple Host headers".to_owned(),
        ));
    }
    let host_str = host_val.to_str().map_err(|_| {
        AioductError::InvalidHeader("HTTP/2 request Host header is not valid ASCII".to_owned())
    })?;
    if host_str.is_empty() {
        return Ok(OutgoingHostPresence::Empty);
    }
    let authority: Authority = host_str.parse().map_err(|_| {
        AioductError::InvalidHeader(
            "HTTP/2 request Host header is not a valid authority".to_owned(),
        )
    })?;
    if authority.as_str().contains('@') {
        return Err(AioductError::InvalidHeader(
            "HTTP/2 request Host header must not contain userinfo".to_owned(),
        ));
    }
    let port = parse_authority_port(&authority)
        .map_err(|msg| AioductError::InvalidHeader(format!("invalid HTTP/2 Host header: {msg}")))?;
    Ok(OutgoingHostPresence::Present(ParsedOutgoingHost {
        raw: host_str,
        authority,
        port,
    }))
}

fn validate_outgoing_host(
    headers: &HeaderMap,
    authority: ValidatedAuthority<'_>,
    scheme: Option<&str>,
) -> Result<(), AioductError> {
    match parse_single_outgoing_host(headers)? {
        OutgoingHostPresence::Absent => Ok(()),
        OutgoingHostPresence::Empty => Err(AioductError::InvalidHeader(
            "HTTP/2 authority and Host field disagree".to_owned(),
        )),
        OutgoingHostPresence::Present(host) => {
            let validated_host = ValidatedAuthority {
                authority: &host.authority,
                port: host.port,
            };
            if !authorities_match(authority, validated_host, scheme) {
                return Err(AioductError::InvalidHeader(
                    "HTTP/2 authority and Host field disagree".to_owned(),
                ));
            }
            Ok(())
        }
    }
}

fn validate_outgoing_host_syntax(headers: &HeaderMap) -> Result<(), AioductError> {
    parse_single_outgoing_host(headers)?;
    Ok(())
}

fn resolve_outgoing_host_authority(headers: &HeaderMap) -> Result<Option<&str>, AioductError> {
    match parse_single_outgoing_host(headers)? {
        OutgoingHostPresence::Absent | OutgoingHostPresence::Empty => Ok(None),
        OutgoingHostPresence::Present(host) => Ok(Some(host.raw)),
    }
}

fn parse_authority_port(authority: &Authority) -> Result<Option<u16>, &'static str> {
    // Non-http/https URIs may legally carry a `userinfo@` subcomponent; strip
    // it before validating host and port syntax (`http`/`https`, `CONNECT`,
    // and `Host` reject `@` explicitly before calling this helper).
    let raw = authority.as_str();
    let endpoint = raw.rsplit_once('@').map_or(raw, |(_, host_port)| host_port);
    let raw_port = if let Some(bracketed) = endpoint.strip_prefix('[') {
        let Some(closing) = bracketed.find(']') else {
            return Err("unclosed IPv6 literal");
        };
        if closing == 0 {
            return Err("empty IPv6 literal");
        }
        match &bracketed[closing + 1..] {
            "" => None,
            suffix if suffix.starts_with(':') => Some(&suffix[1..]),
            _ => return Err("unexpected trailing characters after IPv6 literal"),
        }
    } else {
        if endpoint.is_empty() || endpoint.contains('[') || endpoint.contains(']') {
            return Err("malformed host");
        }
        match endpoint.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && !host.contains(':') => Some(port),
            Some(_) => return Err("malformed host or port"),
            None => None,
        }
    };

    let Some(raw_port) = raw_port else {
        return Ok(None);
    };
    if raw_port.is_empty() {
        return Ok(None);
    }
    if !raw_port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("non-numeric port");
    }
    let port = raw_port.parse::<u16>().map_err(|_| "port out of range")?;
    if authority.port_u16() != Some(port) {
        return Err("invalid port");
    }
    Ok(Some(port))
}

fn authorities_match(
    left: ValidatedAuthority<'_>,
    right: ValidatedAuthority<'_>,
    scheme: Option<&str>,
) -> bool {
    if left.as_str().contains('@') || right.as_str().contains('@') {
        return false;
    }
    let default_port = scheme.and_then(|s| {
        if s.eq_ignore_ascii_case("http") {
            Some(80)
        } else if s.eq_ignore_ascii_case("https") {
            Some(443)
        } else {
            None
        }
    });
    normalized_host(left.authority.host()) == normalized_host(right.authority.host())
        && left.port.or(default_port) == right.port.or(default_port)
}

#[derive(Eq)]
enum NormalizedHost<'a> {
    Ip(IpAddr),
    Name(&'a str),
}

impl PartialEq for NormalizedHost<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Ip(a), Self::Ip(b)) => a == b,
            (Self::Name(a), Self::Name(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        }
    }
}

fn normalized_host(host: &str) -> NormalizedHost<'_> {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed
        .parse::<IpAddr>()
        .map(NormalizedHost::Ip)
        .unwrap_or(NormalizedHost::Name(unbracketed))
}

fn method_has_payload_semantics(method: &Method) -> bool {
    matches!(*method, Method::POST | Method::PUT | Method::PATCH)
}

fn format_u64(mut value: u64, buf: &mut [u8; 20]) -> &[u8] {
    if value == 0 {
        buf[19] = b'0';
        return &buf[19..];
    }
    let mut pos = 20;
    while value > 0 {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    &buf[pos..]
}

fn map_hpack_rejection(err: HpackRejection) -> HeaderBlockRejection {
    //= references/rfc/rfc9113.txt#section-4.3
    //# A decoding error in a field block MUST be treated as a connection
    //# error (Section 5.4.1) of type COMPRESSION_ERROR.
    match err {
        HpackRejection::HeaderListTooLarge => HeaderBlockRejection::TooLarge,
        HpackRejection::UnexpectedEof => HeaderBlockRejection::Compression("truncated HPACK block"),
        HpackRejection::IntegerOverflow => {
            HeaderBlockRejection::Compression("HPACK integer overflow")
        }
        HpackRejection::InvalidIndex => HeaderBlockRejection::Compression("invalid HPACK index"),
        HpackRejection::InvalidHuffman => {
            HeaderBlockRejection::Compression("invalid HPACK Huffman encoding")
        }
        HpackRejection::TableSizeUpdateAfterHeader => {
            HeaderBlockRejection::Compression("HPACK table size update after header")
        }
        HpackRejection::TableSizeUpdateExceedsLimit => {
            HeaderBlockRejection::Compression("HPACK table size update exceeds SETTINGS limit")
        }
        HpackRejection::TooManyTableSizeUpdates => {
            HeaderBlockRejection::Compression("excessive HPACK table size updates")
        }
    }
}
