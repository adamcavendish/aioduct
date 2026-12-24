//! RFC 9113 §8 and RFC 8441 §4 HTTP/2 header block encoding and strict decoding.

use http::header::{CONTENT_LENGTH, HeaderName, HeaderValue, TE};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};

use crate::error::AioductError;
use crate::h2_h3_field_policy::{
    FieldDirection, FieldProtocol, H2H3FieldPolicy, has_only_te_trailers,
    is_valid_h2_h3_field_name, is_valid_h2_h3_field_value,
};
use crate::http2::Protocol;

use super::hpack::{DecodedField, Decoder, Encoder, HpackRejection, Indexing};

const CONNECTION_SPECIFIC_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "http2-settings",
];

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
    Malformed(&'static str),
}

/// Encode an outgoing HTTP/2 request header block into `out` using `encoder`.
pub(crate) fn encode_request_headers(
    encoder: &mut Encoder,
    request: &Request<()>,
    exact_body_len: Option<u64>,
    out: &mut Vec<u8>,
) -> Result<(), AioductError> {
    let method = request.method();
    let uri = request.uri();
    let is_connect = method == Method::CONNECT;
    let protocol = request.extensions().get::<Protocol>();

    // Validate all fallible inputs BEFORE mutating the HPACK encoder
    // (`begin_block` consumes pending RFC 7541 §4.2 table size updates).
    if is_connect {
        validate_connect_content_length(request.headers())?;
    }

    enum PseudoHeaders<'a> {
        ExtendedConnect {
            protocol: &'a str,
            scheme: &'a str,
            authority: &'a str,
            path: &'a str,
        },
        Connect {
            authority: &'a str,
        },
        Standard {
            scheme: &'a str,
            authority: Option<&'a str>,
            path: &'a str,
        },
    }

    let pseudo = if is_connect {
        let Some(authority) = uri.authority() else {
            return Err(AioductError::InvalidUrl(
                "HTTP/2 CONNECT request requires :authority".to_owned(),
            ));
        };
        if let Some(proto) = protocol {
            let Some(scheme) = uri.scheme() else {
                return Err(AioductError::InvalidUrl(
                    "HTTP/2 extended CONNECT request requires :scheme".to_owned(),
                ));
            };
            let path = uri
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str);
            PseudoHeaders::ExtendedConnect {
                protocol: proto.as_str(),
                scheme: scheme.as_str(),
                authority: authority.as_str(),
                path,
            }
        } else {
            PseudoHeaders::Connect {
                authority: authority.as_str(),
            }
        }
    } else {
        let scheme = if let Some(scheme) = uri.scheme() {
            scheme.as_str()
        } else if uri.authority().is_none() && request.version() != Version::HTTP_2 {
            // HTTP/1.1 translation mode (e.g. authority-omitted `OPTIONS *`).
            "http"
        } else {
            return Err(AioductError::InvalidUrl(
                "HTTP/2 request requires :scheme".to_owned(),
            ));
        };
        let path = match uri.path_and_query() {
            Some(pq) if !pq.as_str().is_empty() => pq.as_str(),
            _ if method == Method::OPTIONS => "*",
            _ => "/",
        };
        PseudoHeaders::Standard {
            scheme,
            authority: uri.authority().map(http::uri::Authority::as_str),
            path,
        }
    };

    encoder.begin_block(out);

    // 1. Pseudo-header fields (RFC 9113 §8.3.1, §8.5, RFC 8441 §4).
    encoder.encode_field(
        b":method",
        method.as_str().as_bytes(),
        Indexing::Incremental,
        out,
    );

    match pseudo {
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
            encoder.encode_field(b":path", path.as_bytes(), Indexing::Incremental, out);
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
            encoder.encode_field(b":path", path.as_bytes(), Indexing::Incremental, out);
        }
    }

    // 2. Synthesize Content-Length if missing and body has an exact size hint
    //    (excluding CONNECT and zero-length payloadless methods like GET/HEAD).
    let has_content_length = request.headers().contains_key(CONTENT_LENGTH);
    if !is_connect
        && !has_content_length
        && let Some(len) = exact_body_len
        && (len != 0 || method_has_payload_semantics(method))
    {
        let mut buf = [0u8; 20];
        let rendered = format_u64(len, &mut buf);
        encoder.encode_field(b"content-length", rendered, Indexing::Without, out);
    }

    // 3. Regular request headers: strip hop-by-hop connection headers (and any
    //    headers nominated in `Connection`), keep `te: trailers`, and preserve
    //    explicit validated `Host` headers (e.g. forwarded/signed requests).
    let mut nominated_connection_headers: Vec<&str> = Vec::new();
    for value in request.headers().get_all(http::header::CONNECTION) {
        if let Ok(s) = value.to_str() {
            for token in s.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    nominated_connection_headers.push(trimmed);
                }
            }
        }
    }
    for (name, value) in request.headers() {
        let name_str = name.as_str();
        if is_connection_specific(name_str)
            || nominated_connection_headers
                .iter()
                .any(|nominated| name_str.eq_ignore_ascii_case(nominated))
        {
            continue;
        }
        if name == TE && !has_only_te_trailers(std::iter::once(value)) {
            continue;
        }
        let indexing = if value.is_sensitive() {
            Indexing::NeverIndexed
        } else {
            Indexing::Incremental
        };
        encoder.encode_field(name_str.as_bytes(), value.as_bytes(), indexing, out);
    }

    Ok(())
}

/// Encode outgoing HTTP/2 request trailers into `out` after validating them
/// against [`H2H3FieldPolicy`].
pub(crate) fn encode_request_trailers(
    encoder: &mut Encoder,
    trailers: &HeaderMap,
    out: &mut Vec<u8>,
) -> Result<(), AioductError> {
    H2H3FieldPolicy::new(FieldProtocol::Http2, FieldDirection::Request)
        .validate_trailers(None, trailers)?;
    encoder.begin_block(out);
    for (name, value) in trailers {
        let indexing = if value.is_sensitive() {
            Indexing::NeverIndexed
        } else {
            Indexing::Incremental
        };
        encoder.encode_field(name.as_str().as_bytes(), value.as_bytes(), indexing, out);
    }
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
    let mut raw_fields = Vec::new();
    if let Err(err) = decoder.decode(block, max_header_list_size, |f| raw_fields.push(f)) {
        return Err(map_hpack_rejection(err));
    }

    let mut status: Option<StatusCode> = None;
    let mut saw_regular = false;
    let mut headers = HeaderMap::with_capacity(raw_fields.len().saturating_sub(1));

    for field in raw_fields {
        let DecodedField {
            name,
            value,
            sensitive,
        } = field;
        if name.starts_with(b":") {
            //= references/rfc/rfc9113.txt#section-8.3
            //# All pseudo-header fields MUST appear in a field block before all
            //# regular field lines.  Any request or response that contains a
            //# pseudo-header field that appears in a field block after a regular
            //# field line MUST be treated as malformed (Section 8.1.1).
            if saw_regular {
                return Err(HeaderBlockRejection::Malformed(
                    "pseudo-header appeared after regular header",
                ));
            }
            //= references/rfc/rfc9113.txt#section-8.3.2
            //# For HTTP/2 responses, a single ":status" pseudo-header field is
            //# defined that carries the HTTP status code field (see Section 15 of
            //# [HTTP]).  This pseudo-header field MUST be included in all responses,
            //# including interim responses; otherwise, the response is malformed
            //# (Section 8.1.1).
            if name.as_ref() != b":status" {
                return Err(HeaderBlockRejection::Malformed(
                    "unexpected pseudo-header in HTTP/2 response",
                ));
            }
            if status.is_some() {
                return Err(HeaderBlockRejection::Malformed(
                    "duplicate :status pseudo-header in HTTP/2 response",
                ));
            }
            if value.len() != 3 || !value.iter().all(u8::is_ascii_digit) {
                return Err(HeaderBlockRejection::Malformed(
                    "invalid :status pseudo-header value",
                ));
            }
            let parsed = StatusCode::from_bytes(&value)
                .map_err(|_| HeaderBlockRejection::Malformed("invalid :status status code"))?;
            status = Some(parsed);
            continue;
        }

        saw_regular = true;
        validate_incoming_field(&name, &value, false)?;
        let header_name = HeaderName::from_bytes(&name)
            .map_err(|_| HeaderBlockRejection::Malformed("invalid HTTP/2 header name"))?;
        let mut header_value = HeaderValue::from_bytes(&value)
            .map_err(|_| HeaderBlockRejection::Malformed("invalid HTTP/2 header value"))?;
        if sensitive {
            header_value.set_sensitive(true);
        }
        headers.append(header_name, header_value);
    }

    let Some(status) = status else {
        return Err(HeaderBlockRejection::Malformed(
            "HTTP/2 response missing :status pseudo-header",
        ));
    };

    // RFC 9113 §8.1.1 / §8.6: 101 Switching Protocols is forbidden in HTTP/2.
    //= references/rfc/rfc9113.txt#section-8.6
    //# HTTP/2 does not support the 101 (Switching Protocols) informational
    //# status code (Section 15.2.2 of [HTTP]).
    if status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(HeaderBlockRejection::Malformed(
            "101 Switching Protocols is not permitted in HTTP/2",
        ));
    }

    // RFC 9110 §9.3.6: ignore any Content-Length header field in a 2xx response
    // to CONNECT. Otherwise validate Content-Length syntax and consistency on
    // all responses (RFC 9110 §8.6) and bind it only when the response carries
    // a message body.
    //= references/rfc/rfc9110.txt#section-9.3.6
    //# A server MUST NOT send any Transfer-Encoding or Content-Length header
    //# fields in a 2xx (Successful) response to CONNECT.  A client MUST
    //# ignore any Content-Length or Transfer-Encoding header fields received
    //# in a successful response to CONNECT.
    let content_length = if is_connect && status.is_success() {
        None
    } else {
        let parsed_content_length = parse_strict_response_content_length(&headers)?;
        if is_head
            || status.is_informational()
            || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
        {
            None
        } else {
            parsed_content_length
        }
    };

    Ok(DecodedResponseHead {
        status,
        headers,
        content_length,
    })
}

/// Decode and strictly validate an incoming HTTP/2 response trailer block.
pub(crate) fn decode_response_trailers(
    decoder: &mut Decoder,
    block: &[u8],
    max_header_list_size: usize,
) -> Result<HeaderMap, HeaderBlockRejection> {
    let mut raw_fields = Vec::new();
    if let Err(err) = decoder.decode(block, max_header_list_size, |f| raw_fields.push(f)) {
        return Err(map_hpack_rejection(err));
    }

    let mut trailers = HeaderMap::with_capacity(raw_fields.len());
    for DecodedField {
        name,
        value,
        sensitive,
    } in raw_fields
    {
        //= references/rfc/rfc9113.txt#section-8.1
        //# Trailers MUST NOT
        //# include pseudo-header fields (Section 8.3).  An endpoint that
        //# receives pseudo-header fields in trailers MUST treat the request or
        //# response as malformed (Section 8.1.1).
        if name.starts_with(b":") {
            return Err(HeaderBlockRejection::Malformed(
                "pseudo-header not permitted in HTTP/2 trailers",
            ));
        }
        validate_incoming_field(&name, &value, true)?;
        let header_name = HeaderName::from_bytes(&name)
            .map_err(|_| HeaderBlockRejection::Malformed("invalid HTTP/2 trailer name"))?;
        let mut header_value = HeaderValue::from_bytes(&value)
            .map_err(|_| HeaderBlockRejection::Malformed("invalid HTTP/2 trailer value"))?;
        if sensitive {
            header_value.set_sensitive(true);
        }
        trailers.append(header_name, header_value);
    }

    Ok(trailers)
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
) -> Result<(), HeaderBlockRejection> {
    if !is_valid_h2_h3_field_name(name) {
        return Err(HeaderBlockRejection::Malformed(
            "HTTP/2 field name contains prohibited characters",
        ));
    }
    if !is_valid_h2_h3_field_value(value) {
        return Err(HeaderBlockRejection::Malformed(
            "HTTP/2 field value contains prohibited characters",
        ));
    }
    if matches!(value.first(), Some(b' ' | b'\t')) || matches!(value.last(), Some(b' ' | b'\t')) {
        return Err(HeaderBlockRejection::Malformed(
            "HTTP/2 field value has leading or trailing whitespace",
        ));
    }
    if let Ok(name_str) = std::str::from_utf8(name)
        && (is_connection_specific(name_str) || name_str == "te")
    {
        return Err(HeaderBlockRejection::Malformed(if is_trailer {
            if name_str == "te" {
                "HTTP/2 trailers contain forbidden field `te`"
            } else {
                "HTTP/2 trailer contains connection-specific field"
            }
        } else {
            "HTTP/2 response contains connection-specific field"
        }));
    }
    Ok(())
}

fn parse_strict_response_content_length(
    headers: &HeaderMap,
) -> Result<Option<u64>, HeaderBlockRejection> {
    let mut parsed: Option<u64> = None;
    for value in headers.get_all(CONTENT_LENGTH) {
        let s = value.to_str().map_err(|_| {
            HeaderBlockRejection::Malformed("non-ASCII Content-Length in HTTP/2 response")
        })?;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HeaderBlockRejection::Malformed(
                "invalid Content-Length in HTTP/2 response",
            ));
        }
        let len = s.parse::<u64>().map_err(|_| {
            HeaderBlockRejection::Malformed("Content-Length overflow in HTTP/2 response")
        })?;
        if let Some(prev) = parsed
            && prev != len
        {
            return Err(HeaderBlockRejection::Malformed(
                "conflicting Content-Length fields in HTTP/2 response",
            ));
        }
        parsed = Some(len);
    }
    Ok(parsed)
}

fn validate_connect_content_length(headers: &HeaderMap) -> Result<(), AioductError> {
    for value in headers.get_all(CONTENT_LENGTH) {
        let valid_zero = value.to_str().ok().is_some_and(|s| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>() == Ok(0)
        });
        if !valid_zero {
            return Err(AioductError::InvalidHeader(
                "HTTP/2 CONNECT request with non-zero Content-Length is not supported".to_owned(),
            ));
        }
    }
    Ok(())
}

fn is_connection_specific(name: &str) -> bool {
    CONNECTION_SPECIFIC_HEADERS
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
}

fn method_has_payload_semantics(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::OPTIONS
    )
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
