//! RFC 9204 static-table QPACK encoder and decoder for the HTTP/3 test/probe server.

use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};

use super::huffman;

const MAX_PREFIX_INT_CONTINUATIONS: usize = 9;

/// Complete RFC 9204 Appendix A QPACK static table (`0..=98`).
const STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),                                    // 0
    (b":path", b"/"),                                        // 1
    (b"age", b"0"),                                          // 2
    (b"content-disposition", b""),                           // 3
    (b"content-length", b"0"),                               // 4
    (b"cookie", b""),                                        // 5
    (b"date", b""),                                          // 6
    (b"etag", b""),                                          // 7
    (b"if-modified-since", b""),                             // 8
    (b"if-none-match", b""),                                 // 9
    (b"last-modified", b""),                                 // 10
    (b"link", b""),                                          // 11
    (b"location", b""),                                      // 12
    (b"referer", b""),                                       // 13
    (b"set-cookie", b""),                                    // 14
    (b":method", b"CONNECT"),                                // 15
    (b":method", b"DELETE"),                                 // 16
    (b":method", b"GET"),                                    // 17
    (b":method", b"HEAD"),                                   // 18
    (b":method", b"OPTIONS"),                                // 19
    (b":method", b"POST"),                                   // 20
    (b":method", b"PUT"),                                    // 21
    (b":scheme", b"http"),                                   // 22
    (b":scheme", b"https"),                                  // 23
    (b":status", b"103"),                                    // 24
    (b":status", b"200"),                                    // 25
    (b":status", b"304"),                                    // 26
    (b":status", b"404"),                                    // 27
    (b":status", b"503"),                                    // 28
    (b"accept", b"*/*"),                                     // 29
    (b"accept", b"application/dns-message"),                 // 30
    (b"accept-encoding", b"gzip, deflate, br"),              // 31
    (b"accept-ranges", b"bytes"),                            // 32
    (b"access-control-allow-headers", b"cache-control"),     // 33
    (b"access-control-allow-headers", b"content-type"),      // 34
    (b"access-control-allow-origin", b"*"),                  // 35
    (b"cache-control", b"max-age=0"),                        // 36
    (b"cache-control", b"max-age=2592000"),                  // 37
    (b"cache-control", b"max-age=604800"),                   // 38
    (b"cache-control", b"no-cache"),                         // 39
    (b"cache-control", b"no-store"),                         // 40
    (b"cache-control", b"public, max-age=31536000"),         // 41
    (b"content-encoding", b"br"),                            // 42
    (b"content-encoding", b"gzip"),                          // 43
    (b"content-type", b"application/dns-message"),           // 44
    (b"content-type", b"application/javascript"),            // 45
    (b"content-type", b"application/json"),                  // 46
    (b"content-type", b"application/x-www-form-urlencoded"), // 47
    (b"content-type", b"image/gif"),                         // 48
    (b"content-type", b"image/jpeg"),                        // 49
    (b"content-type", b"image/png"),                         // 50
    (b"content-type", b"text/css"),                          // 51
    (b"content-type", b"text/html; charset=utf-8"),          // 52
    (b"content-type", b"text/plain"),                        // 53
    (b"content-type", b"text/plain;charset=utf-8"),          // 54
    (b"range", b"bytes=0-"),                                 // 55
    (b"strict-transport-security", b"max-age=31536000"),     // 56
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains",
    ), // 57
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ), // 58
    (b"vary", b"accept-encoding"),                           // 59
    (b"vary", b"origin"),                                    // 60
    (b"x-content-type-options", b"nosniff"),                 // 61
    (b"x-xss-protection", b"1; mode=block"),                 // 62
    (b":status", b"100"),                                    // 63
    (b":status", b"204"),                                    // 64
    (b":status", b"206"),                                    // 65
    (b":status", b"302"),                                    // 66
    (b":status", b"400"),                                    // 67
    (b":status", b"403"),                                    // 68
    (b":status", b"421"),                                    // 69
    (b":status", b"425"),                                    // 70
    (b":status", b"500"),                                    // 71
    (b"accept-language", b""),                               // 72
    (b"access-control-allow-credentials", b"FALSE"),         // 73
    (b"access-control-allow-credentials", b"TRUE"),          // 74
    (b"access-control-allow-headers", b"*"),                 // 75
    (b"access-control-allow-methods", b"get"),               // 76
    (b"access-control-allow-methods", b"get, post, options"), // 77
    (b"access-control-allow-methods", b"options"),           // 78
    (b"access-control-expose-headers", b"content-length"),   // 79
    (b"access-control-request-headers", b"content-type"),    // 80
    (b"access-control-request-method", b"get"),              // 81
    (b"access-control-request-method", b"post"),             // 82
    (b"alt-svc", b"clear"),                                  // 83
    (b"authorization", b""),                                 // 84
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ), // 85
    (b"early-data", b"1"),                                   // 86
    (b"expect-ct", b""),                                     // 87
    (b"forwarded", b""),                                     // 88
    (b"if-range", b""),                                      // 89
    (b"origin", b""),                                        // 90
    (b"purpose", b"prefetch"),                               // 91
    (b"server", b""),                                        // 92
    (b"timing-allow-origin", b"*"),                          // 93
    (b"upgrade-insecure-requests", b"1"),                    // 94
    (b"user-agent", b""),                                    // 95
    (b"x-forwarded-for", b""),                               // 96
    (b"x-frame-options", b"deny"),                           // 97
    (b"x-frame-options", b"sameorigin"),                     // 98
];

fn encode_prefixed_int(out: &mut Vec<u8>, prefix_mask: u8, prefix_bits: u8, value: u64) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    let mut rem = value - max_prefix;
    while rem >= 0x80 {
        out.push(((rem as u8) & 0x7f) | 0x80);
        rem >>= 7;
    }
    out.push(rem as u8);
}

fn decode_prefixed_int(buf: &[u8], offset: &mut usize, prefix_bits: u8) -> Result<u64, String> {
    let &first = buf
        .get(*offset)
        .ok_or_else(|| "truncated QPACK integer".to_owned())?;
    *offset += 1;
    let max_prefix = (1u64 << prefix_bits) - 1;
    let initial = u64::from(first) & max_prefix;
    if initial < max_prefix {
        return Ok(initial);
    }

    let mut value = initial;
    let mut shift = 0u32;
    for _ in 0..MAX_PREFIX_INT_CONTINUATIONS {
        let &byte = buf
            .get(*offset)
            .ok_or_else(|| "truncated QPACK integer continuation".to_owned())?;
        *offset += 1;
        let payload = u64::from(byte & 0x7f);
        let shifted = payload
            .checked_shl(shift)
            .ok_or_else(|| "QPACK integer overflow".to_owned())?;
        if (shifted >> shift) != payload {
            return Err("QPACK integer overflow".to_owned());
        }
        value = value
            .checked_add(shifted)
            .ok_or_else(|| "QPACK integer overflow".to_owned())?;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err("QPACK integer exceeded continuation limit".to_owned())
}

fn decode_string(
    buf: &[u8],
    offset: &mut usize,
    h_bit: u8,
    len_prefix_bits: u8,
) -> Result<Vec<u8>, String> {
    let &first = buf
        .get(*offset)
        .ok_or_else(|| "truncated QPACK string".to_owned())?;
    let is_huffman = (first & h_bit) != 0;
    let wire_len = decode_prefixed_int(buf, offset, len_prefix_bits)?;
    let wire_len = usize::try_from(wire_len).map_err(|_| "QPACK string too large".to_owned())?;
    let end = offset
        .checked_add(wire_len)
        .ok_or_else(|| "QPACK string length overflow".to_owned())?;
    let raw = buf
        .get(*offset..end)
        .ok_or_else(|| "truncated QPACK string bytes".to_owned())?;
    *offset = end;
    if is_huffman {
        huffman::decode(raw).map_err(str::to_owned)
    } else {
        Ok(raw.to_vec())
    }
}

fn encode_literal_field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    // RFC 9204 §4.5.6: 001 | N=0 | H=0 | NameLen(3+)
    encode_prefixed_int(out, 0x20, 3, name.len() as u64);
    out.extend_from_slice(name);
    // RFC 9204 §4.1.2: H=0 | ValueLen(7+)
    encode_prefixed_int(out, 0x00, 7, value.len() as u64);
    out.extend_from_slice(value);
}

fn static_status_index(status: StatusCode) -> Option<u8> {
    match status.as_u16() {
        100 => Some(63),
        103 => Some(24),
        200 => Some(25),
        204 => Some(64),
        206 => Some(65),
        302 => Some(66),
        304 => Some(26),
        400 => Some(67),
        403 => Some(68),
        404 => Some(27),
        421 => Some(69),
        425 => Some(70),
        500 => Some(71),
        503 => Some(28),
        _ => None,
    }
}

/// Encode response status + headers into an RFC 9204 zero-dynamic-table field section.
pub(crate) fn encode_response_headers(response: &Response<()>) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    // Required Insert Count = 0, Delta Base = 0.
    out.push(0x00);
    out.push(0x00);

    let status = response.status();
    if let Some(idx) = static_status_index(status) {
        // RFC 9204 §4.5.2 Indexed Field Line (Static): 1 | T=1 | Index(6+)
        encode_prefixed_int(&mut out, 0xc0, 6, u64::from(idx));
    } else {
        // RFC 9204 §4.5.4 Literal Field Line with Static Name Ref (index 24 = `:status`).
        encode_prefixed_int(&mut out, 0x50, 4, 24);
        let code = status.as_str().as_bytes();
        encode_prefixed_int(&mut out, 0x00, 7, code.len() as u64);
        out.extend_from_slice(code);
    }

    for (name, value) in response.headers() {
        encode_literal_field(&mut out, name.as_str().as_bytes(), value.as_bytes());
    }
    out
}

/// Encode trailing headers into an RFC 9204 zero-dynamic-table field section.
pub(crate) fn encode_trailers(trailers: &HeaderMap) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.push(0x00);
    out.push(0x00);
    for (name, value) in trailers {
        encode_literal_field(&mut out, name.as_str().as_bytes(), value.as_bytes());
    }
    out
}

type FieldLine = (Vec<u8>, Vec<u8>);

fn decode_field_section(payload: &[u8]) -> Result<Vec<FieldLine>, String> {
    let mut offset = 0usize;
    let ric = decode_prefixed_int(payload, &mut offset, 8)?;
    if ric != 0 {
        return Err(format!(
            "unsupported QPACK dynamic table reference (RIC={ric})"
        ));
    }
    let _delta_base = decode_prefixed_int(payload, &mut offset, 7)?;

    let mut fields = Vec::new();
    while offset < payload.len() {
        let first = payload[offset];
        if (first & 0x80) != 0 {
            if (first & 0x40) == 0 {
                return Err("unsupported QPACK dynamic indexed field line".to_owned());
            }
            let idx = decode_prefixed_int(payload, &mut offset, 6)? as usize;
            let &(name, value) = STATIC_TABLE
                .get(idx)
                .ok_or_else(|| format!("invalid QPACK static index {idx}"))?;
            fields.push((name.to_vec(), value.to_vec()));
        } else if (first & 0x40) != 0 {
            if (first & 0x10) == 0 {
                return Err("unsupported QPACK dynamic name-ref field line".to_owned());
            }
            let idx = decode_prefixed_int(payload, &mut offset, 4)? as usize;
            let &(name, _) = STATIC_TABLE
                .get(idx)
                .ok_or_else(|| format!("invalid QPACK static name index {idx}"))?;
            let value = decode_string(payload, &mut offset, 0x80, 7)?;
            fields.push((name.to_vec(), value));
        } else if (first & 0x20) != 0 {
            let name = decode_string(payload, &mut offset, 0x08, 3)?;
            let value = decode_string(payload, &mut offset, 0x80, 7)?;
            fields.push((name, value));
        } else {
            return Err("unsupported QPACK post-base field line".to_owned());
        }
    }
    Ok(fields)
}

/// Decode a request `HEADERS` field section into an `http::Request<()>`.
pub(crate) fn decode_request_headers(payload: &[u8]) -> Result<Request<()>, String> {
    let fields = decode_field_section(payload)?;
    let mut method: Option<Method> = None;
    let mut scheme: Option<http::uri::Scheme> = None;
    let mut authority: Option<http::uri::Authority> = None;
    let mut path: Option<http::uri::PathAndQuery> = None;
    let mut protocol: Option<hyper::ext::Protocol> = None;
    let mut headers = HeaderMap::new();
    let mut seen_regular = false;

    for (name, value) in fields {
        if name.starts_with(b":") {
            if seen_regular {
                return Err("pseudo-header after regular header".to_owned());
            }
            match name.as_slice() {
                b":method" => {
                    if method.is_some() {
                        return Err("duplicate :method pseudo-header".to_owned());
                    }
                    method = Some(
                        Method::from_bytes(&value).map_err(|e| format!("invalid :method: {e}"))?,
                    );
                }
                b":scheme" => {
                    if scheme.is_some() {
                        return Err("duplicate :scheme pseudo-header".to_owned());
                    }
                    scheme = Some(
                        http::uri::Scheme::try_from(value.as_slice())
                            .map_err(|e| format!("invalid :scheme: {e}"))?,
                    );
                }
                b":authority" => {
                    if authority.is_some() {
                        return Err("duplicate :authority pseudo-header".to_owned());
                    }
                    if !value.is_empty() {
                        authority = Some(
                            http::uri::Authority::try_from(value.as_slice())
                                .map_err(|e| format!("invalid :authority: {e}"))?,
                        );
                    }
                }
                b":path" => {
                    if path.is_some() {
                        return Err("duplicate :path pseudo-header".to_owned());
                    }
                    path = Some(
                        http::uri::PathAndQuery::try_from(value.as_slice())
                            .map_err(|e| format!("invalid :path: {e}"))?,
                    );
                }
                b":protocol" => {
                    if protocol.is_some() {
                        return Err("duplicate :protocol pseudo-header".to_owned());
                    }
                    let token = std::str::from_utf8(&value)
                        .map_err(|e| format!("invalid :protocol UTF-8: {e}"))?;
                    protocol = Some(hyper::ext::Protocol::from(token));
                }
                other => {
                    return Err(format!(
                        "unsupported request pseudo-header {:?}",
                        String::from_utf8_lossy(other)
                    ));
                }
            }
        } else {
            seen_regular = true;
            let header_name =
                HeaderName::from_bytes(&name).map_err(|e| format!("invalid header name: {e}"))?;
            let header_value = HeaderValue::from_bytes(&value)
                .map_err(|e| format!("invalid header value: {e}"))?;
            headers.append(header_name, header_value);
        }
    }

    let method = method.ok_or_else(|| "missing :method pseudo-header".to_owned())?;
    let mut uri_parts = http::uri::Parts::default();
    uri_parts.scheme = scheme;
    uri_parts.authority = authority;
    uri_parts.path_and_query = path;
    let uri = Uri::from_parts(uri_parts).map_err(|e| format!("invalid request URI: {e}"))?;

    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .version(Version::HTTP_3)
        .body(())
        .map_err(|e| format!("failed to build request: {e}"))?;
    *req.headers_mut() = headers;
    if let Some(protocol) = protocol {
        req.extensions_mut().insert(protocol);
    }
    Ok(req)
}

/// Decode a trailing `HEADERS` field section into an `http::HeaderMap`.
pub(crate) fn decode_trailers(payload: &[u8]) -> Result<HeaderMap, String> {
    let fields = decode_field_section(payload)?;
    let mut trailers = HeaderMap::new();
    for (name, value) in fields {
        if name.starts_with(b":") {
            return Err("pseudo-header in trailers".to_owned());
        }
        let header_name =
            HeaderName::from_bytes(&name).map_err(|e| format!("invalid trailer name: {e}"))?;
        let header_value =
            HeaderValue::from_bytes(&value).map_err(|e| format!("invalid trailer value: {e}"))?;
        trailers.append(header_name, header_value);
    }
    Ok(trailers)
}
