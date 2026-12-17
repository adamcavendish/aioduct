//! Pure RFC 8484 DNS-over-HTTPS response validators (TLS- and runtime-free).
//!
//! Validates HTTP response status, RFC 9110 §8.3.1 `application/dns-message`
//! `Content-Type` and §5.6.6 parameters, `Content-Encoding`, `Content-Length`,
//! RFC 8484 §5.1 / RFC 9111 §5.1 `Age`, and RFC 8484 §6 65,535-byte bounded
//! DNS wire body accumulation.

#![forbid(unsafe_code)]

use crate::dns::machine::exchange::ExchangeTransportError;
use crate::http_field::{is_token, parse_quoted_string_strict};

/// RFC 8484 §6 media type for binary DNS wire messages.
pub(crate) const DOH_MEDIA_TYPE: &str = "application/dns-message";

/// RFC 8484 §6 maximum size of a DNS wire message carried in
/// `application/dns-message`.
pub(crate) const MAX_DOH_RESPONSE_BYTES: usize = u16::MAX as usize;

/// Validated DNS-over-HTTPS response payload paired with the parsed HTTP `Age`
/// delta-seconds (RFC 8484 §5.1).
#[derive(Debug)]
pub(crate) struct DohExchangeReply {
    pub(crate) packet: Vec<u8>,
    pub(crate) age_secs: u32,
}

/// Validate the HTTP response status and headers for an RFC 8484 DoH reply,
/// returning the parsed HTTP `Age` delta-seconds (RFC 8484 §5.1).
///
/// Rejects non-200 status codes (including redirects — DoH never follows 3xx
/// to unconfigured URIs), missing/duplicate/non-`application/dns-message`
/// `Content-Type`, unsupported `Content-Encoding` (anything other than
/// `identity`), malformed/conflicting `Content-Length`, and declared
/// `Content-Length` of `0` or `> 65535`. Ignores `Set-Cookie` headers per
/// RFC 8484 §8.2.
pub(crate) fn validate_doh_response_head(
    status: http::StatusCode,
    headers: &http::HeaderMap,
) -> Result<u32, ExchangeTransportError> {
    //= references/rfc/rfc8484.txt#section-3
    //# A DoH client MUST NOT use a different URI simply because it was
    //# discovered outside of the client's configuration (such as through
    //# HTTP/2 server push) or because a server offers an unsolicited
    //# response that appears to be a valid answer to a DNS query.
    if status != http::StatusCode::OK {
        return Err(ExchangeTransportError::Http {
            status: Some(status.as_u16()),
            message: format!(
                "DoH server returned non-200 HTTP status {}",
                status.as_u16()
            ),
        });
    }

    //= references/rfc/rfc8484.txt#section-5.4
    //# In order to maximize interoperability, DoH clients and DoH servers
    //# MUST support the "application/dns-message" media type.
    if !has_valid_dns_message_content_type(headers) {
        return Err(ExchangeTransportError::Http {
            status: Some(status.as_u16()),
            message: format!(
                "DoH response missing or unexpected Content-Type (expected `{DOH_MEDIA_TYPE}`)"
            ),
        });
    }

    validate_doh_content_encoding(status, headers)?;
    validate_doh_content_length(status, headers)?;

    //= references/rfc/rfc8484.txt#section-8.2
    //# HTTP cookies SHOULD
    //# NOT be accepted by DOH clients unless they are explicitly required by
    //# a use case.
    // Any `Set-Cookie` response headers are intentionally ignored here.

    //= references/rfc/rfc8484.txt#section-5.1
    //# DoH clients MUST account for the Age response header field's value
    //# [RFC7234] when calculating the DNS TTL of a response.
    Ok(parse_http_age_secs(headers))
}

pub(crate) fn validate_doh_content_encoding(
    status: http::StatusCode,
    headers: &http::HeaderMap,
) -> Result<(), ExchangeTransportError> {
    for val in headers.get_all(http::header::CONTENT_ENCODING) {
        let Ok(text) = val.to_str() else {
            return Err(ExchangeTransportError::Http {
                status: Some(status.as_u16()),
                message: "DoH response carried non-UTF-8 Content-Encoding".to_owned(),
            });
        };
        for token in text.split(',') {
            // RFC 9110 §5.6.3: trim HTTP OWS (`SP` / `HTAB`) only, never Unicode whitespace.
            let coding = token.trim_matches([' ', '\t']);
            if coding.is_empty() || coding.eq_ignore_ascii_case("identity") {
                continue;
            }
            return Err(ExchangeTransportError::Http {
                status: Some(status.as_u16()),
                message: format!("DoH response used unsupported Content-Encoding `{coding}`"),
            });
        }
    }
    Ok(())
}

pub(crate) fn validate_doh_content_length(
    status: http::StatusCode,
    headers: &http::HeaderMap,
) -> Result<(), ExchangeTransportError> {
    let mut expected: Option<u64> = None;
    for val in headers.get_all(http::header::CONTENT_LENGTH) {
        let Ok(text) = val.to_str() else {
            return Err(ExchangeTransportError::Http {
                status: Some(status.as_u16()),
                message: "DoH response carried non-UTF-8 Content-Length".to_owned(),
            });
        };
        for member in text.split(',') {
            // RFC 9110 §5.6.3: trim HTTP OWS (`SP` / `HTAB`) only, never Unicode whitespace.
            let trimmed = member.trim_matches([' ', '\t']);
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ExchangeTransportError::Http {
                    status: Some(status.as_u16()),
                    message: format!("DoH response carried malformed Content-Length `{text}`"),
                });
            }
            // Digit-only u64 overflow strictly exceeds MAX_DOH_RESPONSE_BYTES.
            let parsed = trimmed.parse::<u64>().unwrap_or(u64::MAX);
            if let Some(prev) = expected
                && prev != parsed
            {
                return Err(ExchangeTransportError::Http {
                    status: Some(status.as_u16()),
                    message: "DoH response carried conflicting Content-Length values".to_owned(),
                });
            }
            expected = Some(parsed);
        }
    }
    if let Some(cl) = expected {
        if cl == 0 {
            return Err(ExchangeTransportError::Http {
                status: Some(status.as_u16()),
                message: "DoH response declared zero-byte Content-Length".to_owned(),
            });
        }
        if cl > MAX_DOH_RESPONSE_BYTES as u64 {
            return Err(ExchangeTransportError::Http {
                status: Some(status.as_u16()),
                message: format!(
                    "DoH response Content-Length ({cl}) exceeds {MAX_DOH_RESPONSE_BYTES}-byte DNS message limit"
                ),
            });
        }
    }
    Ok(())
}

fn has_valid_dns_message_content_type(headers: &http::HeaderMap) -> bool {
    let mut values = headers.get_all(http::header::CONTENT_TYPE).iter();
    let Some(first) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(text) = first.to_str() else {
        return false;
    };
    is_dns_message_content_type(text)
}

/// Returns `true` if `header_value` has media type essence
/// `application/dns-message` (case-insensitive) and strictly valid RFC 9110
/// §8.3.1 / §5.6.6 `;`-delimited parameters (rejecting proxy-folded multi-value
/// headers with unquoted commas, whitespace around `/` or `=`, or malformed
/// parameters).
pub(crate) fn is_dns_message_content_type(header_value: &str) -> bool {
    let trimmed = header_value.trim_matches([' ', '\t']);
    let (essence_raw, mut rest) = match trimmed.find(';') {
        Some(idx) => (&trimmed[..idx], &trimmed[idx..]),
        None => (trimmed, ""),
    };
    let essence = essence_raw.trim_end_matches([' ', '\t']);
    //= references/rfc/rfc9110.txt#section-8.3.1
    //# The type and subtype tokens are case-insensitive.
    if !essence.eq_ignore_ascii_case(DOH_MEDIA_TYPE) {
        return false;
    }

    //= references/rfc/rfc9110.txt#section-8.3.1
    //# The type/subtype MAY be followed by semicolon-delimited parameters
    //# (Section 5.6.6) in the form of name/value pairs.
    while !rest.is_empty() {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return true;
        }
        let Some(after_semi) = rest.strip_prefix(';') else {
            return false;
        };
        rest = after_semi.trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with(';') {
            // RFC 9110 §5.6.6 allows empty parameters: `*( OWS ";" OWS [ parameter ] )`.
            continue;
        }

        //= references/rfc/rfc9110.txt#section-5.6.6
        //# |  *Note:* Parameters do not allow whitespace (not even "bad"
        //# |  whitespace) around the "=" character.
        let Some((name, after_eq)) = rest.split_once('=') else {
            return false;
        };
        if !is_token(name) || after_eq.is_empty() {
            return false;
        }

        if after_eq.starts_with('"') {
            //= references/rfc/rfc9110.txt#section-5.6.4
            //# Recipients
            //# that process the value of a quoted-string MUST handle a quoted-pair
            //# as if it were replaced by the octet following the backslash.
            let Some((_, remaining)) = parse_quoted_string_strict(after_eq) else {
                return false;
            };
            rest = remaining;
        } else {
            let val_len = after_eq.find([';', ' ', '\t']).unwrap_or(after_eq.len());
            let token_val = &after_eq[..val_len];
            if !is_token(token_val) {
                return false;
            }
            rest = &after_eq[val_len..];
        }
    }
    true
}

/// Parse the HTTP `Age` response header (RFC 9111 §5.1 / RFC 8484 §5.1) as
/// delta-seconds, clamping large numeric values at `u32::MAX`.
///
/// Per RFC 9111 §5.1, if a response carries a list-based or repeated `Age`
/// field value (for example proxy-folded `Age: 40, 10`), the first member is
/// used and subsequent members are discarded; if that member is not a valid
/// non-negative integer, the field is ignored (`0`).
pub(crate) fn parse_http_age_secs(headers: &http::HeaderMap) -> u32 {
    let Some(first_header) = headers.get(http::header::AGE) else {
        return 0;
    };
    let Ok(text) = first_header.to_str() else {
        return 0;
    };
    let Some(first_member) = text.split(',').next() else {
        return 0;
    };
    // RFC 9110 §5.6.3: trim HTTP OWS (`SP` / `HTAB`) only, never Unicode whitespace.
    let trimmed = first_member.trim_matches([' ', '\t']);
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    let parsed = trimmed.parse::<u64>().unwrap_or(u64::MAX);
    u32::try_from(parsed).unwrap_or(u32::MAX)
}

pub(crate) fn append_bounded_dns_chunk(
    wire: &mut Vec<u8>,
    chunk: &[u8],
) -> Result<(), ExchangeTransportError> {
    //= references/rfc/rfc8484.txt#section-6
    //# This media type
    //# restricts the maximum size of the DNS message to 65535 bytes.
    if wire.len().saturating_add(chunk.len()) > MAX_DOH_RESPONSE_BYTES {
        return Err(ExchangeTransportError::Http {
            status: Some(http::StatusCode::OK.as_u16()),
            message: format!(
                "DoH response body exceeds {MAX_DOH_RESPONSE_BYTES}-byte DNS message limit (RFC 8484 §6)"
            ),
        });
    }
    wire.extend_from_slice(chunk);
    Ok(())
}

pub(crate) fn finalize_doh_reply(
    wire: Vec<u8>,
    age_secs: u32,
) -> Result<DohExchangeReply, ExchangeTransportError> {
    if wire.is_empty() {
        return Err(ExchangeTransportError::Http {
            status: Some(http::StatusCode::OK.as_u16()),
            message: "DoH server returned empty response body".to_owned(),
        });
    }
    Ok(DohExchangeReply {
        packet: wire,
        age_secs,
    })
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use crate::dns::machine::exchange::ExchangeTransportError;

    pub const DOH_MEDIA_TYPE: &str = super::DOH_MEDIA_TYPE;
    pub const MAX_DOH_RESPONSE_BYTES: usize = super::MAX_DOH_RESPONSE_BYTES;

    fn map_err(err: ExchangeTransportError) -> (Option<u16>, String) {
        match err {
            ExchangeTransportError::Http { status, message } => (status, message),
            other => (None, other.to_string()),
        }
    }

    pub fn is_dns_message_content_type(header_value: &str) -> bool {
        super::is_dns_message_content_type(header_value)
    }

    pub fn validate_doh_response_head(
        status: http::StatusCode,
        headers: &http::HeaderMap,
    ) -> Result<u32, (Option<u16>, String)> {
        super::validate_doh_response_head(status, headers).map_err(map_err)
    }

    pub fn validate_doh_content_encoding(
        status: http::StatusCode,
        headers: &http::HeaderMap,
    ) -> Result<(), (Option<u16>, String)> {
        super::validate_doh_content_encoding(status, headers).map_err(map_err)
    }

    pub fn validate_doh_content_length(
        status: http::StatusCode,
        headers: &http::HeaderMap,
    ) -> Result<(), (Option<u16>, String)> {
        super::validate_doh_content_length(status, headers).map_err(map_err)
    }

    pub fn parse_http_age_secs(headers: &http::HeaderMap) -> u32 {
        super::parse_http_age_secs(headers)
    }

    pub fn append_bounded_dns_chunk(
        wire: &mut Vec<u8>,
        chunk: &[u8],
    ) -> Result<(), (Option<u16>, String)> {
        super::append_bounded_dns_chunk(wire, chunk).map_err(map_err)
    }

    pub fn finalize_doh_reply(
        wire: Vec<u8>,
        age_secs: u32,
    ) -> Result<(Vec<u8>, u32), (Option<u16>, String)> {
        super::finalize_doh_reply(wire, age_secs)
            .map(|reply| (reply.packet, reply.age_secs))
            .map_err(map_err)
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue, StatusCode};

    use super::*;

    #[test]
    fn rejects_unicode_non_ows_whitespace_in_content_encoding_length_and_age() {
        // UTF-8 NBSP (U+00A0 = 0xC2 0xA0) is accepted by `http::HeaderValue` as obs-text
        // and stripped by Rust's `str::trim()`, but is NOT HTTP OWS (SP / HTAB).
        let nbsp_identity = HeaderValue::from_bytes("\u{00A0}identity".as_bytes()).unwrap();
        let mut ce_headers = HeaderMap::new();
        ce_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        ce_headers.insert(http::header::CONTENT_ENCODING, nbsp_identity);
        assert!(
            validate_doh_response_head(StatusCode::OK, &ce_headers).is_err(),
            "non-OWS Unicode whitespace in Content-Encoding must be rejected"
        );

        let nbsp_cl = HeaderValue::from_bytes("\u{00A0}48".as_bytes()).unwrap();
        let mut cl_headers = HeaderMap::new();
        cl_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        );
        cl_headers.insert(http::header::CONTENT_LENGTH, nbsp_cl);
        assert!(
            validate_doh_response_head(StatusCode::OK, &cl_headers).is_err(),
            "non-OWS Unicode whitespace in Content-Length must be rejected"
        );

        let nbsp_age = HeaderValue::from_bytes("\u{00A0}120".as_bytes()).unwrap();
        let mut age_headers = HeaderMap::new();
        age_headers.insert(http::header::AGE, nbsp_age);
        assert_eq!(
            parse_http_age_secs(&age_headers),
            0,
            "non-OWS Unicode whitespace in Age must be treated as invalid (0)"
        );
    }

    //= references/rfc/rfc9110.txt#section-8.3.1
    //= type=test
    //# The type and subtype tokens are case-insensitive.
    //= references/rfc/rfc9110.txt#section-8.3.1
    //= type=test
    //# The type/subtype MAY be followed by semicolon-delimited parameters
    //# (Section 5.6.6) in the form of name/value pairs.
    //= references/rfc/rfc9110.txt#section-5.6.6
    //= type=test
    //# |  *Note:* Parameters do not allow whitespace (not even "bad"
    //# |  whitespace) around the "=" character.
    #[test]
    fn doh_content_type_enforces_rfc9110_media_type_and_parameter_rules() {
        for valid in [
            "application/dns-message",
            "APPLICATION/DNS-MESSAGE",
            " \tApplication/DNS-Message\t ; \tparam=\"a;b,c\" ; ; empty=\"\";",
            "application/dns-message; a=\"escaped\\\"q\\\\b\"",
        ] {
            assert!(
                is_dns_message_content_type(valid),
                "expected valid DoH media type `{valid}`"
            );
        }

        for invalid in [
            "application / dns-message",
            "application/ dns-message",
            "application /dns-message",
            "\u{00A0}application/dns-message",
            "application/dns-message; param = value",
            "application/dns-message; param= value",
            "application/dns-message; param =value",
            "application/dns-message; param=\"ok\"trailing",
            "application/dns-message; a=\"bad\x7f\"",
            "application/dns-message; a=\"bad\\\x00\"",
        ] {
            assert!(
                !is_dns_message_content_type(invalid),
                "expected invalid DoH media type `{invalid}`"
            );
        }
    }
}
