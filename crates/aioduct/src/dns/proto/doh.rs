//! Pure Sans-IO RFC 8484 DNS-over-HTTPS response validators and connection
//! retry/eviction classifiers (TLS- and runtime-free).
//!
//! Validates HTTP response status, RFC 9110 §8.3.1 `application/dns-message`
//! `Content-Type` and §5.6.6 parameters, `Content-Encoding`, `Content-Length`,
//! RFC 8484 §5.1 / RFC 9111 §5.1 `Age`, RFC 8484 §6 65,535-byte bounded DNS
//! wire body accumulation, and HTTP/1.1 & HTTP/2 retry/eviction dispositions.

#![forbid(unsafe_code)]

use super::{ConnReuse, H2ConnAction, RetryDisposition, is_retryable_reused_io_kind};
use crate::cache::headers::parse_age_header;
use crate::decompress::parse_content_encodings;
use crate::dns::{DnsError, DnsHttpKind, DnsWireKind};
use crate::error::{AioductError, Http2ErrorScope, HttpProtocolError, PeerOrigin};
use crate::http_field::{is_token, parse_quoted_string_strict};
use crate::message_framing::parse_content_length;

/// RFC 8484 §6 media type for binary DNS wire messages.
pub(crate) const DOH_MEDIA_TYPE: &str = "application/dns-message";

/// RFC 8484 §6 maximum size of a DNS wire message carried in
/// `application/dns-message`.
pub(crate) const MAX_DOH_RESPONSE_BYTES: usize = u16::MAX as usize;

/// Validate that an outbound DoH / DoH3 DNS wire query fits within the
/// RFC 8484 §6 65,535-octet `application/dns-message` limit before opening a
/// connection or stream.
pub(crate) fn validate_doh_query_packet_len(packet: &[u8]) -> Result<(), DnsError> {
    //= references/rfc/rfc8484.txt#section-6
    //# This media type
    //# restricts the maximum size of the DNS message to 65535 bytes.
    if packet.len() > MAX_DOH_RESPONSE_BYTES {
        return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: packet.len(),
            max: MAX_DOH_RESPONSE_BYTES,
        }));
    }
    Ok(())
}

/// Validated DNS-over-HTTPS response payload paired with the parsed HTTP `Age`
/// delta-seconds (RFC 8484 §5.1).
#[derive(Debug)]
pub(crate) struct DohExchangeReply {
    pub(crate) packet: Vec<u8>,
    pub(crate) age_secs: u32,
}

/// Observed liveness state of a pooled HTTP/2 DoH connection when an error is
/// reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum H2ConnState {
    Open,
    Closed,
}

/// Request lifecycle phase when an HTTP/2 or HTTP/3 DoH error occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DohRequestPhase {
    /// No response headers (interim or final) have been received yet.
    BeforeHeaders,
    /// At least one interim or final response header block has been decoded.
    AfterHeaders,
}

/// Combined retry and connection-eviction decision for a pooled HTTP/2 DoH
/// failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct H2ErrorDisposition {
    pub(crate) retry: RetryDisposition,
    pub(crate) conn: H2ConnAction,
}

/// Classify whether a DoH [`DnsError`] (HTTP/1.1 or fallback HTTP/2) allows a
/// transparent one-shot retry on a fresh connection.
pub(crate) fn classify_doh_retry(error: &DnsError, reuse: ConnReuse) -> RetryDisposition {
    let retryable = match error {
        // RFC 9113 §§6.8 & 8.7: remote peer GOAWAY and REFUSED_STREAM guarantee
        // the server did not process the stream, even on a freshly dialed conn.
        DnsError::Http {
            kind: DnsHttpKind::GoAway { .. },
            ..
        } => true,
        DnsError::Http {
            kind: DnsHttpKind::StreamReset { reason: Some(code) },
            ..
        } if *code == u64::from(HttpProtocolError::H2_REFUSED_STREAM) => true,
        DnsError::UnexpectedEof => reuse == ConnReuse::Reused,
        DnsError::Io { kind, .. } => {
            reuse == ConnReuse::Reused && is_retryable_reused_io_kind(*kind)
        }
        DnsError::Http {
            kind: DnsHttpKind::Canceled | DnsHttpKind::TimedOut | DnsHttpKind::Transport,
            ..
        } => reuse == ConnReuse::Reused,
        _ => false,
    };
    if retryable {
        RetryDisposition::Retryable
    } else {
        RetryDisposition::Terminal
    }
}

/// Classify whether a pre-header [`AioductError`] from a pooled or inline
/// HTTP/2 DoH request allows a transparent one-shot retry.
pub(crate) fn classify_h2_pre_header_retry(
    err: &AioductError,
    proven_unprocessed: bool,
    reuse: ConnReuse,
) -> RetryDisposition {
    match err.unwrap_context() {
        AioductError::Tls(_) => RetryDisposition::Terminal,
        AioductError::HttpProtocol(protocol) => match protocol {
            HttpProtocolError::Http2GoAway { origin, .. } => {
                if *origin == PeerOrigin::Remote
                    && (proven_unprocessed || reuse == ConnReuse::Reused)
                {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                }
            }
            HttpProtocolError::Http2Reset {
                origin,
                reason_code,
                ..
            } => {
                // RFC 9113 §8.7: only remote REFUSED_STREAM prior to any
                // response headers (`proven_unprocessed`) guarantees zero
                // server processing; other single-stream resets stay Terminal.
                if *origin == PeerOrigin::Remote
                    && *reason_code == HttpProtocolError::H2_REFUSED_STREAM
                    && proven_unprocessed
                {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                }
            }
            HttpProtocolError::Http2Protocol { .. } => {
                // If a reused connection already failed on an earlier stream
                // before our request was ever opened (`proven_unprocessed`),
                // retrying on a fresh connection is safe.
                if reuse == ConnReuse::Reused && proven_unprocessed {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                }
            }
            HttpProtocolError::HeaderTooLarge { .. }
            | HttpProtocolError::Parse { .. }
            | HttpProtocolError::Protocol { .. } => RetryDisposition::Terminal,
            HttpProtocolError::Io { kind, .. } => {
                if reuse == ConnReuse::Reused
                    && (proven_unprocessed || is_retryable_reused_io_kind(*kind))
                {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                }
            }
            HttpProtocolError::ConnectionClosed { .. }
            | HttpProtocolError::IncompleteMessage { .. }
            | HttpProtocolError::Canceled { .. }
            | HttpProtocolError::Timeout { .. } => {
                if reuse == ConnReuse::Reused {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                }
            }
            _ => RetryDisposition::Terminal,
        },
        AioductError::Io(io_err) => {
            if reuse == ConnReuse::Reused
                && (proven_unprocessed || is_retryable_reused_io_kind(io_err.kind()))
            {
                RetryDisposition::Retryable
            } else {
                RetryDisposition::Terminal
            }
        }
        _ => RetryDisposition::Terminal,
    }
}

/// Classify whether an [`AioductError`] from a pooled HTTP/2 DoH request should
/// evict the shared H2 connection and/or allow a transparent one-shot retry.
pub(crate) fn classify_h2_error(
    err: &AioductError,
    proven_unprocessed: bool,
    conn_state: H2ConnState,
    reuse: ConnReuse,
    phase: DohRequestPhase,
) -> H2ErrorDisposition {
    let conn_action = match conn_state {
        H2ConnState::Closed => H2ConnAction::Evict,
        H2ConnState::Open => H2ConnAction::Keep,
    };
    let retry = match phase {
        DohRequestPhase::BeforeHeaders => {
            classify_h2_pre_header_retry(err, proven_unprocessed, reuse)
        }
        DohRequestPhase::AfterHeaders => RetryDisposition::Terminal,
    };
    let evict = match err.unwrap_context() {
        AioductError::Tls(_) | AioductError::Io(_) => true,
        AioductError::HttpProtocol(protocol) => !matches!(
            protocol,
            HttpProtocolError::Http2Reset { .. }
                | HttpProtocolError::HeaderTooLarge { .. }
                | HttpProtocolError::Http2Protocol {
                    scope: Http2ErrorScope::Stream,
                    ..
                }
        ),
        _ => false,
    };
    H2ErrorDisposition {
        retry,
        conn: if evict {
            H2ConnAction::Evict
        } else {
            conn_action
        },
    }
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
) -> Result<u32, DnsError> {
    //= references/rfc/rfc8484.txt#section-3
    //# A DoH client MUST NOT use a different URI simply because it was
    //# discovered outside of the client's configuration (such as through
    //# HTTP/2 server push) or because a server offers an unsolicited
    //# response that appears to be a valid answer to a DNS query.
    if status != http::StatusCode::OK {
        return Err(DnsError::Http {
            kind: DnsHttpKind::UnexpectedStatus {
                status: status.as_u16(),
            },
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
        return Err(DnsError::Http {
            kind: DnsHttpKind::InvalidContentType,
            message: format!(
                "DoH response missing or unexpected Content-Type (expected `{DOH_MEDIA_TYPE}`)"
            ),
        });
    }

    validate_doh_content_encoding(headers)?;
    validate_doh_content_length(headers)?;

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

pub(crate) fn validate_doh_content_encoding(headers: &http::HeaderMap) -> Result<(), DnsError> {
    // Reuse crate-root RFC 9110 §5.6.1.2 / §8.4 Content-Encoding parser (strict
    // HTTP OWS `SP`/`HTAB`, empty-element ignoring, `"identity"` filtering). Any
    // non-UTF-8 byte produces U+FFFD, which is never empty or `"identity"` and
    // is rejected alongside non-`identity` codings.
    if let Some(coding) = parse_content_encodings(headers).into_iter().next() {
        return Err(DnsError::Http {
            kind: DnsHttpKind::UnsupportedContentEncoding,
            message: format!("DoH response used unsupported Content-Encoding `{coding}`"),
        });
    }
    Ok(())
}

pub(crate) fn validate_doh_content_length(headers: &http::HeaderMap) -> Result<(), DnsError> {
    // Reuse crate-root RFC 9112 §6.3 Content-Length parser (strict HTTP OWS,
    // ASCII digits, u64 overflow rejection, identical-list normalization, and
    // conflict rejection), then enforce RFC 8484 §6 bounds (1..=65535 bytes).
    let expected = parse_content_length(headers, "DoH response").map_err(|err| DnsError::Http {
        kind: DnsHttpKind::InvalidContentLength,
        message: err.to_string(),
    })?;
    if let Some(cl) = expected {
        if cl == 0 {
            return Err(DnsError::Http {
                kind: DnsHttpKind::EmptyResponseBody,
                message: "DoH response declared zero-byte Content-Length".to_owned(),
            });
        }
        if cl > MAX_DOH_RESPONSE_BYTES as u64 {
            return Err(DnsError::Http {
                kind: DnsHttpKind::ResponseTooLarge {
                    max: MAX_DOH_RESPONSE_BYTES,
                },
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
    parse_age_header(headers).map_or(0, |age| u32::try_from(age.as_secs()).unwrap_or(u32::MAX))
}

pub(crate) fn append_bounded_dns_chunk(wire: &mut Vec<u8>, chunk: &[u8]) -> Result<(), DnsError> {
    //= references/rfc/rfc8484.txt#section-6
    //# This media type
    //# restricts the maximum size of the DNS message to 65535 bytes.
    if wire.len().saturating_add(chunk.len()) > MAX_DOH_RESPONSE_BYTES {
        return Err(DnsError::Http {
            kind: DnsHttpKind::ResponseTooLarge {
                max: MAX_DOH_RESPONSE_BYTES,
            },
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
) -> Result<DohExchangeReply, DnsError> {
    if wire.is_empty() {
        return Err(DnsError::Http {
            kind: DnsHttpKind::EmptyResponseBody,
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
    use crate::dns::DnsError;

    pub const DOH_MEDIA_TYPE: &str = super::DOH_MEDIA_TYPE;
    pub const MAX_DOH_RESPONSE_BYTES: usize = super::MAX_DOH_RESPONSE_BYTES;

    fn map_err(err: DnsError) -> (Option<u16>, String) {
        (err.http_status(), err.to_string())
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
        _status: http::StatusCode,
        headers: &http::HeaderMap,
    ) -> Result<(), (Option<u16>, String)> {
        super::validate_doh_content_encoding(headers).map_err(map_err)
    }

    pub fn validate_doh_content_length(
        _status: http::StatusCode,
        headers: &http::HeaderMap,
    ) -> Result<(), (Option<u16>, String)> {
        super::validate_doh_content_length(headers).map_err(map_err)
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

    //= references/rfc/rfc8484.txt#section-6
    //= type=test
    //# This media type
    //# restricts the maximum size of the DNS message to 65535 bytes.
    #[test]
    fn doh_body_accumulation_enforces_rfc8484_65535_byte_limit_and_non_empty() {
        assert!(finalize_doh_reply(Vec::new(), 0).is_err());

        let mut wire = Vec::new();
        append_bounded_dns_chunk(&mut wire, &[0xAB; 128]).unwrap();
        append_bounded_dns_chunk(&mut wire, &[0xCD; MAX_DOH_RESPONSE_BYTES - 128]).unwrap();
        assert_eq!(wire.len(), MAX_DOH_RESPONSE_BYTES);
        assert!(append_bounded_dns_chunk(&mut wire, &[0xEF]).is_err());
        assert_eq!(wire.len(), MAX_DOH_RESPONSE_BYTES);

        let reply = finalize_doh_reply(wire, 42).unwrap();
        assert_eq!(reply.packet.len(), MAX_DOH_RESPONSE_BYTES);
        assert_eq!(reply.age_secs, 42);

        assert!(validate_doh_query_packet_len(&[0u8; MAX_DOH_RESPONSE_BYTES]).is_ok());
        assert_eq!(
            validate_doh_query_packet_len(&vec![0u8; MAX_DOH_RESPONSE_BYTES + 1]),
            Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
                len: MAX_DOH_RESPONSE_BYTES + 1,
                max: MAX_DOH_RESPONSE_BYTES,
            }))
        );
    }

    #[test]
    fn classify_doh_retry_restricts_stream_reset_and_io_kinds() {
        use std::io::ErrorKind;

        use crate::dns::DnsTlsKind;

        // Remote GOAWAY and REFUSED_STREAM retry on both Fresh and Reused (RFC 9113 §§6.8, 8.7).
        for reuse in [ConnReuse::Fresh, ConnReuse::Reused] {
            assert_eq!(
                classify_doh_retry(
                    &DnsError::Http {
                        kind: DnsHttpKind::StreamReset {
                            reason: Some(u64::from(HttpProtocolError::H2_REFUSED_STREAM)),
                        },
                        message: "refused".to_owned(),
                    },
                    reuse,
                ),
                RetryDisposition::Retryable
            );
            assert_eq!(
                classify_doh_retry(
                    &DnsError::Http {
                        kind: DnsHttpKind::GoAway { reason: Some(0) },
                        message: "goaway".to_owned(),
                    },
                    reuse,
                ),
                RetryDisposition::Retryable
            );
        }

        // Non-REFUSED_STREAM resets and Protocol errors stay Terminal.
        for reuse in [ConnReuse::Fresh, ConnReuse::Reused] {
            assert_eq!(
                classify_doh_retry(
                    &DnsError::Http {
                        kind: DnsHttpKind::StreamReset {
                            reason: Some(u64::from(HttpProtocolError::H2_INTERNAL_ERROR)),
                        },
                        message: "internal".to_owned(),
                    },
                    reuse,
                ),
                RetryDisposition::Terminal
            );
            assert_eq!(
                classify_doh_retry(
                    &DnsError::Http {
                        kind: DnsHttpKind::StreamReset { reason: None },
                        message: "unknown".to_owned(),
                    },
                    reuse,
                ),
                RetryDisposition::Terminal
            );
            assert_eq!(
                classify_doh_retry(
                    &DnsError::Http {
                        kind: DnsHttpKind::Protocol,
                        message: "protocol violation".to_owned(),
                    },
                    reuse,
                ),
                RetryDisposition::Terminal
            );
        }

        // Stale-connection EOF / disruption I/O / Canceled / Transport retry only on Reused.
        assert_eq!(
            classify_doh_retry(&DnsError::UnexpectedEof, ConnReuse::Reused),
            RetryDisposition::Retryable
        );
        assert_eq!(
            classify_doh_retry(&DnsError::UnexpectedEof, ConnReuse::Fresh),
            RetryDisposition::Terminal
        );
        assert_eq!(
            classify_doh_retry(
                &DnsError::Io {
                    kind: ErrorKind::ConnectionReset,
                    os_code: None,
                    message: "reset".to_owned(),
                },
                ConnReuse::Reused,
            ),
            RetryDisposition::Retryable
        );
        assert_eq!(
            classify_doh_retry(
                &DnsError::Io {
                    kind: ErrorKind::ConnectionReset,
                    os_code: None,
                    message: "reset".to_owned(),
                },
                ConnReuse::Fresh,
            ),
            RetryDisposition::Terminal
        );
        for non_retryable_kind in [
            ErrorKind::InvalidData,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidInput,
            ErrorKind::TimedOut,
        ] {
            assert_eq!(
                classify_doh_retry(
                    &DnsError::Io {
                        kind: non_retryable_kind,
                        os_code: None,
                        message: "non-retryable".to_owned(),
                    },
                    ConnReuse::Reused,
                ),
                RetryDisposition::Terminal,
                "reused DoH must not retry {non_retryable_kind:?}"
            );
        }
        let http_timeout = DnsError::Http {
            kind: DnsHttpKind::TimedOut,
            message: "keep-alive ping timed out".to_owned(),
        };
        assert_eq!(
            classify_doh_retry(&http_timeout, ConnReuse::Reused),
            RetryDisposition::Retryable
        );
        assert_eq!(
            classify_doh_retry(&http_timeout, ConnReuse::Fresh),
            RetryDisposition::Terminal
        );
        assert_eq!(
            classify_doh_retry(
                &DnsError::Tls {
                    kind: DnsTlsKind::PeerAlert(40),
                    message: "alert".to_owned(),
                },
                ConnReuse::Reused,
            ),
            RetryDisposition::Terminal
        );
    }

    #[test]
    fn classify_h2_error_covers_tls_protocol_io_and_fallback_variants() {
        use std::io;

        // TLS error is always Terminal + Evict.
        let tls = AioductError::Tls(crate::tls::TlsError::Handshake {
            message: "hs".to_owned(),
        });
        let d = classify_h2_error(
            &tls,
            true,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d.retry, RetryDisposition::Terminal);
        assert_eq!(d.conn, H2ConnAction::Evict);

        // HeaderTooLarge and stream-scoped Http2Protocol keep an open connection,
        // while connection-scoped Http2Protocol evicts it.
        let htl = AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
            version: None,
            message: "big".to_owned(),
        });
        let d_htl = classify_h2_error(
            &htl,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_htl.retry, RetryDisposition::Terminal);
        assert_eq!(d_htl.conn, H2ConnAction::Keep);

        let stream_proto = AioductError::HttpProtocol(HttpProtocolError::Http2Protocol {
            scope: Http2ErrorScope::Stream,
            reason_code: HttpProtocolError::H2_PROTOCOL_ERROR,
            message: "stream error".to_owned(),
        });
        let d_stream_proto = classify_h2_error(
            &stream_proto,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_stream_proto.retry, RetryDisposition::Terminal);
        assert_eq!(d_stream_proto.conn, H2ConnAction::Keep);

        let proto = AioductError::HttpProtocol(HttpProtocolError::Http2Protocol {
            scope: Http2ErrorScope::Connection,
            reason_code: HttpProtocolError::H2_PROTOCOL_ERROR,
            message: "p".to_owned(),
        });
        let d_proto = classify_h2_error(
            &proto,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_proto.retry, RetryDisposition::Terminal);
        assert_eq!(d_proto.conn, H2ConnAction::Evict);

        // Unmatched HttpProtocolError (e.g. BodyWriteAborted) -> Terminal + Evict.
        let bwa = AioductError::HttpProtocol(HttpProtocolError::BodyWriteAborted {
            message: "aborted".to_owned(),
        });
        let d_bwa = classify_h2_error(
            &bwa,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_bwa.retry, RetryDisposition::Terminal);
        assert_eq!(d_bwa.conn, H2ConnAction::Evict);

        // AioductError::Io retryable on reused/before-headers vs terminal on fresh or after-headers.
        let io_rst =
            AioductError::from_io_ref(&io::Error::new(io::ErrorKind::ConnectionReset, "rst"));
        let d_retry = classify_h2_error(
            &io_rst,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_retry.retry, RetryDisposition::Retryable);
        assert_eq!(d_retry.conn, H2ConnAction::Evict);

        let d_fresh = classify_h2_error(
            &io_rst,
            false,
            H2ConnState::Open,
            ConnReuse::Fresh,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_fresh.retry, RetryDisposition::Terminal);
        assert_eq!(d_fresh.conn, H2ConnAction::Evict);

        let d_after = classify_h2_error(
            &io_rst,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::AfterHeaders,
        );
        assert_eq!(d_after.retry, RetryDisposition::Terminal);
        assert_eq!(d_after.conn, H2ConnAction::Evict);

        // Non-transport AioductError fallback preserves `conn_state` (`Keep` when
        // Open, `Evict` when Closed).
        let other = AioductError::InvalidUrl("bad".to_owned());
        let d_other = classify_h2_error(
            &other,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_other.retry, RetryDisposition::Terminal);
        assert_eq!(d_other.conn, H2ConnAction::Keep);

        let d_closed = classify_h2_error(
            &other,
            false,
            H2ConnState::Closed,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_closed.retry, RetryDisposition::Terminal);
        assert_eq!(d_closed.conn, H2ConnAction::Evict);
    }
}
