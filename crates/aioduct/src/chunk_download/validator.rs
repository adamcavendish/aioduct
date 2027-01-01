#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::str;

use http::header::{DATE, ETAG, HeaderName, LAST_MODIFIED};
use http::{HeaderMap, HeaderValue};

use crate::core::time::UnixTime;
use crate::error::{AioductError, ChunkDownloadError, ValidatorHeader, ValidatorMismatchKind};
use crate::http_date::parse_strict_http_date_at;

// Without evidence of a shared clock, use the conservative skew allowance
// discussed in RFC 9110 Appendix B.4. Section 8.8.2.2 leaves the margin to
// the client and requires more than the one-second minimum alone.
const LAST_MODIFIED_SKEW_MARGIN_SECS: i64 = 60;

/// Strong-validator policy governing parallel range assembly and `If-Range`
/// preconditions (RFC 9110 §§8.8.1, 13.1.5, 15.3.7.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Validator {
    /// Require a strong validator before combining multiple partial responses
    /// (default, RFC 9110 §15.3.7.3).
    ///
    /// Prefers a strong `ETag` (RFC 9110 §8.8.3). Only when no `ETag` header is
    /// present at all, accepts `Last-Modified` if the probe also includes a
    /// `Date` header at least 60 seconds after `Last-Modified`. This is
    /// aioduct's conservative clock-skew margin (RFC 9110 §8.8.2.2 and
    /// Appendix B.4). If a weak (`W/"..."`) or malformed `ETag` is
    /// present, `Last-Modified` is not used. When no qualifying strong
    /// validator is available, the download falls back to a single `GET`.
    #[default]
    Strong,
    /// Require a strong `ETag` only (RFC 9110 §§8.8.3, 13.1.5).
    ///
    /// Never uses `Last-Modified`. Falls back to a single `GET` when the probe
    /// does not provide a strong `ETag`.
    StrongEtag,
    /// Disable validator checks and `If-Range` preconditions.
    ///
    /// Opt-in escape hatch for trusted or immutable origins that omit strong
    /// validators. Combining partial responses without a strong validator
    /// cannot detect mid-download representation changes (RFC 9110 §15.3.7.3).
    None,
}

/// Selected validator extracted from the initial probe response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedValidator {
    /// Strong `ETag` (RFC 9110 §8.8.3), sent in `If-Range` and required to
    /// match byte-for-byte on every `206` part (RFC 9110 §§8.8.3.2, 15.3.7).
    StrongEtag(HeaderValue),
    /// Strong `Last-Modified` validator (RFC 9110 §§5.6.7, 8.8.2.2, 13.1.5):
    /// always formatted as `IMF-fixdate` when generated in `If-Range`, and
    /// checked whenever `Last-Modified` is echoed on a `206` part.
    StrongLastModified(HeaderValue),
    /// Unvalidated assembly (`Validator::None`): no `If-Range` header is sent
    /// and per-part validators are not enforced.
    Unvalidated,
}

#[derive(Debug, PartialEq, Eq)]
enum EtagPresence {
    Absent,
    Multiple,
    Strong(HeaderValue),
    UnusableUtf8(String),
    UnusableNonUtf8(String),
}

/// Trim leading and trailing HTTP optional whitespace (`SP` / `HTAB`).
pub fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |idx| idx + 1);
    &bytes[start..end]
}

//= references/rfc/rfc9110.txt#section-8.8.3
//#   ETag       = entity-tag
//#
//#   entity-tag = [ weak ] opaque-tag
//#   weak       = %s"W/"
//#   opaque-tag = DQUOTE *etagc DQUOTE
//#   etagc      = %x21 / %x23-7E / obs-text
//#              ; VCHAR except double quotes, plus obs-text
fn is_valid_etagc(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80
}

fn escape_non_utf8_header_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            b'\\' => out.push_str(r"\\"),
            0x20..=0x7E => out.push(byte as char),
            _ => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
    out
}

fn format_strong_validator_bytes(bytes: &[u8]) -> String {
    match str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => format!("{} (non-UTF-8)", escape_non_utf8_header_bytes(bytes)),
    }
}

/// Inspect `ETag` headers per RFC 9110 §§5.3 and 8.8.3.
///
/// A strong entity-tag has the exact syntax `DQUOTE *etagc DQUOTE` (no `W/`
/// weakness indicator) and appears at most once in the header section.
fn parse_etag_presence(headers: &HeaderMap) -> EtagPresence {
    let mut values = headers.get_all(ETAG).iter();
    let Some(first) = values.next() else {
        return EtagPresence::Absent;
    };
    if values.next().is_some() {
        return EtagPresence::Multiple;
    }

    let trimmed = trim_ows(first.as_bytes());
    if trimmed.len() >= 2
        && trimmed[0] == b'"'
        && trimmed[trimmed.len() - 1] == b'"'
        && trimmed[1..trimmed.len() - 1]
            .iter()
            .all(|&b| is_valid_etagc(b))
        && let Ok(val) = HeaderValue::from_bytes(trimmed)
    {
        return EtagPresence::Strong(val);
    }

    match str::from_utf8(trimmed) {
        Ok(text) => EtagPresence::UnusableUtf8(text.to_owned()),
        Err(_) => EtagPresence::UnusableNonUtf8(escape_non_utf8_header_bytes(trimmed)),
    }
}

fn single_trimmed_header(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = value.to_str().ok()?;
    let trimmed = raw.trim_matches([' ', '\t']);
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Extract a strong `Last-Modified` validator per RFC 9110 §§5.6.7, 8.8.2.2,
/// and 13.1.5.
///
/// Requires a single syntactically valid HTTP-date `Last-Modified` header and a
/// single syntactically valid HTTP-date `Date` header such that
/// `Date - Last-Modified >= 60s`. Always formats the outgoing `If-Range` header
/// in canonical `IMF-fixdate` form (RFC 9110 §5.6.7).
//= references/rfc/rfc9110.txt#section-8.8.2.2
//# A Last-Modified time, when used as a validator in a request, is
//# implicitly weak unless it is possible to deduce that it is strong,
//# using the following rules:
//
//= references/rfc/rfc9110.txt#section-8.8.2.2
//# *  The validator is about to be used by a client in an
//#    If-Modified-Since, If-Unmodified-Since, or If-Range header field,
//#    because the client has a cache entry for the associated
//#    representation, and
//#
//# *  That cache entry includes a Date value which is at least one
//#    second after the Last-Modified value and the client has reason to
//#    believe that they were generated by the same clock or that there
//#    is enough difference between the Last-Modified and Date values to
//#    make clock synchronization issues unlikely;
//
//= references/rfc/rfc9110.txt#section-13.1.5
//# A valid entity-tag can be distinguished from a valid HTTP-date by
//# examining the first three characters for a DQUOTE.
fn extract_strong_last_modified(headers: &HeaderMap, now: UnixTime) -> Option<HeaderValue> {
    let raw_lm = single_trimmed_header(headers, LAST_MODIFIED)?;
    let raw_date = single_trimmed_header(headers, DATE)?;

    let now_secs = now.seconds();
    let lm = parse_strict_http_date_at(raw_lm, now_secs)?;
    let date = parse_strict_http_date_at(raw_date, now_secs)?;

    if date.unix_secs.checked_sub(lm.unix_secs)? < LAST_MODIFIED_SKEW_MARGIN_SECS {
        return None;
    }

    lm.format_imf_fixdate()
}

/// Select the validator for subsequent ranged requests from probe headers
/// according to `policy` (RFC 9110 §§8.8.2.2, 8.8.3, 13.1.5, 15.3.7.3).
///
/// Returns `None` when the policy requires a strong validator and the probe
/// response does not provide a qualifying one (caller must fall back to a
/// single `GET` instead of combining unvalidated parts).
//= references/rfc/rfc9110.txt#section-8.8.1
//# Strong validators are usable for all conditional requests, including
//# cache validation, partial content ranges, and "lost update"
//# avoidance.  Weak validators are only usable when the client does not
//# require exact equality with previously obtained representation data,
//# such as when validating a cache entry or limiting a web traversal to
//# recent changes.
//
//= references/rfc/rfc9110.txt#section-13.1.5
//# A client MUST NOT generate an If-Range header field containing an
//# entity tag that is marked as weak.
//
//= references/rfc/rfc9110.txt#section-13.1.5
//# A client MUST NOT generate an If-
//# Range header field containing an HTTP-date unless the client has no
//# entity tag for the corresponding representation and the date is a
//# strong validator in the sense defined by Section 8.8.2.2.
//
//= references/rfc/rfc9110.txt#section-15.3.7.3
//# These
//# ranges can only be safely combined if they all have in common the
//# same strong validator (Section 8.8.1).
//#
//# A client that has received multiple partial responses to GET requests
//# on a target resource MAY combine those responses into a larger
//# continuous range if they share the same strong validator.
pub fn extract_validator(
    headers: &HeaderMap,
    policy: Validator,
    now: UnixTime,
) -> Option<SelectedValidator> {
    match policy {
        Validator::None => Some(SelectedValidator::Unvalidated),
        Validator::StrongEtag => match parse_etag_presence(headers) {
            EtagPresence::Strong(etag) => Some(SelectedValidator::StrongEtag(etag)),
            EtagPresence::Absent
            | EtagPresence::Multiple
            | EtagPresence::UnusableUtf8(_)
            | EtagPresence::UnusableNonUtf8(_) => None,
        },
        Validator::Strong => match parse_etag_presence(headers) {
            EtagPresence::Strong(etag) => Some(SelectedValidator::StrongEtag(etag)),
            // RFC 9110 §13.1.5: MUST NOT use an HTTP-date when an ETag (even
            // weak) is present for the representation.
            EtagPresence::Multiple
            | EtagPresence::UnusableUtf8(_)
            | EtagPresence::UnusableNonUtf8(_) => None,
            EtagPresence::Absent => extract_strong_last_modified(headers, now)
                .map(SelectedValidator::StrongLastModified),
        },
    }
}

impl SelectedValidator {
    /// Whether subsequent ranged `GET` requests carry an `If-Range` header.
    pub fn sends_if_range(&self) -> bool {
        !matches!(self, Self::Unvalidated)
    }

    /// Return the `If-Range` header value to send on subsequent ranged `GET`
    /// requests, or `None` when unvalidated.
    pub fn if_range_header(&self) -> Option<HeaderValue> {
        match self {
            Self::StrongEtag(val) | Self::StrongLastModified(val) => Some(val.clone()),
            Self::Unvalidated => None,
        }
    }

    /// Verify that a `206 Partial Content` part response still matches the
    /// selected strong validator (RFC 9110 §§8.8.3.2, 13.1.5, 15.3.7, 15.3.7.3).
    //= references/rfc/rfc9110.txt#section-8.8.3.2
    //# "Strong comparison":  two entity tags are equivalent if both are not
    //#    weak and their opaque-tags match character-by-character.
    //
    //= references/rfc/rfc9110.txt#section-13.1.5
    //# Note that the If-Range comparison is by exact match, including when
    //# the validator is an HTTP-date, and so it differs from the "earlier
    //# than or equal to" comparison used when evaluating an
    //# If-Unmodified-Since conditional.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7
    //# A sender that generates a 206 response to a request with an If-Range
    //# header field SHOULD NOT generate other representation header fields
    //# beyond those required because the client already has a prior response
    //# containing those header fields.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7.3
    //# These
    //# ranges can only be safely combined if they all have in common the
    //# same strong validator (Section 8.8.1).
    //#
    //# A client that has received multiple partial responses to GET requests
    //# on a target resource MAY combine those responses into a larger
    //# continuous range if they share the same strong validator.
    pub fn validate_part_headers(
        &self,
        headers: &HeaderMap,
        now: UnixTime,
    ) -> Result<(), AioductError> {
        match self {
            Self::Unvalidated => Ok(()),
            Self::StrongEtag(expected) => match parse_etag_presence(headers) {
                EtagPresence::Strong(actual) if actual.as_bytes() == expected.as_bytes() => Ok(()),
                EtagPresence::Strong(actual) => Err(AioductError::ChunkDownload(
                    ChunkDownloadError::ValidatorMismatch {
                        header: ValidatorHeader::Etag,
                        kind: ValidatorMismatchKind::ValueMismatch,
                        expected: format_strong_validator_bytes(expected.as_bytes()),
                        actual: Some(format_strong_validator_bytes(actual.as_bytes())),
                    },
                )),
                EtagPresence::Multiple => Err(AioductError::ChunkDownload(
                    ChunkDownloadError::ValidatorMismatch {
                        header: ValidatorHeader::Etag,
                        kind: ValidatorMismatchKind::MultipleHeaders,
                        expected: format_strong_validator_bytes(expected.as_bytes()),
                        actual: None,
                    },
                )),
                EtagPresence::UnusableUtf8(actual) => Err(AioductError::ChunkDownload(
                    ChunkDownloadError::ValidatorMismatch {
                        header: ValidatorHeader::Etag,
                        kind: ValidatorMismatchKind::Unusable,
                        expected: format_strong_validator_bytes(expected.as_bytes()),
                        actual: Some(actual),
                    },
                )),
                EtagPresence::UnusableNonUtf8(actual) => Err(AioductError::ChunkDownload(
                    ChunkDownloadError::ValidatorMismatch {
                        header: ValidatorHeader::Etag,
                        kind: ValidatorMismatchKind::NonUtf8,
                        expected: format_strong_validator_bytes(expected.as_bytes()),
                        actual: Some(actual),
                    },
                )),
                EtagPresence::Absent => Err(AioductError::ChunkDownload(
                    ChunkDownloadError::ValidatorMismatch {
                        header: ValidatorHeader::Etag,
                        kind: ValidatorMismatchKind::Missing,
                        expected: format_strong_validator_bytes(expected.as_bytes()),
                        actual: None,
                    },
                )),
            },
            Self::StrongLastModified(expected) => {
                // RFC 9110 §§13.1.5, 15.3.7.3: StrongLastModified is only valid
                // when the representation has no ETag. An unexpected ETag on a
                // 206 part indicates a changed or differently validated
                // representation that cannot safely be combined under a
                // Last-Modified-only precondition.
                match parse_etag_presence(headers) {
                    EtagPresence::Absent => {}
                    EtagPresence::Strong(actual) => {
                        return Err(AioductError::ChunkDownload(
                            ChunkDownloadError::ValidatorMismatch {
                                header: ValidatorHeader::Etag,
                                kind: ValidatorMismatchKind::UnexpectedEtag,
                                expected: format_strong_validator_bytes(expected.as_bytes()),
                                actual: Some(format_strong_validator_bytes(actual.as_bytes())),
                            },
                        ));
                    }
                    EtagPresence::Multiple => {
                        return Err(AioductError::ChunkDownload(
                            ChunkDownloadError::ValidatorMismatch {
                                header: ValidatorHeader::Etag,
                                kind: ValidatorMismatchKind::MultipleHeaders,
                                expected: format_strong_validator_bytes(expected.as_bytes()),
                                actual: None,
                            },
                        ));
                    }
                    EtagPresence::UnusableUtf8(actual) => {
                        return Err(AioductError::ChunkDownload(
                            ChunkDownloadError::ValidatorMismatch {
                                header: ValidatorHeader::Etag,
                                kind: ValidatorMismatchKind::Unusable,
                                expected: format_strong_validator_bytes(expected.as_bytes()),
                                actual: Some(actual),
                            },
                        ));
                    }
                    EtagPresence::UnusableNonUtf8(actual) => {
                        return Err(AioductError::ChunkDownload(
                            ChunkDownloadError::ValidatorMismatch {
                                header: ValidatorHeader::Etag,
                                kind: ValidatorMismatchKind::NonUtf8,
                                expected: format_strong_validator_bytes(expected.as_bytes()),
                                actual: Some(actual),
                            },
                        ));
                    }
                }

                // Per RFC 9110 §15.3.7, a server generating a 206 in response
                // to If-Range SHOULD NOT repeat representation headers beyond
                // Date/Cache-Control/ETag/Expires/Content-Location/Vary, so an
                // omitted Last-Modified is legal. When present, it must match
                // the selected validator timestamp exactly (RFC 9110 §§5.6.7,
                // 13.1.5).
                let mut values = headers.get_all(LAST_MODIFIED).iter();
                let Some(first) = values.next() else {
                    return Ok(());
                };
                if values.next().is_some() {
                    return Err(AioductError::ChunkDownload(
                        ChunkDownloadError::ValidatorMismatch {
                            header: ValidatorHeader::LastModified,
                            kind: ValidatorMismatchKind::MultipleHeaders,
                            expected: format_strong_validator_bytes(expected.as_bytes()),
                            actual: None,
                        },
                    ));
                }
                let trimmed = trim_ows(first.as_bytes());
                if trimmed == expected.as_bytes() {
                    return Ok(());
                }
                let now_secs = now.seconds();
                match str::from_utf8(trimmed) {
                    Ok(raw) => match parse_strict_http_date_at(raw, now_secs) {
                        Some(parsed) if parsed.format_imf_fixdate().as_ref() == Some(expected) => {
                            Ok(())
                        }
                        Some(_) => Err(AioductError::ChunkDownload(
                            ChunkDownloadError::ValidatorMismatch {
                                header: ValidatorHeader::LastModified,
                                kind: ValidatorMismatchKind::ValueMismatch,
                                expected: format_strong_validator_bytes(expected.as_bytes()),
                                actual: Some(raw.to_owned()),
                            },
                        )),
                        None => Err(AioductError::ChunkDownload(
                            ChunkDownloadError::ValidatorMismatch {
                                header: ValidatorHeader::LastModified,
                                kind: ValidatorMismatchKind::Unusable,
                                expected: format_strong_validator_bytes(expected.as_bytes()),
                                actual: Some(raw.to_owned()),
                            },
                        )),
                    },
                    Err(_) => Err(AioductError::ChunkDownload(
                        ChunkDownloadError::ValidatorMismatch {
                            header: ValidatorHeader::LastModified,
                            kind: ValidatorMismatchKind::NonUtf8,
                            expected: format_strong_validator_bytes(expected.as_bytes()),
                            actual: Some(escape_non_utf8_header_bytes(trimmed)),
                        },
                    )),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_date::assemble_http_date;

    const TEST_NOW: UnixTime = UnixTime::from_secs(1_796_947_200);

    fn extract_validator(headers: &HeaderMap, policy: Validator) -> Option<SelectedValidator> {
        super::extract_validator(headers, policy, TEST_NOW)
    }

    //= references/rfc/rfc9110.txt#section-8.8.3
    //= type=test
    //#   ETag       = entity-tag
    //#
    //#   entity-tag = [ weak ] opaque-tag
    //#   weak       = %s"W/"
    //#   opaque-tag = DQUOTE *etagc DQUOTE
    //#   etagc      = %x21 / %x23-7E / obs-text
    //#              ; VCHAR except double quotes, plus obs-text
    #[test]
    fn strong_etag_parsed_and_trimmed() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static(" \t\"v1-abc\"\t "));
        assert_eq!(
            extract_validator(&headers, Validator::Strong),
            Some(SelectedValidator::StrongEtag(HeaderValue::from_static(
                "\"v1-abc\""
            )))
        );
        assert_eq!(
            extract_validator(&headers, Validator::StrongEtag),
            Some(SelectedValidator::StrongEtag(HeaderValue::from_static(
                "\"v1-abc\""
            )))
        );
    }

    #[test]
    fn empty_strong_etag_is_valid_per_rfc9110() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("\"\""));
        assert_eq!(
            extract_validator(&headers, Validator::StrongEtag),
            Some(SelectedValidator::StrongEtag(HeaderValue::from_static(
                "\"\""
            )))
        );
    }

    //= references/rfc/rfc9110.txt#section-8.8.1
    //= type=test
    //# Strong validators are usable for all conditional requests, including
    //# cache validation, partial content ranges, and "lost update"
    //# avoidance.  Weak validators are only usable when the client does not
    //# require exact equality with previously obtained representation data,
    //# such as when validating a cache entry or limiting a web traversal to
    //# recent changes.
    //
    //= references/rfc/rfc9110.txt#section-13.1.5
    //= type=test
    //# A client MUST NOT generate an If-Range header field containing an
    //# entity tag that is marked as weak.
    //
    //= references/rfc/rfc9110.txt#section-13.1.5
    //= type=test
    //# A client MUST NOT generate an If-
    //# Range header field containing an HTTP-date unless the client has no
    //# entity tag for the corresponding representation and the date is a
    //# strong validator in the sense defined by Section 8.8.2.2.
    #[test]
    fn weak_etag_blocks_last_modified_fallback() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("W/\"v1\""));
        headers.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        headers.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:29:05 GMT"),
        );

        assert_eq!(extract_validator(&headers, Validator::Strong), None);
        assert_eq!(extract_validator(&headers, Validator::StrongEtag), None);
        assert_eq!(
            extract_validator(&headers, Validator::None),
            Some(SelectedValidator::Unvalidated)
        );
    }

    #[test]
    fn malformed_or_duplicate_etag_rejected_and_blocks_last_modified() {
        for bad in ["unquoted", "w/\"lower\"", "\"has space\"", "\"bad\"quote\""] {
            let mut headers = HeaderMap::new();
            headers.insert(ETAG, HeaderValue::from_static(bad));
            headers.insert(
                LAST_MODIFIED,
                HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
            );
            headers.insert(
                DATE,
                HeaderValue::from_static("Wed, 21 Oct 2015 07:29:05 GMT"),
            );
            assert_eq!(
                extract_validator(&headers, Validator::Strong),
                None,
                "bad ETag `{bad}` must not qualify"
            );
        }

        let mut dup = HeaderMap::new();
        dup.append(ETAG, HeaderValue::from_static("\"a\""));
        dup.append(ETAG, HeaderValue::from_static("\"a\""));
        dup.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        dup.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:29:05 GMT"),
        );
        assert_eq!(extract_validator(&dup, Validator::Strong), None);
    }

    //= references/rfc/rfc9110.txt#section-8.8.2.2
    //= type=test
    //# A Last-Modified time, when used as a validator in a request, is
    //# implicitly weak unless it is possible to deduce that it is strong,
    //# using the following rules:
    //
    //= references/rfc/rfc9110.txt#section-8.8.2.2
    //= type=test
    //# *  The validator is about to be used by a client in an
    //#    If-Modified-Since, If-Unmodified-Since, or If-Range header field,
    //#    because the client has a cache entry for the associated
    //#    representation, and
    //#
    //# *  That cache entry includes a Date value which is at least one
    //#    second after the Last-Modified value and the client has reason to
    //#    believe that they were generated by the same clock or that there
    //#    is enough difference between the Last-Modified and Date values to
    //#    make clock synchronization issues unlikely;
    #[test]
    fn strong_last_modified_requires_a_clock_skew_margin() {
        let mut strong = HeaderMap::new();
        strong.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        for date in [
            "Wed, 21 Oct 2015 07:28:01 GMT",
            "Wed, 21 Oct 2015 07:28:59 GMT",
        ] {
            strong.insert(DATE, HeaderValue::from_static(date));
            assert_eq!(extract_validator(&strong, Validator::Strong), None);
        }
        strong.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
        );
        assert_eq!(
            extract_validator(&strong, Validator::Strong),
            Some(SelectedValidator::StrongLastModified(
                HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
            ))
        );
        assert_eq!(extract_validator(&strong, Validator::StrongEtag), None);

        // Equal Date == Last-Modified is weak (RFC 9110 §8.8.2.2).
        let mut equal = HeaderMap::new();
        equal.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        equal.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert_eq!(extract_validator(&equal, Validator::Strong), None);

        // Date earlier than Last-Modified is weak.
        let mut earlier = HeaderMap::new();
        earlier.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:05 GMT"),
        );
        earlier.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert_eq!(extract_validator(&earlier, Validator::Strong), None);

        // Missing Date makes Last-Modified weak.
        let mut no_date = HeaderMap::new();
        no_date.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert_eq!(extract_validator(&no_date, Validator::Strong), None);

        // Duplicate Date or Last-Modified headers (RFC 9110 §5.3) must not qualify.
        let mut dup_date = strong.clone();
        dup_date.append(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
        );
        assert_eq!(extract_validator(&dup_date, Validator::Strong), None);

        let mut dup_lm = strong.clone();
        dup_lm.append(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert_eq!(extract_validator(&dup_lm, Validator::Strong), None);
    }

    //= references/rfc/rfc9110.txt#section-8.8.3.2
    //= type=test
    //# "Strong comparison":  two entity tags are equivalent if both are not
    //#    weak and their opaque-tags match character-by-character.
    //
    //= references/rfc/rfc9110.txt#section-13.1.5
    //= type=test
    //# Note that the If-Range comparison is by exact match, including when
    //# the validator is an HTTP-date, and so it differs from the "earlier
    //# than or equal to" comparison used when evaluating an
    //# If-Unmodified-Since conditional.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7
    //= type=test
    //# A sender that generates a 206 response to a request with an If-Range
    //# header field SHOULD NOT generate other representation header fields
    //# beyond those required because the client already has a prior response
    //# containing those header fields.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7.3
    //= type=test
    //# These
    //# ranges can only be safely combined if they all have in common the
    //# same strong validator (Section 8.8.1).
    //#
    //# A client that has received multiple partial responses to GET requests
    //# on a target resource MAY combine those responses into a larger
    //# continuous range if they share the same strong validator.
    #[test]
    fn validate_part_headers_enforces_strong_etag_and_last_modified() {
        let etag_val = SelectedValidator::StrongEtag(HeaderValue::from_static("\"v1\""));

        let mut matching = HeaderMap::new();
        matching.insert(ETAG, HeaderValue::from_static("\"v1\""));
        assert!(etag_val.validate_part_headers(&matching, TEST_NOW).is_ok());

        // RFC 9110 §8.8.3.2: strong comparison is character-by-character, case-sensitive,
        // and does not backslash-unescape opaque-tag.
        let mut wrong_case = HeaderMap::new();
        wrong_case.insert(ETAG, HeaderValue::from_static("\"V1\""));
        assert!(
            etag_val
                .validate_part_headers(&wrong_case, TEST_NOW)
                .unwrap_err()
                .is_validator_mismatch()
        );

        let backslash_val = SelectedValidator::StrongEtag(HeaderValue::from_static("\"a\\b\""));
        let mut unescaped = HeaderMap::new();
        unescaped.insert(ETAG, HeaderValue::from_static("\"ab\""));
        assert!(
            backslash_val
                .validate_part_headers(&unescaped, TEST_NOW)
                .unwrap_err()
                .is_validator_mismatch()
        );
        let mut literal_backslash = HeaderMap::new();
        literal_backslash.insert(ETAG, HeaderValue::from_static("\"a\\b\""));
        assert!(
            backslash_val
                .validate_part_headers(&literal_backslash, TEST_NOW)
                .is_ok()
        );

        let mut changed = HeaderMap::new();
        changed.insert(ETAG, HeaderValue::from_static("\"v2\""));
        let err = etag_val
            .validate_part_headers(&changed, TEST_NOW)
            .unwrap_err();
        assert!(matches!(
            err,
            AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::Etag,
                kind: ValidatorMismatchKind::ValueMismatch,
                ref expected,
                actual: Some(ref actual),
            }) if expected == "\"v1\"" && actual == "\"v2\""
        ));

        let mut weak = HeaderMap::new();
        weak.insert(ETAG, HeaderValue::from_static("W/\"v1\""));
        let weak_err = etag_val.validate_part_headers(&weak, TEST_NOW).unwrap_err();
        assert!(matches!(
            weak_err,
            AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::Etag,
                kind: ValidatorMismatchKind::Unusable,
                ref expected,
                actual: Some(ref actual),
            }) if expected == "\"v1\"" && actual == "W/\"v1\""
        ));

        let missing = HeaderMap::new();
        let err = etag_val
            .validate_part_headers(&missing, TEST_NOW)
            .unwrap_err();
        assert!(matches!(
            err,
            AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::Etag,
                kind: ValidatorMismatchKind::Missing,
                ref expected,
                actual: None,
            }) if expected == "\"v1\""
        ));

        // Distinct obs-text ETags stay distinct under PartialEq, keep legal outer
        // quotes unescaped in Display, and never collide with ASCII or malformed headers.
        let mut obs_a = HeaderMap::new();
        obs_a.insert(ETAG, HeaderValue::from_bytes(b"\"\x80\xfe\xff\"").unwrap());
        let mut obs_b = HeaderMap::new();
        obs_b.insert(ETAG, HeaderValue::from_bytes(b"\"\x80\xfd\xff\"").unwrap());
        let mut obs_ff = HeaderMap::new();
        obs_ff.insert(ETAG, HeaderValue::from_bytes(b"\"\xff\"").unwrap());
        let mut ascii_escaped = HeaderMap::new();
        ascii_escaped.insert(ETAG, HeaderValue::from_bytes(b"\"\\xff\"").unwrap());
        let mut malformed_escaped = HeaderMap::new();
        malformed_escaped.insert(ETAG, HeaderValue::from_bytes(b"\\\"\\xff\\\"").unwrap());
        let mut duplicate = HeaderMap::new();
        duplicate.append(ETAG, HeaderValue::from_static("\"v1\""));
        duplicate.append(ETAG, HeaderValue::from_static("\"v2\""));
        let mut literal_sentinel = HeaderMap::new();
        literal_sentinel.insert(ETAG, HeaderValue::from_static("<multiple ETag headers>"));

        let err_a = etag_val
            .validate_part_headers(&obs_a, TEST_NOW)
            .unwrap_err();
        let err_b = etag_val
            .validate_part_headers(&obs_b, TEST_NOW)
            .unwrap_err();
        let err_ff = etag_val
            .validate_part_headers(&obs_ff, TEST_NOW)
            .unwrap_err();
        let err_ascii = etag_val
            .validate_part_headers(&ascii_escaped, TEST_NOW)
            .unwrap_err();
        let err_malformed = etag_val
            .validate_part_headers(&malformed_escaped, TEST_NOW)
            .unwrap_err();
        let err_dup = etag_val
            .validate_part_headers(&duplicate, TEST_NOW)
            .unwrap_err();
        let err_sentinel = etag_val
            .validate_part_headers(&literal_sentinel, TEST_NOW)
            .unwrap_err();
        assert!(
            err_ff.to_string().contains(r#""\xff" (non-UTF-8)"#),
            "{err_ff}"
        );
        let distinct = [
            err_a,
            err_b,
            err_ff,
            err_ascii,
            err_malformed,
            err_dup,
            err_sentinel,
        ];
        for (i, left) in distinct.iter().enumerate() {
            assert!(left.is_validator_mismatch());
            for (j, right) in distinct.iter().enumerate() {
                assert_eq!(
                    i == j,
                    left == right,
                    "collision between {left:?} and {right:?}"
                );
            }
        }

        let lm_val = SelectedValidator::StrongLastModified(HeaderValue::from_static(
            "Wed, 21 Oct 2015 07:28:00 GMT",
        ));
        // Omitted Last-Modified on 206 to If-Range is allowed (RFC 9110 §15.3.7).
        assert!(
            lm_val
                .validate_part_headers(&HeaderMap::new(), TEST_NOW)
                .is_ok()
        );

        let mut same_lm = HeaderMap::new();
        same_lm.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert!(lm_val.validate_part_headers(&same_lm, TEST_NOW).is_ok());

        // Pairwise non-collision matrix for StrongLastModified across ETag vs Last-Modified.
        let mut lm_unexpected_strong_etag = HeaderMap::new();
        lm_unexpected_strong_etag.insert(ETAG, HeaderValue::from_static("\"v1\""));
        let mut lm_unexpected_obs_etag = HeaderMap::new();
        lm_unexpected_obs_etag.insert(ETAG, HeaderValue::from_bytes(b"\"\xff\"").unwrap());
        let mut lm_weak_etag = HeaderMap::new();
        lm_weak_etag.insert(ETAG, HeaderValue::from_static("W/\"v1\""));
        let mut lm_malformed_etag = HeaderMap::new();
        lm_malformed_etag.insert(ETAG, HeaderValue::from_static("bogus"));
        let mut lm_non_utf8_etag = HeaderMap::new();
        lm_non_utf8_etag.insert(ETAG, HeaderValue::from_bytes(b"\xff").unwrap());
        let mut lm_dup_etag = HeaderMap::new();
        lm_dup_etag.append(ETAG, HeaderValue::from_static("\"v1\""));
        lm_dup_etag.append(ETAG, HeaderValue::from_static("\"v2\""));
        let mut lm_diff_date = HeaderMap::new();
        lm_diff_date.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Thu, 22 Oct 2015 07:28:00 GMT"),
        );
        let mut lm_malformed_date = HeaderMap::new();
        lm_malformed_date.insert(LAST_MODIFIED, HeaderValue::from_static("bogus"));
        let mut lm_non_utf8_date = HeaderMap::new();
        lm_non_utf8_date.insert(LAST_MODIFIED, HeaderValue::from_bytes(b"\xff").unwrap());
        let mut lm_dup_date = HeaderMap::new();
        lm_dup_date.append(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        lm_dup_date.append(
            LAST_MODIFIED,
            HeaderValue::from_static("Thu, 22 Oct 2015 07:28:00 GMT"),
        );

        let lm_diff_err = lm_val
            .validate_part_headers(&lm_diff_date, TEST_NOW)
            .unwrap_err();
        assert!(matches!(
            lm_diff_err,
            AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::LastModified,
                kind: ValidatorMismatchKind::ValueMismatch,
                ..
            })
        ));
        let lm_malformed_err = lm_val
            .validate_part_headers(&lm_malformed_date, TEST_NOW)
            .unwrap_err();
        assert!(matches!(
            lm_malformed_err,
            AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::LastModified,
                kind: ValidatorMismatchKind::Unusable,
                ..
            })
        ));

        let lm_distinct = [
            lm_val
                .validate_part_headers(&lm_unexpected_strong_etag, TEST_NOW)
                .unwrap_err(),
            lm_val
                .validate_part_headers(&lm_unexpected_obs_etag, TEST_NOW)
                .unwrap_err(),
            lm_val
                .validate_part_headers(&lm_weak_etag, TEST_NOW)
                .unwrap_err(),
            lm_val
                .validate_part_headers(&lm_malformed_etag, TEST_NOW)
                .unwrap_err(),
            lm_val
                .validate_part_headers(&lm_non_utf8_etag, TEST_NOW)
                .unwrap_err(),
            lm_val
                .validate_part_headers(&lm_dup_etag, TEST_NOW)
                .unwrap_err(),
            lm_diff_err,
            lm_malformed_err,
            lm_val
                .validate_part_headers(&lm_non_utf8_date, TEST_NOW)
                .unwrap_err(),
            lm_val
                .validate_part_headers(&lm_dup_date, TEST_NOW)
                .unwrap_err(),
        ];
        for (i, left) in lm_distinct.iter().enumerate() {
            assert!(left.is_validator_mismatch());
            for (j, right) in lm_distinct.iter().enumerate() {
                assert_eq!(
                    i == j,
                    left == right,
                    "StrongLastModified collision between {left:?} and {right:?}"
                );
            }
        }

        // RFC 9110 §13.1.5: If-Range date comparison is exact match, so even an
        // earlier Last-Modified (which would satisfy If-Unmodified-Since) fails.
        let mut earlier_lm = HeaderMap::new();
        earlier_lm.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:27:59 GMT"),
        );
        assert!(
            lm_val
                .validate_part_headers(&earlier_lm, TEST_NOW)
                .unwrap_err()
                .is_validator_mismatch()
        );

        let mut changed_lm = HeaderMap::new();
        changed_lm.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
        );
        assert!(
            lm_val
                .validate_part_headers(&changed_lm, TEST_NOW)
                .unwrap_err()
                .is_validator_mismatch()
        );

        // Duplicate Last-Modified on 206 fails.
        let mut dup_lm = same_lm.clone();
        dup_lm.append(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert!(
            lm_val
                .validate_part_headers(&dup_lm, TEST_NOW)
                .unwrap_err()
                .is_validator_mismatch()
        );
    }

    //= references/rfc/rfc9110.txt#section-8.8.3
    //= type=test
    //#   ETag       = entity-tag
    //#
    //#   entity-tag = [ weak ] opaque-tag
    //#   weak       = %s"W/"
    //#   opaque-tag = DQUOTE *etagc DQUOTE
    //#   etagc      = %x21 / %x23-7E / obs-text
    //#              ; VCHAR except double quotes, plus obs-text
    #[test]
    fn etag_accepts_obs_text_and_rejects_ctls_and_non_ows() {
        // obs-text (%x80-FF) is valid etagc per RFC 9110 §8.8.3 and compares octet-for-octet.
        let obs_etag = HeaderValue::from_bytes(b"\"\x80\xfe\xff\"").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, obs_etag.clone());
        let selected = extract_validator(&headers, Validator::StrongEtag).unwrap();
        assert_eq!(selected, SelectedValidator::StrongEtag(obs_etag.clone()));
        assert!(selected.validate_part_headers(&headers, TEST_NOW).is_ok());

        let mut different_obs = HeaderMap::new();
        different_obs.insert(ETAG, HeaderValue::from_bytes(b"\"\x80\xfd\xff\"").unwrap());
        assert!(
            selected
                .validate_part_headers(&different_obs, TEST_NOW)
                .unwrap_err()
                .is_validator_mismatch()
        );

        // HTAB (CTL %x09) inside quotes is not etagc; non-OWS NBSP outside quotes is invalid.
        for bad_bytes in [
            b"\"a\tb\"".as_slice(),
            b"\"a b\"".as_slice(),
            b"\xC2\xA0\"v1\"".as_slice(),
            b"\"v1\"\xC2\xA0".as_slice(),
            b"\"".as_slice(),
            b"".as_slice(),
        ] {
            let mut h = HeaderMap::new();
            h.insert(ETAG, HeaderValue::from_bytes(bad_bytes).unwrap());
            assert_eq!(
                extract_validator(&h, Validator::Strong),
                None,
                "invalid ETag bytes `{bad_bytes:?}` must be rejected"
            );
        }

        // Verify is_valid_etagc over the entire byte domain 0x00..=0xFF.
        for b in 0u8..=u8::MAX {
            let expected = b == 0x21 || (0x23..=0x7E).contains(&b) || b >= 0x80;
            assert_eq!(is_valid_etagc(b), expected, "byte 0x{b:02X}");
        }
    }

    //= references/rfc/rfc9110.txt#section-13.1.5
    //= type=test
    //# Note that the If-Range comparison is by exact match, including when
    //# the validator is an HTTP-date, and so it differs from the "earlier
    //# than or equal to" comparison used when evaluating an
    //# If-Unmodified-Since conditional.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7.3
    //= type=test
    //# These
    //# ranges can only be safely combined if they all have in common the
    //# same strong validator (Section 8.8.1).
    //#
    //# A client that has received multiple partial responses to GET requests
    //# on a target resource MAY combine those responses into a larger
    //# continuous range if they share the same strong validator.
    #[test]
    fn strong_last_modified_rejects_unexpected_etag_and_leap_second_mismatch() {
        let lm_val = SelectedValidator::StrongLastModified(HeaderValue::from_static(
            "Wed, 21 Oct 2015 07:28:00 GMT",
        ));

        // Unexpected strong, weak, or malformed ETag on a 206 part must fail even when
        // Last-Modified matches or is omitted.
        for etag in ["\"v1\"", "W/\"v1\"", "invalid-etag"] {
            let mut only_etag = HeaderMap::new();
            only_etag.insert(ETAG, HeaderValue::from_static(etag));
            assert!(
                lm_val
                    .validate_part_headers(&only_etag, TEST_NOW)
                    .unwrap_err()
                    .is_validator_mismatch(),
                "unexpected ETag `{etag}` must fail StrongLastModified validation"
            );

            let mut with_matching_lm = only_etag;
            with_matching_lm.insert(
                LAST_MODIFIED,
                HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
            );
            assert!(
                lm_val
                    .validate_part_headers(&with_matching_lm, TEST_NOW)
                    .unwrap_err()
                    .is_validator_mismatch(),
                "unexpected ETag `{etag}` with matching Last-Modified must fail"
            );
        }

        // Leap second 23:59:60 shares unix_secs with 00:00:00 of the next day,
        // so exact HTTP-date comparison must reject 00:00:00 while accepting 23:59:60.
        let mut leap_probe = HeaderMap::new();
        leap_probe.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Sat, 31 Dec 2016 23:59:60 GMT"),
        );
        leap_probe.insert(
            DATE,
            HeaderValue::from_static("Sun, 01 Jan 2017 00:01:00 GMT"),
        );
        let leap_selected = extract_validator(&leap_probe, Validator::Strong).unwrap();
        assert_eq!(
            leap_selected.if_range_header(),
            Some(HeaderValue::from_static("Sat, 31 Dec 2016 23:59:60 GMT"))
        );

        let mut same_leap_obs = HeaderMap::new();
        same_leap_obs.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Saturday, 31-Dec-16 23:59:60 GMT"),
        );
        assert!(
            leap_selected
                .validate_part_headers(&same_leap_obs, TEST_NOW)
                .is_ok()
        );

        let mut next_midnight = HeaderMap::new();
        next_midnight.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Sun, 01 Jan 2017 00:00:00 GMT"),
        );
        assert!(
            leap_selected
                .validate_part_headers(&next_midnight, TEST_NOW)
                .unwrap_err()
                .is_validator_mismatch(),
            "00:00:00 must not match leap second 23:59:60"
        );
    }

    #[test]
    fn strict_http_date_parses_all_three_rfc9110_formats_and_sliding_window() {
        // 2026-12-11T00:00:00Z
        let now_2026 = assemble_http_date(2026, 12, 11, 0, 0, 0).unwrap().unix_secs;

        // IMF-fixdate (Wed, 21 Oct 2015 07:28:00 GMT == 1445412480).
        assert_eq!(
            parse_strict_http_date_at("Wed, 21 Oct 2015 07:28:00 GMT", now_2026)
                .map(|d| d.unix_secs),
            Some(1_445_412_480)
        );

        // asctime-date with 1-digit (SP DIGIT) and 2-digit day.
        assert_eq!(
            parse_strict_http_date_at("Sun Nov  6 08:49:37 1994", now_2026),
            assemble_http_date(1994, 11, 6, 8, 49, 37)
        );
        assert_eq!(
            parse_strict_http_date_at("Wed Oct 21 07:28:00 2015", now_2026).map(|d| d.unix_secs),
            Some(1_445_412_480)
        );

        // rfc850-date with RFC 9110 §5.6.7 50-year sliding window.
        assert_eq!(
            parse_strict_http_date_at("Sunday, 06-Nov-94 08:49:37 GMT", now_2026),
            assemble_http_date(1994, 11, 6, 8, 49, 37)
        );
        // Exactly 50 years in future stays in 2076; 1 second past wraps to 1976.
        assert_eq!(
            parse_strict_http_date_at("Friday, 11-Dec-76 00:00:00 GMT", now_2026),
            assemble_http_date(2076, 12, 11, 0, 0, 0)
        );
        assert_eq!(
            parse_strict_http_date_at("Saturday, 11-Dec-76 00:00:01 GMT", now_2026),
            assemble_http_date(1976, 12, 11, 0, 0, 1)
        );
        // Century wrap forward near 2095: `05` resolves to 2105 (10y future, not 90y past).
        let now_2095 = assemble_http_date(2095, 6, 1, 0, 0, 0).unwrap().unix_secs;
        assert_eq!(
            parse_strict_http_date_at("Thursday, 01-Jan-05 00:00:00 GMT", now_2095),
            assemble_http_date(2105, 1, 1, 0, 0, 0)
        );

        // Pre-1970 dates preserve exact ordering without UNIX_EPOCH clamping.
        let dec_1969 = parse_strict_http_date_at("Wed, 31 Dec 1969 23:59:59 GMT", now_2026)
            .unwrap()
            .unix_secs;
        let jan_1970 = parse_strict_http_date_at("Thu, 01 Jan 1970 00:00:00 GMT", now_2026)
            .unwrap()
            .unix_secs;
        assert_eq!(jan_1970 - dec_1969, 1);

        // RFC 9110 §5.6.7: outgoing If-Range generated from obs-date uses IMF-fixdate.
        for obs in ["Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994"] {
            let mut headers = HeaderMap::new();
            headers.insert(LAST_MODIFIED, HeaderValue::from_static(obs));
            headers.insert(
                DATE,
                HeaderValue::from_static("Sun, 06 Nov 1994 08:50:40 GMT"),
            );
            let selected = extract_validator(&headers, Validator::Strong).unwrap();
            assert_eq!(
                selected.if_range_header(),
                Some(HeaderValue::from_static("Sun, 06 Nov 1994 08:49:37 GMT"))
            );
            // Echoed obs-date or IMF-fixdate both validate on 206; changed date fails.
            let mut echo_obs = HeaderMap::new();
            echo_obs.insert(LAST_MODIFIED, HeaderValue::from_static(obs));
            assert!(selected.validate_part_headers(&echo_obs, TEST_NOW).is_ok());

            let mut echo_imf = HeaderMap::new();
            echo_imf.insert(
                LAST_MODIFIED,
                HeaderValue::from_static("Sun, 06 Nov 1994 08:49:37 GMT"),
            );
            assert!(selected.validate_part_headers(&echo_imf, TEST_NOW).is_ok());
        }
    }

    //= references/rfc/rfc9110.txt#section-13.1.5
    //= type=test
    //# A valid entity-tag can be distinguished from a valid HTTP-date by
    //# examining the first three characters for a DQUOTE.
    #[test]
    fn strict_http_date_rejects_malformed_and_quoted_last_modified_values() {
        let now = assemble_http_date(2026, 12, 11, 0, 0, 0).unwrap().unix_secs;
        for bad in [
            // Leading DQUOTE would be misparsed as an ETag in If-Range (RFC 9110 §13.1.5).
            "\"v1\" 21 Oct 2015 07:28:00 GMT",
            "\"Wed, 21 Oct 2015 07:28:00 GMT\"",
            // Invalid or wrong-case weekday / month / zone.
            "Foo, 21 Oct 2015 07:28:00 GMT",
            "wed, 21 Oct 2015 07:28:00 GMT",
            "Wed, 21 oct 2015 07:28:00 GMT",
            "Wed, 21 Oct 2015 07:28:00 UTC",
            // Extra whitespace, missing comma, single-digit fields.
            "Wed,  21 Oct 2015 07:28:00 GMT",
            "Wed 21 Oct 2015 07:28:00 GMT",
            "Wed, 1 Oct 2015 07:28:00 GMT",
            "Wed, 21 Oct 2015 7:28:00 GMT",
            // Invalid calendar dates / times.
            "Wed, 29 Feb 2015 07:28:00 GMT",
            "Wed, 31 Feb 2016 07:28:00 GMT",
            "Wed, 00 Oct 2015 07:28:00 GMT",
            "Wed, 21 Oct 2015 24:00:00 GMT",
            // Malformed rfc850 / asctime.
            "Wed, 21-Oct-15 07:28:00 GMT",
            "Sunday, 21-Oct-2015 07:28:00 GMT",
            "Sun Nov 6 08:49:37 1994",
            "Sun Nov  0 08:49:37 1994",
        ] {
            assert_eq!(
                parse_strict_http_date_at(bad, now),
                None,
                "malformed HTTP-date `{bad}` must be rejected"
            );

            let mut headers = HeaderMap::new();
            headers.insert(LAST_MODIFIED, HeaderValue::from_str(bad).unwrap());
            headers.insert(
                DATE,
                HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
            );
            assert_eq!(
                extract_validator(&headers, Validator::Strong),
                None,
                "malformed Last-Modified `{bad}` must not qualify for If-Range"
            );
        }
    }

    #[test]
    fn rfc850_last_modified_validator_uses_explicit_wall_time_cutoff() {
        let cutoff = UnixTime::from_secs(
            assemble_http_date(2026, 12, 11, 12, 30, 45)
                .unwrap()
                .unix_secs,
        );
        let after_cutoff = cutoff
            .checked_add(std::time::Duration::from_secs(1))
            .unwrap();

        // At 2026-12-11T12:30:45Z, `11-Dec-76 12:30:45` resolves to 2076; with
        // Date = 2076-12-11 12:31:45 (+60s) it qualifies as 2076.
        let mut headers = HeaderMap::new();
        headers.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Friday, 11-Dec-76 12:30:45 GMT"),
        );
        headers.insert(
            DATE,
            HeaderValue::from_static("Fri, 11 Dec 2076 12:31:45 GMT"),
        );
        let selected_2076 = super::extract_validator(&headers, Validator::Strong, cutoff).unwrap();
        assert_eq!(
            selected_2076.if_range_header(),
            Some(HeaderValue::from_static("Fri, 11 Dec 2076 12:30:45 GMT"))
        );

        // One second earlier in `now` shifts the 50-year cutoff down by 1s,
        // wrapping `11-Dec-76 12:30:45` back to 1976 in both extraction and
        // 206 part validation!
        let before_cutoff = cutoff
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap();
        let selected_1976 =
            super::extract_validator(&headers, Validator::Strong, before_cutoff).unwrap();
        assert_eq!(
            selected_1976.if_range_header(),
            Some(HeaderValue::from_static("Sat, 11 Dec 1976 12:30:45 GMT"))
        );

        let mut part_headers = HeaderMap::new();
        part_headers.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Friday, 11-Dec-76 12:30:45 GMT"),
        );
        assert!(
            selected_2076
                .validate_part_headers(&part_headers, cutoff)
                .is_ok()
        );
        assert!(
            selected_2076
                .validate_part_headers(&part_headers, after_cutoff)
                .is_ok()
        );
        assert!(
            selected_2076
                .validate_part_headers(&part_headers, before_cutoff)
                .unwrap_err()
                .is_validator_mismatch()
        );
    }
}
