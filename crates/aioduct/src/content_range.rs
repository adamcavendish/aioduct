#![forbid(unsafe_code)]

use std::fmt;

use http::header::{CONTENT_RANGE, CONTENT_TYPE};
use http::{HeaderMap, StatusCode};

/// A parsed HTTP byte `Content-Range` header value (RFC 9110 §14.4).
///
/// Represents either a satisfied inclusive byte range
/// (`bytes first-last/complete-length` or `bytes first-last/*`, sent on
/// single-part `206 Partial Content`) or an unsatisfied byte range
/// (`bytes */complete-length`, sent on `416 Range Not Satisfiable`).
///
/// Every instance satisfies the RFC 9110 §14.4 invariants: for a satisfied
/// range, `first <= last`, and whenever `complete_length` is present,
/// `complete_length > last`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentRange {
    kind: ContentRangeKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ContentRangeKind {
    Bytes {
        first: u64,
        last: u64,
        complete_length: Option<u64>,
    },
    Unsatisfied {
        complete_length: u64,
    },
}

impl ContentRange {
    /// Parse a single `bytes` `Content-Range` field value (RFC 9110 §§14.1, 14.4).
    ///
    /// Accepts ASCII case-insensitive `bytes` range units and outer OWS
    /// (`SP`/`HTAB`). Rejects non-`bytes` range units, `last < first`,
    /// `complete_length <= last`, `*/*`, non-`1*DIGIT` numerals (such as
    /// leading `+`), inner whitespace, and `u64` overflow.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim_matches([' ', '\t']);
        let (unit, rest) = trimmed.split_once(' ')?;
        //= references/rfc/rfc9110.txt#section-14.4
        //# If a 206 (Partial Content) response contains a Content-Range header
        //# field with a range unit (Section 14.1) that the recipient does not
        //# understand, the recipient MUST NOT attempt to recombine it with a
        //# stored representation.
        if !unit.eq_ignore_ascii_case("bytes") {
            return None;
        }
        let (range_part, total_part) = rest.split_once('/')?;

        //= references/rfc/rfc9110.txt#section-14.4
        //# The complete-length in a 416 response indicates the current length of
        //# the selected representation.
        if range_part == "*" {
            let complete_length = parse_rfc_digits(total_part)?;
            return Some(Self {
                kind: ContentRangeKind::Unsatisfied { complete_length },
            });
        }

        let (first_str, last_str) = range_part.split_once('-')?;
        let first = parse_rfc_digits(first_str)?;
        let last = parse_rfc_digits(last_str)?;
        //= references/rfc/rfc9110.txt#section-14.4
        //# A Content-Range field value is invalid if it contains a range-resp
        //# that has a last-pos value less than its first-pos value, or a
        //# complete-length value less than or equal to its last-pos value.  The
        //# recipient of an invalid Content-Range MUST NOT attempt to recombine
        //# the received content with a stored representation.
        if last < first {
            return None;
        }

        let complete_length = if total_part == "*" {
            None
        } else {
            let total = parse_rfc_digits(total_part)?;
            if total <= last {
                return None;
            }
            Some(total)
        };

        Some(Self {
            kind: ContentRangeKind::Bytes {
                first,
                last,
                complete_length,
            },
        })
    }

    /// Extract and validate the `Content-Range` header of an HTTP response
    /// (RFC 9110 §§5.3, 14.4, 15.3.7, 15.5.17).
    ///
    /// Returns `None` unless the response is:
    /// - a single-part `206 Partial Content` (not `multipart/byteranges` or
    ///   `multipart/x-byteranges`) with a single valid satisfied byte range, or
    /// - a `416 Range Not Satisfiable` with a single valid unsatisfied byte
    ///   range (`bytes */complete-length`).
    pub(crate) fn from_response(status: StatusCode, headers: &HeaderMap) -> Option<Self> {
        //= references/rfc/rfc9110.txt#section-14.4
        //# The Content-Range header field has no meaning for status codes that
        //# do not explicitly describe its semantic.  For this specification,
        //# only the 206 (Partial Content) and 416 (Range Not Satisfiable) status
        //# codes describe a meaning for Content-Range.
        //
        //= references/rfc/rfc9110.txt#section-15.3.7
        //# A client MUST inspect a 206 response's Content-Type and Content-Range
        //# field(s) to determine what parts are enclosed and whether additional
        //# requests are needed.
        let expect_satisfied = match status {
            StatusCode::PARTIAL_CONTENT => {
                if is_multipart_byteranges(headers) {
                    return None;
                }
                true
            }
            StatusCode::RANGE_NOT_SATISFIABLE => false,
            _ => return None,
        };

        let mut values = headers.get_all(CONTENT_RANGE).iter();
        let value = values.next()?;
        if values.next().is_some() {
            return None;
        }

        let parsed = Self::parse(value.to_str().ok()?)?;
        if expect_satisfied == parsed.is_unsatisfied() {
            return None;
        }
        Some(parsed)
    }

    /// Return the inclusive `(first, last)` byte offsets for a satisfied range.
    pub fn byte_range(&self) -> Option<(u64, u64)> {
        match self.kind {
            ContentRangeKind::Bytes { first, last, .. } => Some((first, last)),
            ContentRangeKind::Unsatisfied { .. } => None,
        }
    }

    /// Return the number of bytes covered by a satisfied range (`last - first + 1`),
    /// or `None` for an unsatisfied range or a span exceeding `u64::MAX` bytes.
    pub fn byte_len(&self) -> Option<u64> {
        match self.kind {
            ContentRangeKind::Bytes { first, last, .. } => {
                last.checked_sub(first).and_then(|diff| diff.checked_add(1))
            }
            ContentRangeKind::Unsatisfied { .. } => None,
        }
    }

    /// Return the complete representation length, when known.
    pub fn complete_length(&self) -> Option<u64> {
        match self.kind {
            ContentRangeKind::Bytes {
                complete_length, ..
            } => complete_length,
            ContentRangeKind::Unsatisfied { complete_length } => Some(complete_length),
        }
    }

    /// Return `true` if this value represents an unsatisfied range (`bytes */N`).
    pub fn is_unsatisfied(&self) -> bool {
        matches!(self.kind, ContentRangeKind::Unsatisfied { .. })
    }
}

impl fmt::Display for ContentRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            ContentRangeKind::Bytes {
                first,
                last,
                complete_length: Some(total),
            } => write!(f, "bytes {first}-{last}/{total}"),
            ContentRangeKind::Bytes {
                first,
                last,
                complete_length: None,
            } => write!(f, "bytes {first}-{last}/*"),
            ContentRangeKind::Unsatisfied { complete_length } => {
                write!(f, "bytes */{complete_length}")
            }
        }
    }
}

/// Return `true` if any `Content-Type` header declares `multipart/byteranges`
/// or `multipart/x-byteranges` (RFC 9110 §§14.6, 15.3.7.2).
pub(crate) fn is_multipart_byteranges(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_TYPE).iter().any(|value| {
        let media_type = value
            .as_bytes()
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        media_type.eq_ignore_ascii_case(b"multipart/byteranges")
            || media_type.eq_ignore_ascii_case(b"multipart/x-byteranges")
    })
}

fn parse_rfc_digits(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok()
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use http::{HeaderMap, StatusCode};

    use super::ContentRange;

    pub fn parse(value: &str) -> Option<ContentRange> {
        ContentRange::parse(value)
    }

    pub fn from_response(status: StatusCode, headers: &HeaderMap) -> Option<ContentRange> {
        ContentRange::from_response(status, headers)
    }

    pub fn is_multipart_byteranges(headers: &HeaderMap) -> bool {
        super::is_multipart_byteranges(headers)
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    //= references/rfc/rfc9110.txt#section-14.4
    //= type=test
    //# The complete-length in a 416 response indicates the current length of
    //# the selected representation.
    #[test]
    fn parse_accepts_valid_rfc9110_values() {
        let range = ContentRange::parse("bytes 0-3/12").unwrap();
        assert_eq!(range.byte_range(), Some((0, 3)));
        assert_eq!(range.byte_len(), Some(4));
        assert_eq!(range.complete_length(), Some(12));
        assert!(!range.is_unsatisfied());

        let upper_unit = ContentRange::parse("Bytes 4-7/12").unwrap();
        assert_eq!(upper_unit.byte_range(), Some((4, 7)));
        assert_eq!(upper_unit.complete_length(), Some(12));

        let single_byte = ContentRange::parse("BYTES 0-0/1").unwrap();
        assert_eq!(single_byte.byte_range(), Some((0, 0)));
        assert_eq!(single_byte.byte_len(), Some(1));
        assert_eq!(single_byte.complete_length(), Some(1));

        let unknown_total = ContentRange::parse("bytes 0-3/*").unwrap();
        assert_eq!(unknown_total.byte_range(), Some((0, 3)));
        assert_eq!(unknown_total.byte_len(), Some(4));
        assert_eq!(unknown_total.complete_length(), None);
        assert!(!unknown_total.is_unsatisfied());

        let unsatisfied = ContentRange::parse("bytes */1234").unwrap();
        assert_eq!(unsatisfied.byte_range(), None);
        assert_eq!(unsatisfied.byte_len(), None);
        assert_eq!(unsatisfied.complete_length(), Some(1234));
        assert!(unsatisfied.is_unsatisfied());

        let empty_unsatisfied = ContentRange::parse("BYTES */0").unwrap();
        assert_eq!(empty_unsatisfied.complete_length(), Some(0));
        assert!(empty_unsatisfied.is_unsatisfied());

        let with_ows = ContentRange::parse(" \tbytes 10-19/100\t ").unwrap();
        assert_eq!(with_ows.byte_range(), Some((10, 19)));
        assert_eq!(with_ows.complete_length(), Some(100));

        let max_total =
            ContentRange::parse("bytes 0-18446744073709551614/18446744073709551615").unwrap();
        assert_eq!(max_total.byte_range(), Some((0, u64::MAX - 1)));
        assert_eq!(max_total.byte_len(), Some(u64::MAX));
        assert_eq!(max_total.complete_length(), Some(u64::MAX));

        let full_u64_span = ContentRange::parse("bytes 0-18446744073709551615/*").unwrap();
        assert_eq!(full_u64_span.byte_range(), Some((0, u64::MAX)));
        assert_eq!(full_u64_span.byte_len(), None);
        assert_eq!(full_u64_span.complete_length(), None);
    }

    //= references/rfc/rfc9110.txt#section-14.4
    //= type=test
    //# If a 206 (Partial Content) response contains a Content-Range header
    //# field with a range unit (Section 14.1) that the recipient does not
    //# understand, the recipient MUST NOT attempt to recombine it with a
    //# stored representation.
    //
    //= references/rfc/rfc9110.txt#section-14.4
    //= type=test
    //# A Content-Range field value is invalid if it contains a range-resp
    //# that has a last-pos value less than its first-pos value, or a
    //# complete-length value less than or equal to its last-pos value.  The
    //# recipient of an invalid Content-Range MUST NOT attempt to recombine
    //# the received content with a stored representation.
    #[test]
    fn parse_rejects_invalid_rfc9110_values() {
        for invalid in [
            "",
            "bytes",
            "bytes 0-3",
            "items 0-3/12",
            "items */12",
            "bytes */*",
            "bytes */+12",
            "bytes */",
            "bytes 3-0/12",
            "bytes 0-12/12",
            "bytes 0-3/3",
            "bytes 0-3/0",
            "bytes +0-3/12",
            "bytes 0-+3/12",
            "bytes 0-3/+12",
            "bytes -1-3/12",
            "bytes  0-3/12",
            "bytes 0 - 3/12",
            "bytes 0-3 / 12",
            "bytes 0-3/12/34",
            "bytes 0-3-4/12",
            "bytes 0-18446744073709551616/18446744073709551617",
            "bytes */18446744073709551616",
        ] {
            assert_eq!(
                ContentRange::parse(invalid),
                None,
                "expected invalid Content-Range `{invalid}` to be rejected"
            );
        }
    }

    #[test]
    fn display_round_trips_parsed_values() {
        for canonical in ["bytes 42-1233/1234", "bytes 42-1233/*", "bytes */1234"] {
            let parsed = ContentRange::parse(canonical).unwrap();
            assert_eq!(parsed.to_string(), canonical);
            assert_eq!(ContentRange::parse(&parsed.to_string()), Some(parsed));
        }
    }

    //= references/rfc/rfc9110.txt#section-14.4
    //= type=test
    //# The complete-length in a 416 response indicates the current length of
    //# the selected representation.
    //
    //= references/rfc/rfc9110.txt#section-14.4
    //= type=test
    //# The Content-Range header field has no meaning for status codes that
    //# do not explicitly describe its semantic.  For this specification,
    //# only the 206 (Partial Content) and 416 (Range Not Satisfiable) status
    //# codes describe a meaning for Content-Range.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7
    //= type=test
    //# A client MUST inspect a 206 response's Content-Type and Content-Range
    //# field(s) to determine what parts are enclosed and whether additional
    //# requests are needed.
    #[test]
    fn from_response_enforces_rfc9110_status_and_header_rules() {
        let mut satisfied = HeaderMap::new();
        satisfied.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 0-9/20"));

        let mut unsatisfied = HeaderMap::new();
        unsatisfied.insert(CONTENT_RANGE, HeaderValue::from_static("bytes */20"));

        // Valid 206 single-part and 416 unsatisfied responses.
        assert_eq!(
            ContentRange::from_response(StatusCode::PARTIAL_CONTENT, &satisfied),
            ContentRange::parse("bytes 0-9/20")
        );
        assert_eq!(
            ContentRange::from_response(StatusCode::RANGE_NOT_SATISFIABLE, &unsatisfied),
            ContentRange::parse("bytes */20")
        );

        // Status codes without Content-Range semantics (RFC 9110 §14.4).
        for status in [
            StatusCode::OK,
            StatusCode::NOT_MODIFIED,
            StatusCode::NOT_FOUND,
        ] {
            assert_eq!(ContentRange::from_response(status, &satisfied), None);
            assert_eq!(ContentRange::from_response(status, &unsatisfied), None);
        }

        // Mismatched variant for 206 vs 416.
        assert_eq!(
            ContentRange::from_response(StatusCode::PARTIAL_CONTENT, &unsatisfied),
            None
        );
        assert_eq!(
            ContentRange::from_response(StatusCode::RANGE_NOT_SATISFIABLE, &satisfied),
            None
        );

        // 206 multipart/byteranges (RFC 9110 §15.3.7.2).
        for content_type in [
            "multipart/byteranges; boundary=sep",
            "MULTIPART/X-BYTERANGES ; boundary=sep",
        ] {
            let mut multipart = satisfied.clone();
            multipart.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
            assert_eq!(
                ContentRange::from_response(StatusCode::PARTIAL_CONTENT, &multipart),
                None
            );
        }

        // Missing, duplicate (RFC 9110 §5.3), and non-UTF-8 headers.
        assert_eq!(
            ContentRange::from_response(StatusCode::PARTIAL_CONTENT, &HeaderMap::new()),
            None
        );

        let mut duplicate = HeaderMap::new();
        duplicate.append(CONTENT_RANGE, HeaderValue::from_static("bytes 0-9/20"));
        duplicate.append(CONTENT_RANGE, HeaderValue::from_static("bytes 0-9/20"));
        assert_eq!(
            ContentRange::from_response(StatusCode::PARTIAL_CONTENT, &duplicate),
            None
        );

        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            CONTENT_RANGE,
            HeaderValue::from_bytes(b"bytes 0-9/\xff").unwrap(),
        );
        assert_eq!(
            ContentRange::from_response(StatusCode::PARTIAL_CONTENT, &non_utf8),
            None
        );
    }
}
