#![forbid(unsafe_code)]

use std::borrow::Cow;

use bytes::BytesMut;
use http::header::{AUTHORIZATION, COOKIE, HeaderValue, PROXY_AUTHORIZATION, TE};
use http::{HeaderMap, HeaderName, StatusCode, Version};

use crate::error::AioductError;

/// RFC 7541 §7.1.3 / RFC 9204 §7.1.3 threshold at or below which `Cookie`
/// header values are encoded as never-indexed to avoid length side-channel
/// leakage.
pub(crate) const SENSITIVE_SHORT_COOKIE_MAX_LEN: usize = 20;

/// Returns `true` when an outgoing HTTP/2 or HTTP/3 header field must be
/// encoded as HPACK/QPACK never-indexed (`N = 1`) per RFC 7541 §7.1.3 /
/// RFC 9204 §7.1.3.
#[inline]
pub(crate) fn is_sensitive_h2_h3_header(name: &HeaderName, value: &HeaderValue) -> bool {
    value.is_sensitive()
        || name == AUTHORIZATION
        || name == PROXY_AUTHORIZATION
        || (name == COOKIE && value.len() <= SENSITIVE_SHORT_COOKIE_MAX_LEN)
}

/// Whether asterisk-form `:path = "*"` is permitted (only for `OPTIONS`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AsteriskPath {
    Forbid,
    Allow,
}

/// Normalize and validate an outgoing HTTP/2 or HTTP/3 `:path` pseudo-header
/// (RFC 9113 §8.3.1 / RFC 9114 §4.3.1).
pub(crate) fn normalize_h2_h3_outgoing_path(
    protocol: FieldProtocol,
    path_and_query: Option<&str>,
    asterisk: AsteriskPath,
) -> Result<Cow<'_, str>, AioductError> {
    let default_path = if asterisk == AsteriskPath::Allow {
        "*"
    } else {
        "/"
    };
    let Some(pq) = path_and_query else {
        return Ok(Cow::Borrowed(default_path));
    };
    if pq.is_empty() {
        return Ok(Cow::Borrowed(default_path));
    }
    if pq == "*" {
        return if asterisk == AsteriskPath::Allow {
            Ok(Cow::Borrowed("*"))
        } else {
            Err(AioductError::InvalidUrl(format!(
                "{} asterisk-form `:path` is valid only for OPTIONS",
                protocol.name()
            )))
        };
    }
    if pq.starts_with('/') {
        return Ok(Cow::Borrowed(pq));
    }
    if pq.starts_with('?') {
        return Ok(Cow::Owned(format!("/{pq}")));
    }
    Err(AioductError::InvalidUrl(format!(
        "{} `:path` must start with `/`",
        protocol.name()
    )))
}

/// Strictly parse one HTTP/2 or HTTP/3 `Content-Length` field value (`1*DIGIT`,
/// RFC 9110 §8.6).
pub(crate) fn parse_strict_content_length_value(value: &HeaderValue) -> Result<u64, &'static str> {
    let s = value.to_str().map_err(|_| "non-ASCII Content-Length")?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid Content-Length");
    }
    s.parse::<u64>().map_err(|_| "Content-Length overflow")
}

/// Define a compile-time O(1) lowercase string-literal matcher alongside its
/// canonical test/fuzz slice from a single source of truth.
macro_rules! define_lowercase_field_set {
    ($const_vis:vis const $const_name:ident; fn $fn_name:ident; [ $($field:literal),+ $(,)? ]) => {
        #[cfg(any(test, feature = "__fuzz"))]
        $const_vis const $const_name: &[&str] = &[$($field),+];

        #[inline]
        fn $fn_name(name: &str) -> bool {
            matches!(name, $($field)|+)
        }
    };
}

/// Define the connection-specific field set once for the test/fuzz table,
/// case-insensitive `&str` lookup, and lowercase-ASCII `&[u8]` fast path.
macro_rules! define_connection_specific_fields {
    ([ $( ($len:literal, $str_lit:literal, $byte_lit:literal) ),+ $(,)? ]) => {
        #[cfg(any(test, feature = "__fuzz"))]
        const CONNECTION_SPECIFIC_FIELDS: &[&str] = &[$($str_lit),+];

        #[inline]
        pub(crate) fn is_connection_specific_field(name: &str) -> bool {
            let len = name.len();
            $( (len == $len && name.eq_ignore_ascii_case($str_lit)) )||+
        }

        /// Fast-path connection-specific check for pre-validated lowercase ASCII
        /// HTTP/2 field names (avoids UTF-8 re-validation and ASCII case folding).
        #[inline]
        pub(crate) fn is_connection_specific_lowercase_bytes(name: &[u8]) -> bool {
            matches!(name, $($byte_lit)|+)
        }
    };
}

define_connection_specific_fields!([
    (10, "connection", b"connection"),
    (10, "keep-alive", b"keep-alive"),
    (16, "proxy-connection", b"proxy-connection"),
    (17, "transfer-encoding", b"transfer-encoding"),
    (7, "upgrade", b"upgrade"),
    (14, "http2-settings", b"http2-settings"),
]);

// RFC 9110 section 6.5 excludes fields needed for framing, routing,
// authentication, request processing, response control, or content handling.
define_lowercase_field_set!(
    pub(crate) const FORBIDDEN_TRAILER_FIELDS;
    fn is_common_forbidden_trailer;
    [
        "accept",
        "accept-charset",
        "accept-encoding",
        "accept-language",
        "age",
        "allow",
        "alt-svc",
        "alt-used",
        "authorization",
        "cache-control",
        "connection",
        "content-disposition",
        "content-encoding",
        "content-language",
        "content-length",
        "content-location",
        "content-range",
        "content-type",
        "cookie",
        "date",
        "early-data",
        "expect",
        "expires",
        "forwarded",
        "from",
        "host",
        "http2-settings",
        "if-match",
        "if-modified-since",
        "if-none-match",
        "if-range",
        "if-unmodified-since",
        "keep-alive",
        "last-modified",
        "location",
        "max-forwards",
        "pragma",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "range",
        "referer",
        "retry-after",
        "server",
        "set-cookie",
        "strict-transport-security",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "user-agent",
        "vary",
        "via",
        "warning",
        "www-authenticate",
    ]
);

// These response-only fields have definitions that permit response-trailer
// use, but they have no request-trailer meaning.
define_lowercase_field_set!(
    pub(crate) const FORBIDDEN_REQUEST_TRAILER_FIELDS;
    fn is_request_only_forbidden_trailer;
    [
        "accept-ranges",
        "authentication-info",
        "etag",
        "proxy-authentication-info",
    ]
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FieldProtocol {
    Http2,
    Http3,
}

impl FieldProtocol {
    pub(crate) fn from_version(version: Version) -> Option<Self> {
        match version {
            Version::HTTP_2 => Some(Self::Http2),
            Version::HTTP_3 => Some(Self::Http3),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Http2 => "HTTP/2",
            Self::Http3 => "HTTP/3",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FieldDirection {
    Request,
    Response,
}

impl FieldDirection {
    fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct H2H3FieldPolicy {
    protocol: FieldProtocol,
    direction: FieldDirection,
}

impl H2H3FieldPolicy {
    pub(crate) fn new(protocol: FieldProtocol, direction: FieldDirection) -> Self {
        Self {
            protocol,
            direction,
        }
    }

    pub(crate) fn for_version(version: Version, direction: FieldDirection) -> Option<Self> {
        FieldProtocol::from_version(version).map(|protocol| Self::new(protocol, direction))
    }

    pub(crate) fn validate_headers(self, headers: &HeaderMap) -> Result<(), AioductError> {
        self.validate_field_values(headers, "header")?;
        //= references/rfc/rfc9113.txt#section-8.2.2
        //# An endpoint MUST NOT generate an HTTP/2 message containing
        //# connection-specific header fields.  This includes the Connection
        //# header field and those listed as having connection-specific semantics
        //# in Section 7.6.1 of [HTTP] (that is, Proxy-Connection, Keep-Alive,
        //# Transfer-Encoding, and Upgrade).  Any message containing connection-
        //# specific header fields MUST be treated as malformed (Section 8.1.1).
        //
        //= references/rfc/rfc9114.txt#section-4.2
        //# An endpoint MUST NOT generate
        //# an HTTP/3 field section containing connection-specific fields; any
        //# message containing connection-specific fields MUST be treated as
        //# malformed.
        if let Some(name) = connection_specific_field(headers) {
            return Err(AioductError::InvalidHeader(format!(
                "{} {} header contains connection-specific field `{name}`",
                self.protocol.name(),
                self.direction.name(),
            )));
        }

        let te_values = headers.get_all(TE).iter().collect::<Vec<_>>();
        if te_values.is_empty() {
            return Ok(());
        }
        //= references/rfc/rfc9113.txt#section-8.2.2
        //# The only exception to this is the TE header field, which MAY be
        //# present in an HTTP/2 request; when it is, it MUST NOT contain any
        //# value other than "trailers".
        //
        //= references/rfc/rfc9114.txt#section-4.2
        //# The only exception to this is the TE header field, which MAY be
        //# present in an HTTP/3 request header; when it is, it MUST NOT contain
        //# any value other than "trailers".
        if self.direction == FieldDirection::Request
            && has_only_te_trailers(te_values.iter().copied())
        {
            return Ok(());
        }

        let message = if self.direction == FieldDirection::Request {
            format!(
                "{} request TE fields may contain only `trailers`",
                self.protocol.name()
            )
        } else {
            format!("{} responses must not contain `TE`", self.protocol.name())
        };
        Err(AioductError::InvalidHeader(message))
    }

    pub(crate) fn validate_trailers(
        self,
        status: Option<StatusCode>,
        trailers: &HeaderMap,
    ) -> Result<(), AioductError> {
        self.validate_field_values(trailers, "trailer")?;
        //= references/rfc/rfc9110.txt#section-15.2
        //# A 1xx response is terminated by the end of the header section; it
        //# cannot contain content or trailers.
        //
        //= references/rfc/rfc9110.txt#section-15.3.5
        //# A 204 response is terminated by the end of the header section; it
        //# cannot contain content or trailers.
        //
        //= references/rfc/rfc9110.txt#section-15.4.5
        //# A 304 response is terminated by the end of the header section; it
        //# cannot contain content or trailers.
        if self.direction == FieldDirection::Response
            && let Some(status) = status
            && (status.is_informational()
                || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED))
        {
            return Err(AioductError::InvalidHeader(format!(
                "{} {} responses must not contain trailers",
                self.protocol.name(),
                status
            )));
        }
        if let Some(name) = connection_specific_field(trailers) {
            return Err(AioductError::InvalidHeader(format!(
                "{} {} trailers contain connection-specific field `{name}`",
                self.protocol.name(),
                self.direction.name(),
            )));
        }
        if let Some(name) = trailers
            .keys()
            .find(|name| is_forbidden_trailer_field(self.direction, name))
        {
            return Err(AioductError::InvalidHeader(format!(
                "{} {} trailers contain forbidden field `{name}`",
                self.protocol.name(),
                self.direction.name(),
            )));
        }
        Ok(())
    }

    pub(crate) fn validate_field_values(
        self,
        headers: &HeaderMap,
        section: &str,
    ) -> Result<(), AioductError> {
        for (name, value) in headers {
            if !is_valid_h2_h3_field_name(name.as_str().as_bytes()) {
                return Err(AioductError::InvalidHeader(format!(
                    "{} {} {section} field `{name}` has an invalid name",
                    self.protocol.name(),
                    self.direction.name(),
                )));
            }
            if !is_valid_h2_h3_field_value(value.as_bytes()) {
                return Err(AioductError::InvalidHeader(format!(
                    "{} {} {section} field `{name}` contains prohibited characters",
                    self.protocol.name(),
                    self.direction.name(),
                )));
            }
            //= references/rfc/rfc9113.txt#section-8.2.1
            //# *  A field value MUST NOT start or end with an ASCII whitespace
            //#    character (ASCII SP or HTAB, 0x20 or 0x09).
            if matches!(value.as_bytes().first(), Some(b' ' | b'\t'))
                || matches!(value.as_bytes().last(), Some(b' ' | b'\t'))
            {
                return Err(AioductError::InvalidHeader(format!(
                    "{} {} {section} field `{name}` has leading or trailing whitespace",
                    self.protocol.name(),
                    self.direction.name(),
                )));
            }
        }
        Ok(())
    }
}

//= references/rfc/rfc9110.txt#section-6.5.1
//# A sender MUST NOT
//# generate a trailer field unless the sender knows the corresponding
//# header field name's definition permits the field to be sent in
//# trailers.
pub(crate) fn is_forbidden_trailer_field(direction: FieldDirection, name: &HeaderName) -> bool {
    // `HeaderName::as_str()` is guaranteed lowercase ASCII by `http::HeaderName`.
    let key = name.as_str();
    is_common_forbidden_trailer(key)
        || (direction == FieldDirection::Request && is_request_only_forbidden_trailer(key))
}

fn connection_specific_field(headers: &HeaderMap) -> Option<&HeaderName> {
    headers
        .keys()
        .find(|name| is_connection_specific_field(name.as_str()))
}

//= references/rfc/rfc9113.txt#section-8.2
//# Field names MUST be converted to lowercase when constructing an
//# HTTP/2 message.
//
//= references/rfc/rfc9113.txt#section-8.2.1
//# *  A field name MUST NOT contain characters in the ranges 0x00-0x20,
//#    0x41-0x5a, or 0x7f-0xff (all ranges inclusive).  This specifically
//#    excludes all non-visible ASCII characters, ASCII SP (0x20), and
//#    uppercase characters ('A' to 'Z', ASCII 0x41 to 0x5a).
//
//= references/rfc/rfc9113.txt#section-8.2.1
//# *  With the exception of pseudo-header fields (Section 8.3), which
//#    have a name that starts with a single colon, field names MUST NOT
//#    include a colon (ASCII COLON, 0x3a).
pub(crate) fn is_valid_h2_h3_field_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|byte| !matches!(byte, 0x00..=0x20 | 0x41..=0x5a | 0x7f..=0xff | b':'))
}

//= references/rfc/rfc9113.txt#section-8.2.1
//# *  A field value MUST NOT contain the zero value (ASCII NUL, 0x00),
//#    line feed (ASCII LF, 0x0a), or carriage return (ASCII CR, 0x0d) at
//#    any position.
pub(crate) fn is_valid_h2_h3_field_value(value: &[u8]) -> bool {
    !value.iter().any(|byte| matches!(byte, 0x00 | 0x0a | 0x0d))
}

pub(crate) fn has_only_te_trailers<'a>(
    values: impl IntoIterator<Item = &'a http::HeaderValue>,
) -> bool {
    values.into_iter().all(|value| {
        let mut tokens = value.as_bytes().split(|byte| *byte == b',').map(trim_ows);
        let Some(first) = tokens.next() else {
            return false;
        };
        !first.is_empty()
            && first.eq_ignore_ascii_case(b"trailers")
            && tokens.all(|token| !token.is_empty() && token.eq_ignore_ascii_case(b"trailers"))
    })
}

/// Concatenate multiple `Cookie` header fields into a single `; `-delimited
/// field per RFC 9113 §8.2.3 (and RFC 6265 §5.4 / RFC 9114 §4.2) before
/// handing headers to an HTTP/1.x connection or generic HTTP consumer.
//= references/rfc/rfc9113.txt#section-8.2.3
//# If there are multiple Cookie header fields after
//# decompression, these MUST be concatenated into a single octet string
//# using the two-octet delimiter of 0x3b, 0x20 (the ASCII string "; ")
//# before being passed into a non-HTTP/2 context, such as an HTTP/1.1
//# connection, or a generic HTTP server application.
pub(crate) fn concatenate_cookie_headers(headers: &mut HeaderMap) -> Result<(), AioductError> {
    let mut total_len: usize = 0;
    let mut count: usize = 0;
    let mut sensitive = false;
    for val in headers.get_all(COOKIE) {
        total_len = total_len.saturating_add(val.len());
        count += 1;
        sensitive |= val.is_sensitive();
    }
    if count <= 1 {
        return Ok(());
    }
    let sep_len = (count - 1).saturating_mul(2);
    let mut joined = BytesMut::with_capacity(total_len.saturating_add(sep_len));
    for (idx, val) in headers.get_all(COOKIE).iter().enumerate() {
        if idx > 0 {
            joined.extend_from_slice(b"; ");
        }
        joined.extend_from_slice(val.as_bytes());
    }
    let mut combined = HeaderValue::from_maybe_shared(joined.freeze()).map_err(|_| {
        AioductError::InvalidHeader("invalid concatenated Cookie header value".to_owned())
    })?;
    if sensitive {
        combined.set_sensitive(true);
    }
    headers.remove(COOKIE);
    headers.insert(COOKIE, combined);
    Ok(())
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ' | b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version};

    pub const FORBIDDEN_TRAILER_FIELDS: &[&str] = super::FORBIDDEN_TRAILER_FIELDS;
    pub const FORBIDDEN_REQUEST_TRAILER_FIELDS: &[&str] = super::FORBIDDEN_REQUEST_TRAILER_FIELDS;
    pub const CONNECTION_SPECIFIC_FIELDS: &[&str] = super::CONNECTION_SPECIFIC_FIELDS;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FuzzFieldProtocol {
        Http2,
        Http3,
    }

    impl From<FuzzFieldProtocol> for super::FieldProtocol {
        fn from(value: FuzzFieldProtocol) -> Self {
            match value {
                FuzzFieldProtocol::Http2 => Self::Http2,
                FuzzFieldProtocol::Http3 => Self::Http3,
            }
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FuzzFieldDirection {
        Request,
        Response,
    }

    impl From<FuzzFieldDirection> for super::FieldDirection {
        fn from(value: FuzzFieldDirection) -> Self {
            match value {
                FuzzFieldDirection::Request => Self::Request,
                FuzzFieldDirection::Response => Self::Response,
            }
        }
    }

    pub fn validate_headers(
        protocol: FuzzFieldProtocol,
        direction: FuzzFieldDirection,
        headers: &HeaderMap,
    ) -> Result<(), String> {
        super::H2H3FieldPolicy::new(protocol.into(), direction.into())
            .validate_headers(headers)
            .map_err(|e| e.to_string())
    }

    pub fn validate_headers_for_version(
        version: Version,
        direction: FuzzFieldDirection,
        headers: &HeaderMap,
    ) -> Option<Result<(), String>> {
        super::H2H3FieldPolicy::for_version(version, direction.into())
            .map(|policy| policy.validate_headers(headers).map_err(|e| e.to_string()))
    }

    pub fn validate_trailers(
        protocol: FuzzFieldProtocol,
        direction: FuzzFieldDirection,
        status: Option<StatusCode>,
        trailers: &HeaderMap,
    ) -> Result<(), String> {
        super::H2H3FieldPolicy::new(protocol.into(), direction.into())
            .validate_trailers(status, trailers)
            .map_err(|e| e.to_string())
    }

    pub fn is_forbidden_trailer_field(direction: FuzzFieldDirection, name: &HeaderName) -> bool {
        super::is_forbidden_trailer_field(direction.into(), name)
    }

    pub fn is_valid_h2_h3_field_name(name: &[u8]) -> bool {
        super::is_valid_h2_h3_field_name(name)
    }

    pub fn is_valid_h2_h3_field_value(value: &[u8]) -> bool {
        super::is_valid_h2_h3_field_value(value)
    }

    pub fn has_only_te_trailers<'a>(values: impl IntoIterator<Item = &'a HeaderValue>) -> bool {
        super::has_only_te_trailers(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    struct TrailerCase {
        name: &'static str,
        request_allowed: bool,
        response_allowed: bool,
    }

    const TRAILER_CASES: &[TrailerCase] = &[
        TrailerCase {
            name: "allow",
            request_allowed: false,
            response_allowed: false,
        },
        TrailerCase {
            name: "content-language",
            request_allowed: false,
            response_allowed: false,
        },
        TrailerCase {
            name: "last-modified",
            request_allowed: false,
            response_allowed: false,
        },
        TrailerCase {
            name: "accept-ranges",
            request_allowed: false,
            response_allowed: true,
        },
        TrailerCase {
            name: "authentication-info",
            request_allowed: false,
            response_allowed: true,
        },
        TrailerCase {
            name: "etag",
            request_allowed: false,
            response_allowed: true,
        },
        TrailerCase {
            name: "expires",
            request_allowed: false,
            response_allowed: false,
        },
        TrailerCase {
            name: "proxy-authentication-info",
            request_allowed: false,
            response_allowed: true,
        },
        TrailerCase {
            name: "x-safe-extension",
            request_allowed: true,
            response_allowed: true,
        },
        TrailerCase {
            name: "alt-svc",
            request_allowed: false,
            response_allowed: false,
        },
        TrailerCase {
            name: "alt-used",
            request_allowed: false,
            response_allowed: false,
        },
        TrailerCase {
            name: "forwarded",
            request_allowed: false,
            response_allowed: false,
        },
        TrailerCase {
            name: "pragma",
            request_allowed: false,
            response_allowed: false,
        },
        TrailerCase {
            name: "server",
            request_allowed: false,
            response_allowed: false,
        },
        TrailerCase {
            name: "via",
            request_allowed: false,
            response_allowed: false,
        },
    ];

    //= references/rfc/rfc9110.txt#section-6.5.1
    //= type=test
    //# A sender MUST NOT
    //# generate a trailer field unless the sender knows the corresponding
    //# header field name's definition permits the field to be sent in
    //# trailers.
    #[test]
    fn trailer_policy_is_protocol_consistent_and_direction_aware() {
        for protocol in [FieldProtocol::Http2, FieldProtocol::Http3] {
            for case in TRAILER_CASES {
                let mut trailers = HeaderMap::new();
                trailers.insert(
                    HeaderName::from_static(case.name),
                    HeaderValue::from_static("value"),
                );
                for (direction, allowed) in [
                    (FieldDirection::Request, case.request_allowed),
                    (FieldDirection::Response, case.response_allowed),
                ] {
                    let result = H2H3FieldPolicy::new(protocol, direction).validate_trailers(
                        (direction == FieldDirection::Response).then_some(StatusCode::OK),
                        &trailers,
                    );
                    assert_eq!(
                        result.is_ok(),
                        allowed,
                        "unexpected {protocol:?} {direction:?} result for {}: {result:?}",
                        case.name
                    );
                }
            }
        }
    }

    #[test]
    fn forbidden_trailer_tables_are_sorted_and_match_fast_lookups() {
        for table in [FORBIDDEN_TRAILER_FIELDS, FORBIDDEN_REQUEST_TRAILER_FIELDS] {
            for pair in table.windows(2) {
                assert!(
                    pair[0] < pair[1],
                    "forbidden trailer table must stay strictly sorted: {:?} >= {:?}",
                    pair[0],
                    pair[1]
                );
            }
            for &entry in table {
                assert!(
                    entry.bytes().all(|b| !b.is_ascii_uppercase()),
                    "forbidden trailer entry must be lowercase: {entry}"
                );
                let name = HeaderName::from_static(entry);
                let in_common = FORBIDDEN_TRAILER_FIELDS.contains(&entry);
                assert_eq!(
                    is_forbidden_trailer_field(FieldDirection::Response, &name),
                    in_common,
                    "response trailer mismatch for {entry}"
                );
                assert!(is_forbidden_trailer_field(FieldDirection::Request, &name));
            }
        }
        for allowed in [
            "grpc-status",
            "grpc-message",
            "x-checksum-sha256",
            "server-timing",
            "x-custom-trailer",
            "accept-patch",
            "content-md5",
        ] {
            let name = HeaderName::from_static(allowed);
            assert!(!is_forbidden_trailer_field(FieldDirection::Request, &name));
            assert!(!is_forbidden_trailer_field(FieldDirection::Response, &name));
        }
        for &field in CONNECTION_SPECIFIC_FIELDS {
            assert!(is_connection_specific_field(field));
            assert!(is_connection_specific_field(&field.to_ascii_uppercase()));
            assert!(is_connection_specific_lowercase_bytes(field.as_bytes()));
        }
        assert!(!is_connection_specific_field("content-type"));
        assert!(!is_connection_specific_field("content-length"));
        assert!(!is_connection_specific_lowercase_bytes(b"content-type"));
        assert!(!is_connection_specific_lowercase_bytes(b"content-length"));
    }

    #[test]
    fn trailer_only_restrictions_do_not_reject_regular_headers() {
        for protocol in [FieldProtocol::Http2, FieldProtocol::Http3] {
            for direction in [FieldDirection::Request, FieldDirection::Response] {
                for case in TRAILER_CASES {
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        HeaderName::from_static(case.name),
                        HeaderValue::from_static("value"),
                    );
                    H2H3FieldPolicy::new(protocol, direction)
                        .validate_headers(&headers)
                        .unwrap_or_else(|error| {
                            panic!(
                                "rejected {protocol:?} {direction:?} header {}: {error}",
                                case.name
                            )
                        });
                }
            }
        }
    }

    #[test]
    fn http2_settings_is_connection_specific_for_h2_and_h3() {
        let mut headers = HeaderMap::new();
        headers.insert("http2-settings", HeaderValue::from_static("settings"));

        for protocol in [FieldProtocol::Http2, FieldProtocol::Http3] {
            for direction in [FieldDirection::Request, FieldDirection::Response] {
                let error = H2H3FieldPolicy::new(protocol, direction)
                    .validate_headers(&headers)
                    .unwrap_err();
                assert!(error.to_string().contains("connection-specific"), "{error}");
            }
        }
    }

    //= references/rfc/rfc9113.txt#section-8.2.2
    //= type=test
    //# An endpoint MUST NOT generate an HTTP/2 message containing
    //# connection-specific header fields.  This includes the Connection
    //# header field and those listed as having connection-specific semantics
    //# in Section 7.6.1 of [HTTP] (that is, Proxy-Connection, Keep-Alive,
    //# Transfer-Encoding, and Upgrade).  Any message containing connection-
    //# specific header fields MUST be treated as malformed (Section 8.1.1).
    //
    //= references/rfc/rfc9114.txt#section-4.2
    //= type=test
    //# An endpoint MUST NOT generate
    //# an HTTP/3 field section containing connection-specific fields; any
    //# message containing connection-specific fields MUST be treated as
    //# malformed.
    #[test]
    fn connection_specific_fields_are_rejected_in_h2_and_h3_headers_and_trailers() {
        for field in CONNECTION_SPECIFIC_FIELDS {
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static(field),
                HeaderValue::from_static("value"),
            );
            for protocol in [FieldProtocol::Http2, FieldProtocol::Http3] {
                for direction in [FieldDirection::Request, FieldDirection::Response] {
                    let policy = H2H3FieldPolicy::new(protocol, direction);
                    let header_err = policy.validate_headers(&headers).unwrap_err();
                    assert!(
                        header_err.to_string().contains("connection-specific"),
                        "{protocol:?} {direction:?} header {field}: {header_err}"
                    );
                    let trailer_err = policy
                        .validate_trailers(
                            (direction == FieldDirection::Response).then_some(StatusCode::OK),
                            &headers,
                        )
                        .unwrap_err();
                    assert!(
                        trailer_err.to_string().contains("connection-specific"),
                        "{protocol:?} {direction:?} trailer {field}: {trailer_err}"
                    );
                }
            }
        }
    }

    //= references/rfc/rfc9113.txt#section-8.2.2
    //= type=test
    //# The only exception to this is the TE header field, which MAY be
    //# present in an HTTP/2 request; when it is, it MUST NOT contain any
    //# value other than "trailers".
    //
    //= references/rfc/rfc9114.txt#section-4.2
    //= type=test
    //# The only exception to this is the TE header field, which MAY be
    //# present in an HTTP/3 request header; when it is, it MUST NOT contain
    //# any value other than "trailers".
    #[test]
    fn te_header_policy_enforces_trailers_only_in_requests_and_forbids_responses() {
        for protocol in [FieldProtocol::Http2, FieldProtocol::Http3] {
            let req_policy = H2H3FieldPolicy::new(protocol, FieldDirection::Request);
            let resp_policy = H2H3FieldPolicy::new(protocol, FieldDirection::Response);

            // Allowed in requests: exact "trailers", case-insensitive "Trailers", and repeated "trailers".
            for valid_values in [
                vec!["trailers"],
                vec!["Trailers"],
                vec!["trailers", "trailers"],
                vec!["trailers, trailers"],
            ] {
                let mut headers = HeaderMap::new();
                for value in &valid_values {
                    headers.append(TE, HeaderValue::from_static(value));
                }
                req_policy.validate_headers(&headers).unwrap_or_else(|err| {
                    panic!("{protocol:?} rejected valid request TE {valid_values:?}: {err}")
                });
                // Responses MUST NEVER contain TE, even with "trailers".
                assert!(
                    resp_policy.validate_headers(&headers).is_err(),
                    "{protocol:?} accepted response TE {valid_values:?}"
                );
            }

            // Rejected in requests: empty, non-trailers coding, mixed list, trailing/leading comma,
            // weighted trailers, multiple TE headers where one is invalid, or surrounding OWS.
            for invalid_values in [
                vec![""],
                vec!["gzip"],
                vec!["deflate"],
                vec!["trailers, deflate"],
                vec!["deflate, trailers"],
                vec!["trailers,"],
                vec![",trailers"],
                vec!["trailers;q=0.5"],
                vec!["trailers", "deflate"],
                vec!["trailers", ""],
                vec![" trailers"],
                vec!["trailers\t"],
            ] {
                let mut headers = HeaderMap::new();
                for value in &invalid_values {
                    headers.append(TE, HeaderValue::from_static(value));
                }
                assert!(
                    req_policy.validate_headers(&headers).is_err(),
                    "{protocol:?} accepted invalid request TE {invalid_values:?}"
                );
            }
        }
    }

    //= references/rfc/rfc9113.txt#section-8.2
    //= type=test
    //# Field names MUST be converted to lowercase when constructing an
    //# HTTP/2 message.
    //
    //= references/rfc/rfc9113.txt#section-8.2.1
    //= type=test
    //# *  A field name MUST NOT contain characters in the ranges 0x00-0x20,
    //#    0x41-0x5a, or 0x7f-0xff (all ranges inclusive).  This specifically
    //#    excludes all non-visible ASCII characters, ASCII SP (0x20), and
    //#    uppercase characters ('A' to 'Z', ASCII 0x41 to 0x5a).
    //
    //= references/rfc/rfc9113.txt#section-8.2.1
    //= type=test
    //# *  With the exception of pseudo-header fields (Section 8.3), which
    //#    have a name that starts with a single colon, field names MUST NOT
    //#    include a colon (ASCII COLON, 0x3a).
    #[test]
    fn field_name_validation_rejects_uppercase_control_and_colon() {
        // http::HeaderName converts uppercase ASCII to lowercase and rejects pseudo-headers.
        let normalized = HeaderName::from_bytes(b"X-Custom-Header").unwrap();
        assert_eq!(normalized.as_str(), "x-custom-header");
        assert!(is_valid_h2_h3_field_name(normalized.as_str().as_bytes()));
        assert!(HeaderName::from_bytes(b":path").is_err());

        for invalid in [
            b"".as_slice(),
            b"X-Upper",
            b"bad name",
            b"bad\x00name",
            b"bad\x1fname",
            b"bad\x7fname",
            b"bad\x80name",
            b"bad\xffname",
            b":authority",
            b"foo:bar",
        ] {
            assert!(
                !is_valid_h2_h3_field_name(invalid),
                "accepted invalid field name {invalid:?}"
            );
        }
    }

    //= references/rfc/rfc9113.txt#section-8.2.1
    //= type=test
    //# *  A field value MUST NOT contain the zero value (ASCII NUL, 0x00),
    //#    line feed (ASCII LF, 0x0a), or carriage return (ASCII CR, 0x0d) at
    //#    any position.
    //
    //= references/rfc/rfc9113.txt#section-8.2.1
    //= type=test
    //# *  A field value MUST NOT start or end with an ASCII whitespace
    //#    character (ASCII SP or HTAB, 0x20 or 0x09).
    #[test]
    fn field_value_validation_rejects_nul_cr_lf_and_surrounding_ows() {
        for forbidden in [b"a\x00b".as_slice(), b"a\nb", b"a\rb", b"\x00", b"\r\n"] {
            assert!(
                !is_valid_h2_h3_field_value(forbidden),
                "accepted forbidden field value {forbidden:?}"
            );
            assert!(HeaderValue::from_bytes(forbidden).is_err());
        }
        assert!(is_valid_h2_h3_field_value(b"valid value\twith inner ows"));

        for protocol in [FieldProtocol::Http2, FieldProtocol::Http3] {
            for direction in [FieldDirection::Request, FieldDirection::Response] {
                let policy = H2H3FieldPolicy::new(protocol, direction);
                for padded in [
                    b" leading".as_slice(),
                    b"\tleading",
                    b"trailing ",
                    b"trailing\t",
                ] {
                    let mut headers = HeaderMap::new();
                    headers.insert("x-test", HeaderValue::from_bytes(padded).unwrap());
                    assert!(
                        policy.validate_headers(&headers).is_err(),
                        "{protocol:?} {direction:?} accepted padded header {padded:?}"
                    );
                    assert!(
                        policy
                            .validate_trailers(
                                (direction == FieldDirection::Response).then_some(StatusCode::OK),
                                &headers,
                            )
                            .is_err(),
                        "{protocol:?} {direction:?} accepted padded trailer {padded:?}"
                    );
                }
            }
        }
    }

    //= references/rfc/rfc9110.txt#section-15.2
    //= type=test
    //# A 1xx response is terminated by the end of the header section; it
    //# cannot contain content or trailers.
    //
    //= references/rfc/rfc9110.txt#section-15.3.5
    //= type=test
    //# A 204 response is terminated by the end of the header section; it
    //# cannot contain content or trailers.
    //
    //= references/rfc/rfc9110.txt#section-15.4.5
    //= type=test
    //# A 304 response is terminated by the end of the header section; it
    //# cannot contain content or trailers.
    #[test]
    fn h2_and_h3_reject_trailers_on_1xx_204_and_304_responses() {
        for protocol in [FieldProtocol::Http2, FieldProtocol::Http3] {
            let policy = H2H3FieldPolicy::new(protocol, FieldDirection::Response);
            for status in [
                StatusCode::CONTINUE,
                StatusCode::EARLY_HINTS,
                StatusCode::NO_CONTENT,
                StatusCode::NOT_MODIFIED,
            ] {
                let mut trailers = HeaderMap::new();
                trailers.insert("x-checksum", HeaderValue::from_static("sha256=abc"));
                let err = policy
                    .validate_trailers(Some(status), &trailers)
                    .unwrap_err();
                assert!(
                    err.to_string().contains("must not contain trailers"),
                    "{protocol:?} {status}: {err}"
                );
            }
        }
    }

    //= references/rfc/rfc9113.txt#section-8.2.3
    //= type=test
    //# If there are multiple Cookie header fields after
    //# decompression, these MUST be concatenated into a single octet string
    //# using the two-octet delimiter of 0x3b, 0x20 (the ASCII string "; ")
    //# before being passed into a non-HTTP/2 context, such as an HTTP/1.1
    //# connection, or a generic HTTP server application.
    #[test]
    fn concatenate_cookie_headers_joins_multiple_fields_and_preserves_sensitivity() {
        let mut empty = HeaderMap::new();
        concatenate_cookie_headers(&mut empty).unwrap();
        assert!(!empty.contains_key(COOKIE));

        let mut single = HeaderMap::new();
        let mut single_val = HeaderValue::from_static("a=1");
        single_val.set_sensitive(true);
        single.insert(COOKIE, single_val);
        concatenate_cookie_headers(&mut single).unwrap();
        assert_eq!(single.get_all(COOKIE).iter().count(), 1);
        assert_eq!(single[COOKIE], "a=1");
        assert!(single[COOKIE].is_sensitive());

        let mut multi = HeaderMap::new();
        multi.append(COOKIE, HeaderValue::from_static("a=1"));
        let mut secret = HeaderValue::from_static("sid=secret");
        secret.set_sensitive(true);
        multi.append(COOKIE, secret);
        multi.append(COOKIE, HeaderValue::from_static("c=3"));
        concatenate_cookie_headers(&mut multi).unwrap();
        assert_eq!(multi.get_all(COOKIE).iter().count(), 1);
        assert_eq!(multi[COOKIE], "a=1; sid=secret; c=3");
        assert!(multi[COOKIE].is_sensitive());

        let mut non_sensitive = HeaderMap::new();
        non_sensitive.append(COOKIE, HeaderValue::from_static("x=1"));
        non_sensitive.append(COOKIE, HeaderValue::from_static("y=2"));
        concatenate_cookie_headers(&mut non_sensitive).unwrap();
        assert_eq!(non_sensitive.get_all(COOKIE).iter().count(), 1);
        assert_eq!(non_sensitive[COOKIE], "x=1; y=2");
        assert!(!non_sensitive[COOKIE].is_sensitive());
    }
}
