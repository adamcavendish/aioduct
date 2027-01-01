#![forbid(unsafe_code)]

#[cfg(all(test, not(target_arch = "wasm32")))]
use std::pin::Pin;
#[cfg(all(test, not(target_arch = "wasm32")))]
use std::task::{Context, Poll};

#[cfg(all(test, not(target_arch = "wasm32")))]
use bytes::{Buf, Bytes};
use http::header::{CONTENT_LENGTH, HeaderMap, HeaderValue, TRANSFER_ENCODING};
#[cfg(all(test, not(target_arch = "wasm32")))]
use http_body::Body;
#[cfg(all(test, not(target_arch = "wasm32")))]
use http_body::Frame;

use crate::error::AioductError;

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ' | b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

/// HTTP/1.0 persistence is opt-in. A close option always wins (RFC 9112 §9.3).
///
/// Note on the Hyper HTTP/1.1 client boundary (RFC 9112 §6.3): Hyper removes
/// `Content-Length` from HTTP/1.1 responses carrying `Transfer-Encoding: chunked`
/// before constructing `http::Response` and decodes with chunked framing while
/// keeping `keep_alive` enabled. Accordingly, the `TRANSFER_ENCODING` +
/// `CONTENT_LENGTH` check below acts as defense-in-depth for synthetic or
/// non-Hyper header maps; aioduct does not re-parse raw HTTP/1.1 response heads
/// ahead of Hyper to reject or force-close such responses.
pub(crate) fn connection_close(version: http::Version, headers: &HeaderMap) -> bool {
    if version == http::Version::HTTP_09 {
        return true;
    }
    //= references/rfc/rfc9112.txt#section-6.1
    //# A server or client that receives an HTTP/1.0 message containing a
    //# Transfer-Encoding header field MUST treat the message as if the
    //# framing is faulty, even if a Content-Length is present, and close the
    //# connection after processing the message.
    if version == http::Version::HTTP_10 && headers.contains_key(TRANSFER_ENCODING) {
        return true;
    }
    //= references/rfc/rfc9112.txt#section-6.3
    //# 3.  If a message is received with both a Transfer-Encoding and a
    //#     Content-Length header field, the Transfer-Encoding overrides the
    //#     Content-Length.  Such a message might indicate an attempt to
    //#     perform request smuggling (Section 11.2) or response splitting
    //#     (Section 11.1) and ought to be handled as an error.
    if headers.contains_key(TRANSFER_ENCODING) && headers.contains_key(CONTENT_LENGTH) {
        return true;
    }
    //= references/rfc/rfc9112.txt#section-9.3
    //# A recipient determines whether a connection is persistent or not
    //# based on the protocol version and Connection header field
    //# (Section 7.6.1 of [HTTP]) in the most recently received message, if
    //# any:
    //#
    //# *  If the "close" connection option is present (Section 9.6), the
    //#    connection will not persist after the current response; else,
    //#
    //# *  If the received protocol is HTTP/1.1 (or later), the connection
    //#    will persist after the current response; else,
    //#
    //# *  If the received protocol is HTTP/1.0, the "keep-alive" connection
    //#    option is present, either the recipient is not a proxy or the
    //#    message is a response, and the recipient wishes to honor the
    //#    HTTP/1.0 "keep-alive" mechanism, the connection will persist after
    //#    the current response; otherwise,
    //#
    //# *  The connection will close after the current response.
    let mut keep_alive = version != http::Version::HTTP_10;
    for token in headers
        .get_all(http::header::CONNECTION)
        .iter()
        .flat_map(|field| field.as_bytes().split(|&byte| byte == b','))
    {
        let token = trim_ows(token);
        if token.eq_ignore_ascii_case(b"close") {
            return true;
        }
        keep_alive |= token.eq_ignore_ascii_case(b"keep-alive");
    }
    !keep_alive
}

pub(crate) fn normalize_content_length(
    headers: &mut HeaderMap,
    context: &str,
) -> Result<Option<u64>, AioductError> {
    let parsed = parse_content_length(headers, context)?;

    let Some(length) = parsed else {
        return Ok(None);
    };
    headers.remove(CONTENT_LENGTH);
    headers.insert(
        CONTENT_LENGTH,
        HeaderValue::try_from(length.to_string()).map_err(|error| {
            AioductError::InvalidHeader(format!(
                "invalid normalized {context} Content-Length: {error}"
            ))
        })?,
    );
    Ok(Some(length))
}

pub(crate) fn parse_content_length(
    headers: &HeaderMap,
    context: &str,
) -> Result<Option<u64>, AioductError> {
    //= references/rfc/rfc9112.txt#section-6.3
    //# 5.  If a message is received without Transfer-Encoding and with an
    //#     invalid Content-Length header field, then the message framing is
    //#     invalid and the recipient MUST treat it as an unrecoverable
    //#     error, unless the field value can be successfully parsed as a
    //#     comma-separated list (Section 5.6.1 of [HTTP]), all values in the
    //#     list are valid, and all values in the list are the same (in which
    //#     case, the message is processed with that single value used as the
    //#     Content-Length field value).
    let mut parsed = None;
    for value in headers.get_all(CONTENT_LENGTH) {
        let value = value.to_str().map_err(|error| {
            AioductError::InvalidHeader(format!("invalid {context} Content-Length: {error}"))
        })?;
        for item in value.split(',') {
            let item = item.trim_matches([' ', '\t']);
            if item.is_empty() || !item.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(AioductError::InvalidHeader(format!(
                    "invalid {context} Content-Length `{value}`"
                )));
            }
            let length = item.parse::<u64>().map_err(|_| {
                AioductError::InvalidHeader(format!("invalid {context} Content-Length `{value}`"))
            })?;
            if parsed.is_some_and(|previous| previous != length) {
                return Err(AioductError::InvalidHeader(format!(
                    "conflicting {context} Content-Length field values"
                )));
            }
            parsed = Some(length);
        }
    }

    Ok(parsed)
}

pub(crate) fn known_h1_content_length(headers: &HeaderMap) -> Option<u64> {
    //= references/rfc/rfc9112.txt#section-6.3
    //# 3.  If a message is received with both a Transfer-Encoding and a
    //#     Content-Length header field, the Transfer-Encoding overrides the
    //#     Content-Length.  Such a message might indicate an attempt to
    //#     perform request smuggling (Section 11.2) or response splitting
    //#     (Section 11.1) and ought to be handled as an error.
    if headers.contains_key(TRANSFER_ENCODING) {
        return None;
    }
    parse_content_length(headers, "request").ok().flatten()
}

pub(crate) fn response_content_length(headers: &HeaderMap) -> Option<u64> {
    if headers.contains_key(TRANSFER_ENCODING) {
        return None;
    }
    parse_content_length(headers, "response").ok().flatten()
}

pub(crate) fn validate_response_content_length(
    request_method: &http::Method,
    status: http::StatusCode,
    headers: &mut HeaderMap,
    context: &str,
) -> Result<Option<u64>, AioductError> {
    //= references/rfc/rfc9112.txt#section-6.3
    //# 2.  Any 2xx (Successful) response to a CONNECT request implies that
    //#     the connection will become a tunnel immediately after the empty
    //#     line that concludes the header fields.  A client MUST ignore any
    //#     Content-Length or Transfer-Encoding header fields received in
    //#     such a message.
    //
    //= references/rfc/rfc9110.txt#section-9.3.6
    //# A server MUST NOT send any Transfer-Encoding or Content-Length header
    //# fields in a 2xx (Successful) response to CONNECT.  A client MUST
    //# ignore any Content-Length or Transfer-Encoding header fields received
    //# in a successful response to CONNECT.
    if *request_method == http::Method::CONNECT && status.is_success() {
        headers.remove(CONTENT_LENGTH);
        headers.remove(TRANSFER_ENCODING);
        return Ok(None);
    }

    let length = normalize_content_length(headers, context)?;
    if length.is_some() && (status.is_informational() || status == http::StatusCode::NO_CONTENT) {
        return Err(AioductError::InvalidHeader(format!(
            "{context} response must not contain Content-Length for {request_method} {status}"
        )));
    }
    if status == http::StatusCode::RESET_CONTENT && length.is_some_and(|length| length != 0) {
        return Err(AioductError::InvalidHeader(format!(
            "{context} 205 response Content-Length must be zero"
        )));
    }
    Ok(length)
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BodyLengthValidator {
    expected: Option<u64>,
    seen: u64,
    finished: bool,
}

impl BodyLengthValidator {
    pub(crate) fn from_expected(expected: Option<u64>) -> Self {
        Self {
            expected,
            seen: 0,
            finished: false,
        }
    }

    pub(crate) fn exact(expected: u64) -> Self {
        Self::from_expected(Some(expected))
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) const fn expected(&self) -> Option<u64> {
        self.expected
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) const fn remaining(&self) -> Option<u64> {
        match self.expected {
            Some(expected) => Some(expected.saturating_sub(self.seen)),
            None => None,
        }
    }

    pub(crate) fn record(&mut self, count: usize, context: &str) -> Result<(), AioductError> {
        let count = u64::try_from(count)
            .map_err(|_| AioductError::InvalidHeader(format!("{context} body length overflow")))?;
        self.seen = self.seen.checked_add(count).ok_or_else(|| {
            AioductError::InvalidHeader(format!("{context} body length overflow"))
        })?;
        if let Some(expected) = self.expected
            && self.seen > expected
        {
            return Err(AioductError::InvalidHeader(format!(
                "{context} body exceeds Content-Length {expected}"
            )));
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self, context: &str) -> Result<(), AioductError> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        //= references/rfc/rfc9112.txt#section-6.3
        //# 6.  If a valid Content-Length header field is present without
        //#     Transfer-Encoding, its decimal value defines the expected message
        //#     body length in octets.  If the sender closes the connection or
        //#     the recipient times out before the indicated number of octets are
        //#     received, the recipient MUST consider the message to be
        //#     incomplete and close the connection.
        if let Some(expected) = self.expected
            && self.seen != expected
        {
            return Err(AioductError::InvalidHeader(format!(
                "{context} body ended after {} bytes but Content-Length is {expected}",
                self.seen
            )));
        }
        Ok(())
    }

    pub(crate) fn is_end_stream(&self, inner_is_end_stream: bool) -> bool {
        self.finished
            || (inner_is_end_stream && self.expected.is_none_or(|expected| expected == self.seen))
    }

    pub(crate) fn size_hint(&self, inner: http_body::SizeHint) -> http_body::SizeHint {
        if self.finished {
            return http_body::SizeHint::with_exact(0);
        }
        self.expected
            .map(|expected| http_body::SizeHint::with_exact(expected.saturating_sub(self.seen)))
            .unwrap_or(inner)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pin_project_lite::pin_project! {
    pub(crate) struct ContentLengthBody<B> {
        #[pin]
        inner: B,
        validator: BodyLengthValidator,
        context: &'static str,
        terminal: bool,
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl<B> ContentLengthBody<B>
where
    B: Body<Data = Bytes, Error = AioductError>,
{
    pub(crate) fn new(
        inner: B,
        expected: u64,
        context: &'static str,
    ) -> Result<Self, AioductError> {
        if let Some(exact) = inner.size_hint().exact()
            && exact != expected
        {
            return Err(AioductError::InvalidHeader(format!(
                "{context} body length {exact} does not match Content-Length {expected}"
            )));
        }
        Ok(Self {
            inner,
            validator: BodyLengthValidator::exact(expected),
            context,
            terminal: false,
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl<B> Body for ContentLengthBody<B>
where
    B: Body<Data = Bytes, Error = AioductError>,
{
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if *this.terminal {
            return Poll::Ready(None);
        }
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => {
                    if let Err(error) = this.validator.record(data.remaining(), this.context) {
                        *this.terminal = true;
                        return Poll::Ready(Some(Err(error)));
                    }
                    Poll::Ready(Some(Ok(Frame::data(data))))
                }
                Err(frame) => match frame.into_trailers() {
                    Ok(trailers) => {
                        if let Err(error) = this.validator.finish(this.context) {
                            *this.terminal = true;
                            return Poll::Ready(Some(Err(error)));
                        }
                        Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                    }
                    Err(_) => {
                        *this.terminal = true;
                        Poll::Ready(Some(Err(AioductError::Unsupported(
                            "unsupported request body frame".into(),
                        ))))
                    }
                },
            },
            Poll::Ready(Some(Err(error))) => {
                *this.terminal = true;
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                *this.terminal = true;
                match this.validator.finish(this.context) {
                    Ok(()) => Poll::Ready(None),
                    Err(error) => Poll::Ready(Some(Err(error))),
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminal || self.validator.is_end_stream(self.inner.is_end_stream())
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.validator.size_hint(self.inner.size_hint())
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use http::{HeaderMap, Method, StatusCode, Version};

    use super::BodyLengthValidator;
    use crate::AioductError;

    pub fn connection_close(version: Version, headers: &HeaderMap) -> bool {
        super::connection_close(version, headers)
    }

    pub fn parse_content_length(
        headers: &HeaderMap,
        context: &str,
    ) -> Result<Option<u64>, AioductError> {
        super::parse_content_length(headers, context)
    }

    pub fn normalize_content_length(
        headers: &mut HeaderMap,
        context: &str,
    ) -> Result<Option<u64>, AioductError> {
        super::normalize_content_length(headers, context)
    }

    pub fn known_h1_content_length(headers: &HeaderMap) -> Option<u64> {
        super::known_h1_content_length(headers)
    }

    pub fn response_content_length(headers: &HeaderMap) -> Option<u64> {
        super::response_content_length(headers)
    }

    pub fn validate_response_content_length(
        request_method: &Method,
        status: StatusCode,
        headers: &mut HeaderMap,
        context: &str,
    ) -> Result<Option<u64>, AioductError> {
        super::validate_response_content_length(request_method, status, headers, context)
    }

    pub fn check_body_length_validator(
        expected: Option<u64>,
        chunks: &[usize],
    ) -> Result<(), String> {
        let mut validator = BodyLengthValidator::from_expected(expected);
        let mut total: u64 = 0;
        for &chunk in chunks {
            let record_res = validator.record(chunk, "fuzz");
            let Some(next_total) = u64::try_from(chunk).ok().and_then(|c| total.checked_add(c))
            else {
                if record_res.is_ok() {
                    return Err("validator missed u64 overflow".to_owned());
                }
                return Ok(());
            };
            total = next_total;
            if let Some(exp) = expected
                && total > exp
            {
                if record_res.is_ok() {
                    return Err(format!(
                        "validator accepted {total} bytes exceeding expected {exp}"
                    ));
                }
                return Ok(());
            }
            if record_res.is_err() {
                return Err(format!("validator rejected valid chunk: {record_res:?}"));
            }
            let hint = validator.size_hint(http_body::SizeHint::new());
            if let Some(exp) = expected
                && hint.exact() != Some(exp - total)
            {
                return Err("validator size_hint mismatch".to_owned());
            }
        }
        let finish_res = validator.finish("fuzz");
        match expected {
            Some(exp) if total != exp => {
                if finish_res.is_ok() {
                    return Err(format!(
                        "validator finished cleanly at {total} != expected {exp}"
                    ));
                }
            }
            _ => {
                if finish_res.is_err() {
                    return Err(format!("validator rejected exact finish: {finish_res:?}"));
                }
            }
        }
        if !validator.is_end_stream(false) {
            return Err("validator not end_stream after finish".to_owned());
        }
        if validator.finish("fuzz").is_err() {
            return Err("validator second finish was not idempotent".to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_arch = "wasm32"))]
    use http_body_util::BodyExt as _;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(CONTENT_LENGTH, HeaderValue::try_from(*value).unwrap());
        }
        headers
    }

    //= references/rfc/rfc9112.txt#section-9.3
    //= type=test
    //# A recipient determines whether a connection is persistent or not
    //# based on the protocol version and Connection header field
    //# (Section 7.6.1 of [HTTP]) in the most recently received message, if
    //# any:
    //#
    //# *  If the "close" connection option is present (Section 9.6), the
    //#    connection will not persist after the current response; else,
    //#
    //# *  If the received protocol is HTTP/1.1 (or later), the connection
    //#    will persist after the current response; else,
    //#
    //# *  If the received protocol is HTTP/1.0, the "keep-alive" connection
    //#    option is present, either the recipient is not a proxy or the
    //#    message is a response, and the recipient wishes to honor the
    //#    HTTP/1.0 "keep-alive" mechanism, the connection will persist after
    //#    the current response; otherwise,
    //#
    //# *  The connection will close after the current response.
    #[test]
    fn persistence_uses_the_http_version_and_all_connection_options() {
        use http::{Version, header::CONNECTION};
        let mut headers = HeaderMap::new();
        assert!(connection_close(Version::HTTP_10, &headers));
        assert!(!connection_close(Version::HTTP_11, &headers));
        headers.append(CONNECTION, HeaderValue::from_static("x, Keep-Alive"));
        assert!(!connection_close(Version::HTTP_10, &headers));
        assert!(connection_close(Version::HTTP_09, &headers));

        // Non-matching tokens with "close" as a substring must not trigger close.
        let mut non_close = HeaderMap::new();
        non_close.append(CONNECTION, HeaderValue::from_static("x-close, close-now"));
        assert!(!connection_close(Version::HTTP_11, &non_close));

        // Empty list elements and HTAB OWS around `close` are handled per RFC 9110 §5.6.1.2.
        let mut tab_close = HeaderMap::new();
        tab_close.append(CONNECTION, HeaderValue::from_static(" , \tclose\t , "));
        assert!(connection_close(Version::HTTP_11, &tab_close));

        headers.append(CONNECTION, HeaderValue::from_static("Close, y"));
        for version in [Version::HTTP_10, Version::HTTP_11] {
            assert!(connection_close(version, &headers));
        }

        let mut close_before_keep_alive = HeaderMap::new();
        close_before_keep_alive.append(CONNECTION, HeaderValue::from_static("close, keep-alive"));
        assert!(connection_close(Version::HTTP_10, &close_before_keep_alive));
        assert!(connection_close(Version::HTTP_11, &close_before_keep_alive));
    }

    //= references/rfc/rfc9112.txt#section-6.1
    //= type=test
    //# A server or client that receives an HTTP/1.0 message containing a
    //# Transfer-Encoding header field MUST treat the message as if the
    //# framing is faulty, even if a Content-Length is present, and close the
    //# connection after processing the message.
    #[test]
    fn http10_with_transfer_encoding_forces_close_even_with_keep_alive_and_cl() {
        use http::{Version, header::CONNECTION};

        let mut headers = HeaderMap::new();
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
        assert!(connection_close(Version::HTTP_10, &headers));

        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("5"));
        assert!(connection_close(Version::HTTP_10, &headers));
    }

    //= references/rfc/rfc9112.txt#section-6.3
    //= type=test
    //# 5.  If a message is received without Transfer-Encoding and with an
    //#     invalid Content-Length header field, then the message framing is
    //#     invalid and the recipient MUST treat it as an unrecoverable
    //#     error, unless the field value can be successfully parsed as a
    //#     comma-separated list (Section 5.6.1 of [HTTP]), all values in the
    //#     list are valid, and all values in the list are the same (in which
    //#     case, the message is processed with that single value used as the
    //#     Content-Length field value).
    #[test]
    fn normalizes_identical_content_length_values() {
        for values in [
            &["5", "5"][..],
            &["5, 5"][..],
            &[" 5 , \t5\t "][..],
            &["005", "5"][..],
            &["5, 5", "05"][..],
        ] {
            let mut headers = headers(values);
            assert_eq!(
                normalize_content_length(&mut headers, "test").unwrap(),
                Some(5)
            );
            assert_eq!(headers.get_all(CONTENT_LENGTH).iter().count(), 1);
            assert_eq!(headers[CONTENT_LENGTH], "5");
        }

        let mut max_headers = headers(&["18446744073709551615"]);
        assert_eq!(
            normalize_content_length(&mut max_headers, "test").unwrap(),
            Some(u64::MAX)
        );
    }

    //= references/rfc/rfc9112.txt#section-6.3
    //= type=test
    //# 3.  If a message is received with both a Transfer-Encoding and a
    //#     Content-Length header field, the Transfer-Encoding overrides the
    //#     Content-Length.  Such a message might indicate an attempt to
    //#     perform request smuggling (Section 11.2) or response splitting
    //#     (Section 11.1) and ought to be handled as an error.
    #[test]
    fn known_h1_length_requires_unambiguous_content_length_framing() {
        use http::{Version, header::CONNECTION};

        assert_eq!(known_h1_content_length(&headers(&["5", "005"])), Some(5));

        let mut chunked = headers(&["5"]);
        chunked.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        chunked.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
        assert_eq!(known_h1_content_length(&chunked), None);
        assert!(connection_close(Version::HTTP_11, &chunked));
        assert_eq!(known_h1_content_length(&headers(&["5", "6"])), None);
        assert_eq!(known_h1_content_length(&headers(&["+5"])), None);
    }

    //= references/rfc/rfc9112.txt#section-6.3
    //= type=test
    //# 5.  If a message is received without Transfer-Encoding and with an
    //#     invalid Content-Length header field, then the message framing is
    //#     invalid and the recipient MUST treat it as an unrecoverable
    //#     error, unless the field value can be successfully parsed as a
    //#     comma-separated list (Section 5.6.1 of [HTTP]), all values in the
    //#     list are valid, and all values in the list are the same (in which
    //#     case, the message is processed with that single value used as the
    //#     Content-Length field value).
    #[test]
    fn rejects_malformed_conflicting_and_out_of_range_content_length() {
        for values in [
            &[""][..],
            &["   "][..],
            &["5,"][..],
            &[",5"][..],
            &["5,,5"][..],
            &["5, , 5"][..],
            &["+5"][..],
            &["-5"][..],
            &["5 6"][..],
            &["5, 6"][..],
            &["5", "6"][..],
            &["5", "abc"][..],
            &["18446744073709551616"][..],
        ] {
            assert!(
                normalize_content_length(&mut headers(values), "test").is_err(),
                "accepted {values:?}"
            );
        }

        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(CONTENT_LENGTH, HeaderValue::from_bytes(b"\xff").unwrap());
        assert!(normalize_content_length(&mut non_utf8, "test").is_err());
    }

    #[test]
    fn enforces_response_content_length_restrictions() {
        for (method, status, value) in [
            (http::Method::GET, http::StatusCode::CONTINUE, "0"),
            (http::Method::GET, http::StatusCode::NO_CONTENT, "0"),
            (http::Method::GET, http::StatusCode::RESET_CONTENT, "1"),
        ] {
            assert!(
                validate_response_content_length(&method, status, &mut headers(&[value]), "test",)
                    .is_err(),
                "accepted {method} {status} Content-Length {value}"
            );
        }

        let mut head = headers(&["9", "9"]);
        assert_eq!(
            validate_response_content_length(
                &http::Method::HEAD,
                http::StatusCode::OK,
                &mut head,
                "test",
            )
            .unwrap(),
            Some(9)
        );
        assert_eq!(head[CONTENT_LENGTH], "9");
    }

    //= references/rfc/rfc9112.txt#section-6.3
    //= type=test
    //# 2.  Any 2xx (Successful) response to a CONNECT request implies that
    //#     the connection will become a tunnel immediately after the empty
    //#     line that concludes the header fields.  A client MUST ignore any
    //#     Content-Length or Transfer-Encoding header fields received in
    //#     such a message.
    #[test]
    fn ignores_all_successful_connect_framing_fields() {
        let statuses = [
            http::StatusCode::OK,
            http::StatusCode::CREATED,
            http::StatusCode::NO_CONTENT,
            http::StatusCode::from_u16(299).unwrap(),
        ];
        let framing_cases = [
            ("malformed", &["invalid"][..], &["gzip,,chunked"][..]),
            ("conflicting", &["0", "7"][..], &["gzip", "chunked"][..]),
            ("zero", &["0"][..], &["chunked"][..]),
            ("nonzero", &["7"][..], &["chunked"][..]),
        ];

        for status in statuses {
            for (case, content_lengths, transfer_encodings) in framing_cases {
                let mut headers = HeaderMap::new();
                for value in content_lengths {
                    headers.append(CONTENT_LENGTH, HeaderValue::from_static(value));
                }
                for value in transfer_encodings {
                    headers.append(TRANSFER_ENCODING, HeaderValue::from_static(value));
                }

                assert_eq!(
                    validate_response_content_length(
                        &http::Method::CONNECT,
                        status,
                        &mut headers,
                        "test",
                    )
                    .unwrap(),
                    None,
                    "accepted framing semantics for {status} {case}",
                );
                assert!(
                    !headers.contains_key(CONTENT_LENGTH),
                    "retained Content-Length for {status} {case}",
                );
                assert!(
                    !headers.contains_key(TRANSFER_ENCODING),
                    "retained Transfer-Encoding for {status} {case}",
                );
            }
        }
    }

    //= references/rfc/rfc9112.txt#section-6.3
    //= type=test
    //# 6.  If a valid Content-Length header field is present without
    //#     Transfer-Encoding, its decimal value defines the expected message
    //#     body length in octets.  If the sender closes the connection or
    //#     the recipient times out before the indicated number of octets are
    //#     received, the recipient MUST consider the message to be
    //#     incomplete and close the connection.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn content_length_body_accepts_exact_and_rejects_short_or_long_streams() {
        crate::runtime::fake::block_on(async {
            let exact = http_body_util::Full::new(Bytes::from_static(b"body"))
                .map_err(|never| match never {});
            let exact = ContentLengthBody::new(exact, 4, "test request").unwrap();
            assert_eq!(exact.collect().await.unwrap().to_bytes(), "body");

            let short =
                http_body_util::StreamBody::new(futures_util::stream::iter([
                    Ok::<_, AioductError>(Frame::data(Bytes::from_static(b"short"))),
                ]));
            let mut short = Box::pin(ContentLengthBody::new(short, 6, "test request").unwrap());
            assert!(!short.is_end_stream());
            assert!(
                std::future::poll_fn(|cx| short.as_mut().poll_frame(cx))
                    .await
                    .unwrap()
                    .is_ok()
            );
            let error = std::future::poll_fn(|cx| short.as_mut().poll_frame(cx))
                .await
                .unwrap()
                .unwrap_err();
            assert!(error.to_string().contains("ended after 5 bytes"));
            assert!(
                std::future::poll_fn(|cx| short.as_mut().poll_frame(cx))
                    .await
                    .is_none()
            );

            let chunks = futures_util::stream::iter([Ok::<_, AioductError>(Frame::data(
                Bytes::from_static(b"too long"),
            ))]);
            let long = http_body_util::StreamBody::new(chunks);
            let error = ContentLengthBody::new(long, 3, "test request")
                .unwrap()
                .collect()
                .await
                .unwrap_err();
            assert!(error.to_string().contains("exceeds Content-Length 3"));
        });
    }

    //= references/rfc/rfc9112.txt#section-6.3
    //= type=test
    //# 6.  If a valid Content-Length header field is present without
    //#     Transfer-Encoding, its decimal value defines the expected message
    //#     body length in octets.  If the sender closes the connection or
    //#     the recipient times out before the indicated number of octets are
    //#     received, the recipient MUST consider the message to be
    //#     incomplete and close the connection.
    #[test]
    fn body_length_validator_uses_declared_length_for_size_and_end_stream() {
        let validator = BodyLengthValidator::exact(3);
        assert_eq!(
            validator.size_hint(http_body::SizeHint::new()).exact(),
            Some(3)
        );
        assert!(!validator.is_end_stream(true));

        let mut short = validator;
        short.record(2, "test").unwrap();
        assert!(short.finish("test").is_err());

        let mut validator = validator;
        validator.record(3, "test").unwrap();
        assert!(validator.is_end_stream(true));
        assert_eq!(
            validator.size_hint(http_body::SizeHint::new()).exact(),
            Some(0)
        );
        validator.finish("test").unwrap();
        assert!(validator.is_end_stream(false));
        validator.finish("test").unwrap();
    }
}
