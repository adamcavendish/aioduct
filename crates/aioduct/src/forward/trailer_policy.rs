use http::header::{CONNECTION, HeaderMap, HeaderName, HeaderValue, TRAILER};

use crate::error::AioductError;
use crate::h2_h3_field_policy::{
    FieldDirection, FieldProtocol, H2H3FieldPolicy, is_forbidden_trailer_field,
};

const PRESERVE_TRAILERS: u8 = 0;
const DECLARED_TRAILERS_ONLY: u8 = 1;
const DISALLOW_TRAILERS: u8 = 2;
const DEFER_TRAILER_POLICY: u8 = 3;
const UNSUPPORTED_H3_TRAILERS: u8 = 4;

#[derive(Clone, Debug)]
pub(crate) struct TrailerPolicy {
    connection_names: Vec<HeaderName>,
    mode: std::sync::Arc<std::sync::atomic::AtomicU8>,
    declared_names: Vec<HeaderName>,
    direction: FieldDirection,
    response_status: Option<http::StatusCode>,
    native_source: Option<FieldProtocol>,
    strict_protocol: std::sync::Arc<std::sync::atomic::AtomicU8>,
    permanently_disallowed: bool,
}

impl Default for TrailerPolicy {
    fn default() -> Self {
        Self::capture(&HeaderMap::new())
    }
}

impl TrailerPolicy {
    pub(crate) fn capture(headers: &HeaderMap) -> Self {
        Self {
            connection_names: connection_options(headers),
            mode: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(PRESERVE_TRAILERS)),
            declared_names: Vec::new(),
            direction: FieldDirection::Request,
            response_status: None,
            native_source: None,
            strict_protocol: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0)),
            permanently_disallowed: false,
        }
    }

    pub(crate) fn capture_request_for_version(headers: &HeaderMap, version: http::Version) -> Self {
        Self::capture_with_direction(headers, version, FieldDirection::Request, None)
    }

    pub(crate) fn capture_response_for_version(
        headers: &HeaderMap,
        version: http::Version,
        status: http::StatusCode,
    ) -> Self {
        Self::capture_with_direction(headers, version, FieldDirection::Response, Some(status))
    }

    fn capture_with_direction(
        headers: &HeaderMap,
        version: http::Version,
        direction: FieldDirection,
        response_status: Option<http::StatusCode>,
    ) -> Self {
        let mut policy = Self::capture(headers);
        policy.direction = direction;
        policy.response_status = response_status;
        if let Some(protocol) = FieldProtocol::from_version(version) {
            policy.native_source = Some(protocol);
            policy.require_strict_field_values(protocol);
            if protocol == FieldProtocol::Http3 {
                policy.set_mode(UNSUPPORTED_H3_TRAILERS);
            }
        }
        policy
    }

    pub(crate) fn merge(&mut self, other: Self) {
        // Keep provenance from the captured source. An H2/H3 egress policy
        // must not make translated H1 trailers subject to native strictness.
        let other_mode = other.mode();
        if let Some(protocol) = other.strict_protocol() {
            self.require_strict_field_values(protocol);
        }
        for name in other.connection_names {
            if !self.connection_names.contains(&name) {
                self.connection_names.push(name);
            }
        }
        for name in other.declared_names {
            if !self.declared_names.contains(&name) {
                self.declared_names.push(name);
            }
        }
        if other_mode == UNSUPPORTED_H3_TRAILERS {
            self.set_mode(UNSUPPORTED_H3_TRAILERS);
            if other.native_source == Some(FieldProtocol::Http3) || other.permanently_disallowed {
                self.permanently_disallowed = true;
            }
        } else if other.permanently_disallowed
            || (other_mode == DISALLOW_TRAILERS && self.mode() != UNSUPPORTED_H3_TRAILERS)
        {
            self.disallow_trailers();
        }
    }

    pub(crate) fn disallow_trailers(&mut self) {
        self.permanently_disallowed = true;
        if self.mode() != UNSUPPORTED_H3_TRAILERS {
            self.set_mode(DISALLOW_TRAILERS);
        }
    }

    pub(crate) fn restrict_to_declaration(&mut self, headers: &HeaderMap) {
        self.declared_names = self.declared_names(headers);
        if !self.permanently_disallowed
            && !matches!(self.mode(), UNSUPPORTED_H3_TRAILERS | DISALLOW_TRAILERS)
        {
            self.set_mode(DECLARED_TRAILERS_ONLY);
        }
    }

    pub(crate) fn defer_to_connection(&mut self, headers: &HeaderMap) {
        self.declared_names = self.declared_names(headers);
        if !self.permanently_disallowed
            && !matches!(self.mode(), UNSUPPORTED_H3_TRAILERS | DISALLOW_TRAILERS)
        {
            self.set_mode(DEFER_TRAILER_POLICY);
        }
    }

    pub(crate) fn select_for_version(&self, version: http::Version) {
        if self.native_source == Some(FieldProtocol::Http3) || self.permanently_disallowed {
            return;
        }
        let mode = match version {
            http::Version::HTTP_10 => {
                self.restore_native_strict_protocol();
                DISALLOW_TRAILERS
            }
            http::Version::HTTP_2 => {
                self.require_strict_field_values_for_version(version);
                PRESERVE_TRAILERS
            }
            http::Version::HTTP_3 => {
                self.require_strict_field_values_for_version(version);
                UNSUPPORTED_H3_TRAILERS
            }
            _ => {
                self.restore_native_strict_protocol();
                DECLARED_TRAILERS_ONLY
            }
        };
        self.set_mode(mode);
    }

    pub(crate) fn connection_names(&self) -> &[HeaderName] {
        &self.connection_names
    }

    pub(crate) fn require_strict_field_values_for_version(&self, version: http::Version) {
        if let Some(protocol) = FieldProtocol::from_version(version) {
            self.require_strict_field_values(protocol);
        }
    }

    //= references/rfc/rfc9110.txt#section-6.6.2
    //# A sender that intends to generate one or more trailer fields in a
    //# message SHOULD generate a Trailer header field in the header section
    //# of that message to indicate which fields might be present in the
    //# trailers.
    pub(crate) fn sanitize_declaration(&self, headers: &mut HeaderMap) {
        if self.mode() == DISALLOW_TRAILERS {
            headers.remove(TRAILER);
            return;
        }

        let declared_names = self.declared_names(headers);

        headers.remove(TRAILER);
        if declared_names.is_empty() {
            return;
        }

        let declaration = declared_names
            .iter()
            .map(HeaderName::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        if let Ok(value) = HeaderValue::from_str(&declaration) {
            headers.insert(TRAILER, value);
        }
    }

    //= references/rfc/rfc9110.txt#section-6.5.1
    //# A recipient MUST NOT merge a trailer field into a header
    //# section unless the recipient understands the corresponding header
    //# field definition and that definition explicitly permits and defines
    //# how trailer field values can be safely merged.
    //
    //= references/rfc/rfc9112.txt#section-7.1.2
    //# A recipient that removes the chunked coding from a message MAY
    //# selectively retain or discard the received trailer fields.  A
    //# recipient that retains a received trailer field MUST either store/
    //# forward the trailer field separately from the received header fields
    //# or merge the received trailer field into the header section.  A
    //# recipient MUST NOT merge a received trailer field into the header
    //# section unless its corresponding header field definition explicitly
    //# permits and instructs how the trailer field value can be safely
    //# merged.
    pub(crate) fn sanitize_frame<D>(
        &self,
        frame: http_body::Frame<D>,
    ) -> Result<Option<http_body::Frame<D>>, AioductError> {
        match frame.into_trailers() {
            Ok(mut trailers) => {
                if self.native_source == Some(FieldProtocol::Http3)
                    || self.mode() == UNSUPPORTED_H3_TRAILERS
                {
                    return Err(match self.direction {
                        FieldDirection::Request => AioductError::Unsupported(
                            "HTTP/3 request trailers are not supported by aioduct".to_owned(),
                        ),
                        FieldDirection::Response => AioductError::Unsupported(
                            "HTTP/3 response trailers are not supported by aioduct".to_owned(),
                        ),
                    });
                }
                if let Some(source) = self.native_source {
                    self.validate_native_h2_h3_trailers(source, &trailers)?;
                } else if let Some(protocol) = self.strict_protocol() {
                    H2H3FieldPolicy::new(protocol, self.direction)
                        .validate_field_values(&trailers, "trailer")?;
                }
                let mode = self.mode();
                if matches!(mode, PRESERVE_TRAILERS | DECLARED_TRAILERS_ONLY) {
                    let frame_connection_names = connection_options(&trailers);
                    let forbidden = trailers
                        .keys()
                        .filter(|name| self.is_forbidden(name))
                        .cloned()
                        .collect::<Vec<_>>();
                    for name in forbidden {
                        trailers.remove(name);
                    }
                    for name in self
                        .connection_names
                        .iter()
                        .chain(frame_connection_names.iter())
                    {
                        trailers.remove(name);
                    }
                    if mode == DECLARED_TRAILERS_ONLY {
                        let undeclared = trailers
                            .keys()
                            .filter(|name| !self.declared_names.contains(name))
                            .cloned()
                            .collect::<Vec<_>>();
                        for name in undeclared {
                            trailers.remove(name);
                        }
                    }
                } else {
                    trailers.clear();
                }
                Ok((!trailers.is_empty()).then(|| http_body::Frame::trailers(trailers)))
            }
            Err(frame) => Ok(Some(frame)),
        }
    }

    fn is_forbidden(&self, name: &HeaderName) -> bool {
        is_forbidden_trailer_field(self.direction, name) || self.connection_names.contains(name)
    }

    fn validate_native_h2_h3_trailers(
        &self,
        source: FieldProtocol,
        trailers: &HeaderMap,
    ) -> Result<(), AioductError> {
        H2H3FieldPolicy::new(source, self.direction)
            .validate_trailers(self.response_status, trailers)?;

        let frame_connection_names = connection_options(trailers);
        let connection_specific = trailers.keys().find(|name| {
            self.connection_names.contains(name) || frame_connection_names.contains(name)
        });
        if let Some(name) = connection_specific {
            return Err(AioductError::InvalidHeader(format!(
                "{} {} trailers contain connection-specific field `{name}`",
                source.name(),
                match self.direction {
                    FieldDirection::Request => "request",
                    FieldDirection::Response => "response",
                }
            )));
        }
        Ok(())
    }

    fn declared_names(&self, headers: &HeaderMap) -> Vec<HeaderName> {
        let mut names = Vec::new();
        for name in headers
            .get_all(TRAILER)
            .iter()
            .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
            .map(trim_ows)
            .filter_map(|token| HeaderName::from_bytes(token).ok())
            .filter(|name| !self.is_forbidden(name))
        {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    fn mode(&self) -> u8 {
        self.mode.load(std::sync::atomic::Ordering::Acquire)
    }

    fn strict_protocol(&self) -> Option<FieldProtocol> {
        decode_strict_protocol(
            self.strict_protocol
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }

    fn require_strict_field_values(&self, protocol: FieldProtocol) {
        self.strict_protocol.store(
            encode_strict_protocol(Some(protocol)),
            std::sync::atomic::Ordering::Release,
        );
    }

    fn restore_native_strict_protocol(&self) {
        self.strict_protocol.store(
            encode_strict_protocol(self.native_source),
            std::sync::atomic::Ordering::Release,
        );
    }

    fn set_mode(&self, mode: u8) {
        self.mode.store(mode, std::sync::atomic::Ordering::Release);
    }
}

const fn encode_strict_protocol(protocol: Option<FieldProtocol>) -> u8 {
    match protocol {
        None => 0,
        Some(FieldProtocol::Http2) => 2,
        Some(FieldProtocol::Http3) => 3,
    }
}

const fn decode_strict_protocol(encoded: u8) -> Option<FieldProtocol> {
    match encoded {
        2 => Some(FieldProtocol::Http2),
        3 => Some(FieldProtocol::Http3),
        _ => None,
    }
}

pub(crate) fn connection_options(headers: &HeaderMap) -> Vec<HeaderName> {
    headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(trim_ows)
        .filter_map(|token| HeaderName::from_bytes(token).ok())
        .collect()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h2_h3_field_policy::{FORBIDDEN_REQUEST_TRAILER_FIELDS, FORBIDDEN_TRAILER_FIELDS};

    #[test]
    fn inherited_connection_options_are_removed_from_later_trailers() {
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("x-initial-secret"));
        let policy = TrailerPolicy::capture(&headers);

        let mut trailers = HeaderMap::new();
        trailers.insert("x-initial-secret", HeaderValue::from_static("remove"));
        trailers.insert(CONNECTION, HeaderValue::from_static("x-frame-secret"));
        trailers.insert("x-frame-secret", HeaderValue::from_static("remove"));
        trailers.insert("x-checksum", HeaderValue::from_static("preserve"));

        let trailers = policy
            .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();

        assert!(!trailers.contains_key("x-initial-secret"));
        assert!(!trailers.contains_key("x-frame-secret"));
        assert!(!trailers.contains_key(CONNECTION));
        assert_eq!(trailers["x-checksum"], "preserve");
    }

    #[test]
    fn disallowed_trailers_remove_declarations_and_frames() {
        let mut headers = HeaderMap::new();
        headers.insert(TRAILER, HeaderValue::from_static("x-checksum"));
        let mut policy = TrailerPolicy::capture(&headers);
        policy.disallow_trailers();
        policy.sanitize_declaration(&mut headers);

        let mut trailers = HeaderMap::new();
        trailers.insert("x-checksum", HeaderValue::from_static("remove"));
        assert!(!headers.contains_key(TRAILER));
        assert!(
            policy
                .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn strict_trailer_policy_rejects_surrounding_whitespace() {
        for version in [http::Version::HTTP_2, http::Version::HTTP_3] {
            for value in [b" leading".as_slice(), b"trailing\t".as_slice()] {
                let policy = TrailerPolicy::capture_request_for_version(&HeaderMap::new(), version);
                let mut trailers = HeaderMap::new();
                trailers.insert("x-test", HeaderValue::from_bytes(value).unwrap());
                assert!(
                    policy
                        .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
                        .is_err(),
                    "accepted trailer field {value:?} for {version:?}"
                );
            }
        }
    }

    #[test]
    fn native_h2_and_h3_trailers_reject_connection_specific_fields() {
        for version in [http::Version::HTTP_2, http::Version::HTTP_3] {
            for name in [
                "connection",
                "keep-alive",
                "proxy-connection",
                "transfer-encoding",
                "upgrade",
                "http2-settings",
            ] {
                let policy = TrailerPolicy::capture_request_for_version(&HeaderMap::new(), version);
                let mut trailers = HeaderMap::new();
                trailers.insert(
                    HeaderName::from_static(name),
                    HeaderValue::from_static("x-secret"),
                );

                let error = policy
                    .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
                    .unwrap_err();
                match version {
                    http::Version::HTTP_2 => assert!(
                        matches!(error, AioductError::InvalidHeader(_)),
                        "accepted native {version:?} trailer field {name}"
                    ),
                    http::Version::HTTP_3 => assert!(
                        matches!(error, AioductError::Unsupported(_)),
                        "did not fail closed for native {version:?} trailer field {name}"
                    ),
                    _ => unreachable!(),
                }
            }

            let mut source_headers = HeaderMap::new();
            source_headers.insert(CONNECTION, HeaderValue::from_static("x-secret"));
            let policy = TrailerPolicy::capture_request_for_version(&source_headers, version);
            let mut trailers = HeaderMap::new();
            trailers.insert("x-secret", HeaderValue::from_static("must-reject"));
            assert!(
                policy
                    .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
                    .is_err(),
                "accepted a native {version:?} trailer field named by Connection"
            );
        }
    }

    #[test]
    fn native_h2_and_h3_trailers_reject_every_forbidden_field() {
        for version in [http::Version::HTTP_2, http::Version::HTTP_3] {
            for direction in [FieldDirection::Request, FieldDirection::Response] {
                for name in FORBIDDEN_TRAILER_FIELDS {
                    let policy = TrailerPolicy::capture_with_direction(
                        &HeaderMap::new(),
                        version,
                        direction,
                        (direction == FieldDirection::Response).then_some(http::StatusCode::OK),
                    );
                    let mut trailers = HeaderMap::new();
                    trailers.insert(
                        HeaderName::from_static(name),
                        HeaderValue::from_static("forbidden"),
                    );

                    let error = policy
                        .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
                        .unwrap_err();
                    match version {
                        http::Version::HTTP_2 => assert!(
                            matches!(error, AioductError::InvalidHeader(_)),
                            "accepted native {version:?} {direction:?} trailer field {name}"
                        ),
                        http::Version::HTTP_3 => assert!(
                            matches!(error, AioductError::Unsupported(_)),
                            "did not fail closed for native {version:?} {direction:?} trailer field {name}"
                        ),
                        _ => unreachable!(),
                    }
                }
            }

            for name in FORBIDDEN_REQUEST_TRAILER_FIELDS {
                let policy = TrailerPolicy::capture_request_for_version(&HeaderMap::new(), version);
                let mut trailers = HeaderMap::new();
                trailers.insert(
                    HeaderName::from_static(name),
                    HeaderValue::from_static("forbidden"),
                );
                assert!(
                    policy
                        .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
                        .is_err(),
                    "accepted native {version:?} request trailer field {name}"
                );
            }
        }
    }

    #[test]
    fn native_h2_validation_and_h1_translation_share_directional_trailer_policy() {
        struct Case {
            name: &'static str,
            request_allowed: bool,
            response_allowed: bool,
        }

        let cases = [
            Case {
                name: "allow",
                request_allowed: false,
                response_allowed: false,
            },
            Case {
                name: "content-language",
                request_allowed: false,
                response_allowed: false,
            },
            Case {
                name: "last-modified",
                request_allowed: false,
                response_allowed: false,
            },
            Case {
                name: "accept-ranges",
                request_allowed: false,
                response_allowed: true,
            },
            Case {
                name: "authentication-info",
                request_allowed: false,
                response_allowed: true,
            },
            Case {
                name: "etag",
                request_allowed: false,
                response_allowed: true,
            },
            Case {
                name: "expires",
                request_allowed: false,
                response_allowed: false,
            },
            Case {
                name: "proxy-authentication-info",
                request_allowed: false,
                response_allowed: true,
            },
            Case {
                name: "x-safe-extension",
                request_allowed: true,
                response_allowed: true,
            },
        ];

        let version = http::Version::HTTP_2;
        for case in &cases {
            for (direction, allowed) in [
                (FieldDirection::Request, case.request_allowed),
                (FieldDirection::Response, case.response_allowed),
            ] {
                let status =
                    (direction == FieldDirection::Response).then_some(http::StatusCode::OK);
                let mut trailers = HeaderMap::new();
                trailers.insert(
                    HeaderName::from_static(case.name),
                    HeaderValue::from_static("value"),
                );

                let native = TrailerPolicy::capture_with_direction(
                    &HeaderMap::new(),
                    version,
                    direction,
                    status,
                )
                .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers.clone()));
                assert_eq!(
                    native.is_ok(),
                    allowed,
                    "unexpected native {version:?} {direction:?} result for {}: {native:?}",
                    case.name
                );

                let mut translated = TrailerPolicy::capture_with_direction(
                    &HeaderMap::new(),
                    http::Version::HTTP_11,
                    direction,
                    status,
                );
                translated.merge(TrailerPolicy::capture_with_direction(
                    &HeaderMap::new(),
                    version,
                    direction,
                    status,
                ));
                let translated = translated
                    .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
                    .unwrap();
                assert_eq!(
                    translated.is_some(),
                    allowed,
                    "unexpected H1-to-{version:?} {direction:?} translation for {}",
                    case.name
                );
            }
        }
    }

    #[test]
    fn native_h2_and_h3_204_and_304_response_trailers_are_rejected() {
        for version in [http::Version::HTTP_2, http::Version::HTTP_3] {
            for status in [http::StatusCode::NO_CONTENT, http::StatusCode::NOT_MODIFIED] {
                let policy =
                    TrailerPolicy::capture_response_for_version(&HeaderMap::new(), version, status);
                let mut trailers = HeaderMap::new();
                trailers.insert("x-checksum", HeaderValue::from_static("must-reject"));

                let error = policy
                    .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
                    .unwrap_err();
                if version == http::Version::HTTP_3 {
                    assert!(matches!(error, AioductError::Unsupported(_)), "{error:?}");
                } else {
                    assert!(
                        error.to_string().contains("must not contain trailers"),
                        "unexpected native {version:?} {status} trailer error: {error}"
                    );
                }
            }
        }
    }

    #[test]
    fn h1_trailers_remain_sanitized_when_egress_policy_is_h2() {
        let mut source_headers = HeaderMap::new();
        source_headers.insert(CONNECTION, HeaderValue::from_static("x-initial-secret"));
        let mut policy =
            TrailerPolicy::capture_request_for_version(&source_headers, http::Version::HTTP_11);
        policy.merge(TrailerPolicy::capture_request_for_version(
            &HeaderMap::new(),
            http::Version::HTTP_2,
        ));

        let mut trailers = HeaderMap::new();
        trailers.insert(CONNECTION, HeaderValue::from_static("x-frame-secret"));
        trailers.insert("x-initial-secret", HeaderValue::from_static("remove"));
        trailers.insert("x-frame-secret", HeaderValue::from_static("remove"));
        trailers.insert("keep-alive", HeaderValue::from_static("remove"));
        trailers.insert("proxy-connection", HeaderValue::from_static("remove"));
        trailers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        trailers.insert("upgrade", HeaderValue::from_static("websocket"));
        trailers.insert("http2-settings", HeaderValue::from_static("remove"));
        trailers.insert(http::header::TE, HeaderValue::from_static("gzip"));
        trailers.insert("x-checksum", HeaderValue::from_static("preserve"));

        let trailers = policy
            .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();

        assert_eq!(trailers.len(), 1);
        assert_eq!(trailers["x-checksum"], "preserve");
    }

    #[test]
    fn h3_source_and_sink_trailers_fail_closed_before_sanitization() {
        for (mut policy, context) in [
            (
                TrailerPolicy::capture_request_for_version(
                    &HeaderMap::new(),
                    http::Version::HTTP_3,
                ),
                "source",
            ),
            (
                {
                    let mut policy = TrailerPolicy::capture_request_for_version(
                        &HeaderMap::new(),
                        http::Version::HTTP_11,
                    );
                    policy.merge(TrailerPolicy::capture_request_for_version(
                        &HeaderMap::new(),
                        http::Version::HTTP_3,
                    ));
                    policy
                },
                "sink",
            ),
        ] {
            policy.disallow_trailers();
            let mut trailers = HeaderMap::new();
            trailers.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_static("must-not-be-silently-removed"),
            );

            let error = policy
                .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
                .unwrap_err();
            assert!(
                matches!(error, AioductError::Unsupported(_)),
                "{context}: {error:?}"
            );
            assert!(error.to_string().contains("HTTP/3 request trailers"));
        }
    }

    //= references/rfc/rfc9110.txt#section-6.6.2
    //= type=test
    //# A sender that intends to generate one or more trailer fields in a
    //# message SHOULD generate a Trailer header field in the header section
    //# of that message to indicate which fields might be present in the
    //# trailers.
    #[test]
    fn trailer_declaration_deduplicates_trims_ows_and_strips_forbidden_fields() {
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("X-Hop-Only"));
        headers.append(
            TRAILER,
            HeaderValue::from_static(
                " , \tX-Checksum\t , x-checksum , Via , Server , Pragma , Forwarded , Alt-Svc , Alt-Used , X-Hop-Only , bad name ",
            ),
        );
        headers.append(TRAILER, HeaderValue::from_static("X-Signature, X-CHECKSUM"));

        let mut policy = TrailerPolicy::capture(&headers);
        policy.sanitize_declaration(&mut headers);
        assert_eq!(headers[TRAILER], "x-checksum, x-signature");

        policy.restrict_to_declaration(&headers);

        let mut trailers = HeaderMap::new();
        trailers.insert("x-checksum", HeaderValue::from_static("sha256=ok"));
        trailers.insert("x-signature", HeaderValue::from_static("sig=ok"));
        trailers.insert("x-undeclared", HeaderValue::from_static("drop"));
        trailers.insert("via", HeaderValue::from_static("1.1 proxy"));
        trailers.insert("server", HeaderValue::from_static("evil"));
        trailers.insert("pragma", HeaderValue::from_static("no-cache"));
        trailers.insert("forwarded", HeaderValue::from_static("for=192.0.2.1"));
        trailers.insert("alt-svc", HeaderValue::from_static("h3=\":443\""));
        trailers.insert("alt-used", HeaderValue::from_static("example.test:443"));
        trailers.insert("x-hop-only", HeaderValue::from_static("drop"));

        let sanitized = policy
            .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(sanitized.len(), 2);
        assert_eq!(sanitized["x-checksum"], "sha256=ok");
        assert_eq!(sanitized["x-signature"], "sig=ok");
    }

    //= references/rfc/rfc9110.txt#section-6.5.1
    //= type=test
    //# A recipient MUST NOT merge a trailer field into a header
    //# section unless the recipient understands the corresponding header
    //# field definition and that definition explicitly permits and defines
    //# how trailer field values can be safely merged.
    //
    //= references/rfc/rfc9112.txt#section-7.1.2
    //= type=test
    //# A recipient that removes the chunked coding from a message MAY
    //# selectively retain or discard the received trailer fields.  A
    //# recipient that retains a received trailer field MUST either store/
    //# forward the trailer field separately from the received header fields
    //# or merge the received trailer field into the header section.  A
    //# recipient MUST NOT merge a received trailer field into the header
    //# section unless its corresponding header field definition explicitly
    //# permits and instructs how the trailer field value can be safely
    //# merged.
    #[test]
    fn sanitized_trailers_remain_separate_trailer_frames_and_http10_disallows_trailers() {
        let mut headers = HeaderMap::new();
        headers.insert(TRAILER, HeaderValue::from_static("x-checksum"));
        let mut policy = TrailerPolicy::capture(&headers);
        policy.defer_to_connection(&headers);
        policy.select_for_version(http::Version::HTTP_11);

        let mut trailers = HeaderMap::new();
        trailers.insert("x-checksum", HeaderValue::from_static("sha256=123"));
        trailers.insert("x-undeclared", HeaderValue::from_static("drop"));
        let frame = policy
            .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(trailers))
            .unwrap()
            .unwrap();
        assert!(frame.is_trailers());
        let retained = frame.into_trailers().unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained["x-checksum"], "sha256=123");
        // Header section is never mutated or merged with trailer fields.
        assert!(!headers.contains_key("x-checksum"));

        // HTTP/1.0 does not support chunked framing or trailer sections.
        let mut h10_policy = TrailerPolicy::capture(&headers);
        h10_policy.defer_to_connection(&headers);
        h10_policy.select_for_version(http::Version::HTTP_10);
        let mut h10_trailers = HeaderMap::new();
        h10_trailers.insert("x-checksum", HeaderValue::from_static("drop"));
        assert!(
            h10_policy
                .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(h10_trailers))
                .unwrap()
                .is_none()
        );

        // Once disallowed, restrict/defer/select must not re-enable trailers.
        let mut disallowed = TrailerPolicy::capture(&headers);
        disallowed.disallow_trailers();
        disallowed.restrict_to_declaration(&headers);
        disallowed.defer_to_connection(&headers);
        disallowed.select_for_version(http::Version::HTTP_2);
        let mut disallowed_trailers = HeaderMap::new();
        disallowed_trailers.insert("x-checksum", HeaderValue::from_static("drop"));
        assert!(
            disallowed
                .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(
                    disallowed_trailers
                ))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn select_for_version_resets_strict_protocol_on_h2_to_h1_fallback_unless_native_h2() {
        let mut headers = HeaderMap::new();
        headers.insert(TRAILER, HeaderValue::from_static("x-note"));

        // Non-native (HTTP/1.1) source: selecting HTTP/2 then falling back to HTTP/1.1
        // must clear `strict_protocol` so H1-legal trailer whitespace is not rejected as H2.
        let mut h1_source = TrailerPolicy::capture(&headers);
        h1_source.defer_to_connection(&headers);
        h1_source.select_for_version(http::Version::HTTP_2);
        assert!(h1_source.strict_protocol().is_some());
        h1_source.select_for_version(http::Version::HTTP_11);
        assert!(h1_source.strict_protocol().is_none());

        // Native HTTP/2 source: `strict_protocol` stays sticky across H1 egress.
        let mut h2_source =
            TrailerPolicy::capture_request_for_version(&headers, http::Version::HTTP_2);
        h2_source.defer_to_connection(&headers);
        h2_source.select_for_version(http::Version::HTTP_2);
        h2_source.select_for_version(http::Version::HTTP_11);
        assert_eq!(h2_source.strict_protocol(), Some(FieldProtocol::Http2));
    }

    #[test]
    fn select_for_version_recovers_from_transient_h3_selection_onto_h2_and_h1() {
        let mut headers = HeaderMap::new();
        headers.insert(TRAILER, HeaderValue::from_static("x-checksum"));

        // Pooled H3 recovery onto fresh H2 must re-enable H2 request trailers.
        let mut h1_to_h3_then_h2 = TrailerPolicy::capture(&headers);
        h1_to_h3_then_h2.defer_to_connection(&headers);
        h1_to_h3_then_h2.select_for_version(http::Version::HTTP_3);
        let mut h3_trailers = HeaderMap::new();
        h3_trailers.insert("x-checksum", HeaderValue::from_static("sha256=1"));
        assert!(matches!(
            h1_to_h3_then_h2
                .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(h3_trailers)),
            Err(AioductError::Unsupported(_))
        ));

        h1_to_h3_then_h2.select_for_version(http::Version::HTTP_2);
        assert_eq!(
            h1_to_h3_then_h2.strict_protocol(),
            Some(FieldProtocol::Http2)
        );
        let mut h2_trailers = HeaderMap::new();
        h2_trailers.insert("x-checksum", HeaderValue::from_static("sha256=1"));
        h2_trailers.insert("x-extra", HeaderValue::from_static("preserved"));
        let retained = h1_to_h3_then_h2
            .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(h2_trailers))
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(retained["x-checksum"], "sha256=1");
        assert_eq!(retained["x-extra"], "preserved");

        // Pooled H3 recovery onto fresh H1.1 restores H1 strictness (`None`)
        // for an H1 inbound request and enforces declared trailers only.
        let mut h1_to_h3_then_h1 = TrailerPolicy::capture(&headers);
        h1_to_h3_then_h1.defer_to_connection(&headers);
        h1_to_h3_then_h1.select_for_version(http::Version::HTTP_3);
        h1_to_h3_then_h1.select_for_version(http::Version::HTTP_11);
        assert_eq!(h1_to_h3_then_h1.strict_protocol(), None);
        let mut h1_trailers = HeaderMap::new();
        h1_trailers.insert(
            "x-checksum",
            HeaderValue::from_bytes(b" leading-space-h1").unwrap(),
        );
        h1_trailers.insert("x-undeclared", HeaderValue::from_static("drop"));
        let retained = h1_to_h3_then_h1
            .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(h1_trailers))
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained["x-checksum"].as_bytes(), b" leading-space-h1");

        // Native H2 inbound falling back from pooled H3 onto H1.1 restores
        // `strict_protocol` to `Http2` (not leaving it stuck at `Http3`).
        let mut h2_to_h3_then_h1 =
            TrailerPolicy::capture_request_for_version(&headers, http::Version::HTTP_2);
        h2_to_h3_then_h1.defer_to_connection(&headers);
        h2_to_h3_then_h1.select_for_version(http::Version::HTTP_3);
        assert_eq!(
            h2_to_h3_then_h1.strict_protocol(),
            Some(FieldProtocol::Http3)
        );
        h2_to_h3_then_h1.select_for_version(http::Version::HTTP_11);
        assert_eq!(
            h2_to_h3_then_h1.strict_protocol(),
            Some(FieldProtocol::Http2)
        );
        let mut declared = HeaderMap::new();
        declared.insert("x-checksum", HeaderValue::from_static("sha256=2"));
        let retained = h2_to_h3_then_h1
            .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(declared))
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(retained["x-checksum"], "sha256=2");

        // Transient HTTP/1.0 selection can recover onto HTTP/2 unless
        // `disallow_trailers()` permanently disabled trailers.
        let mut h10_then_h2 = TrailerPolicy::capture(&headers);
        h10_then_h2.defer_to_connection(&headers);
        h10_then_h2.select_for_version(http::Version::HTTP_10);
        h10_then_h2.select_for_version(http::Version::HTTP_2);
        let mut recovered = HeaderMap::new();
        recovered.insert("x-checksum", HeaderValue::from_static("sha256=3"));
        assert!(
            h10_then_h2
                .sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(recovered))
                .unwrap()
                .is_some()
        );

        // Native HTTP/3 inbound stays permanently unsupported even if
        // `select_for_version(HTTP_2)` is invoked later.
        let mut native_h3 =
            TrailerPolicy::capture_request_for_version(&headers, http::Version::HTTP_3);
        native_h3.defer_to_connection(&headers);
        native_h3.select_for_version(http::Version::HTTP_2);
        let mut native_h3_trailers = HeaderMap::new();
        native_h3_trailers.insert("x-checksum", HeaderValue::from_static("sha256=4"));
        assert!(matches!(
            native_h3.sanitize_frame(http_body::Frame::<bytes::Bytes>::trailers(
                native_h3_trailers
            )),
            Err(AioductError::Unsupported(_))
        ));
    }
}
