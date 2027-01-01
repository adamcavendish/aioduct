#![forbid(unsafe_code)]

use base64::Engine as _;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};

use crate::message_signatures::MessageSignatureError;
use crate::structured_fields;

/// Header field name for RFC 9530 `Content-Digest`.
pub const CONTENT_DIGEST: &str = "content-digest";

#[derive(Clone, Debug)]
pub(crate) enum ContentDigestBody {
    None,
    Buffered(Bytes),
    Unavailable,
}

pub(crate) fn has_content_digest(headers: &HeaderMap) -> bool {
    headers.contains_key(HeaderName::from_static(CONTENT_DIGEST))
}

/// Build a SHA-256 `Content-Digest` header value for a complete body.
///
/// This returns a value like `sha-256=:...:`. Use it when a request body is
/// already available in memory. For streaming bodies, precompute the SHA-256
/// digest while preparing the stream, then use
/// [`sha256_content_digest_value_from_digest`].
pub fn sha256_content_digest_value(body: &[u8]) -> HeaderValue {
    let digest = crate::sha256::compute(body);
    sha256_content_digest_value_from_digest(digest)
}

/// Build a SHA-256 `Content-Digest` header value from a precomputed digest.
///
/// The digest must be the 32-byte SHA-256 output for the exact request or
/// response body bytes that the field describes. This helper is useful for
/// streaming bodies where callers hash the content before dispatch and then set
/// `Content-Digest` explicitly instead of asking aioduct to buffer the stream.
pub fn sha256_content_digest_value_from_digest(digest: [u8; 32]) -> HeaderValue {
    //= references/rfc/rfc9530.txt#section-2
    //# The Content-Digest HTTP field can be used in requests and responses
    //# to communicate digests that are calculated using a hashing algorithm
    //# applied to the actual message content (see Section 6.4 of [HTTP]).
    //# It is a Dictionary (see Section 3.2 of [STRUCTURED-FIELDS]), where
    //# each:
    //#
    //# *  key conveys the hashing algorithm (see Section 5) used to compute
    //#    the digest;
    //#
    //# *  value is a Byte Sequence (Section 3.3.5 of [STRUCTURED-FIELDS])
    //#    that conveys an encoded version of the byte output produced by the
    //#    digest calculation.
    //= references/rfc/rfc9530.txt#section-5
    //# Algorithms with a status value of "Active" are suitable for many
    //# purposes and it is RECOMMENDED that applications use these
    //# algorithms.
    let digest = base64::engine::general_purpose::STANDARD.encode(digest);
    // Standard base64 output is strictly ASCII `[A-Za-z0-9+/=]` with no CTLs or
    // newlines, so `sha-256=:<base64>:` is unconditionally a valid HeaderValue.
    #[allow(
        clippy::expect_used,
        reason = "base64-encoded SHA-256 digest is strictly printable ASCII and always a valid HeaderValue"
    )]
    HeaderValue::from_str(&format!("sha-256=:{digest}:"))
        .expect("base64 SHA-256 Content-Digest is always a valid HeaderValue")
}

/// Insert a SHA-256 `Content-Digest` header for a complete body.
///
/// Existing `Content-Digest` fields are replaced. If preserving an existing
/// field matters, check whether the header map contains [`CONTENT_DIGEST`] first.
pub fn insert_sha256_content_digest(headers: &mut HeaderMap, body: &[u8]) {
    headers.insert(
        HeaderName::from_static(CONTENT_DIGEST),
        sha256_content_digest_value(body),
    );
}

pub(crate) fn verify_sha256_content_digest(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), MessageSignatureError> {
    let value = combined_content_digest(headers)?.ok_or_else(|| {
        MessageSignatureError::MissingHeader(HeaderName::from_static(CONTENT_DIGEST))
    })?;
    let entries = structured_fields::dictionary(&value)
        .map_err(|_| MessageSignatureError::MalformedContentDigest)?;
    //= references/rfc/rfc9530.txt#section-2
    //# A recipient MAY ignore any or all digests.  Application-specific
    //# behavior or local policy MAY set additional constraints on the
    //# processing and validation practices of the conveyed digests.
    //= references/rfc/rfc9530.txt#section-5
    //# Algorithms with a status value of "Deprecated" either provide none of
    //# these properties or are known to be weak (see [NO-MD5] and [NO-SHA]).
    //# These algorithms MAY be used to preserve integrity against
    //# corruption, but MUST NOT be used in a potentially adversarial
    //# setting, for example, when signing Integrity fields' values for
    //# authenticity.
    let Some((_, member)) = entries
        .iter()
        .rev()
        .find(|(algorithm, _)| algorithm == "sha-256")
    else {
        return Err(MessageSignatureError::UnsupportedContentDigestAlgorithm);
    };
    let digest = byte_sequence_member(member)?;
    if digest == crate::sha256::compute(body) {
        Ok(())
    } else {
        Err(MessageSignatureError::ContentDigestMismatch)
    }
}

fn combined_content_digest(headers: &HeaderMap) -> Result<Option<String>, MessageSignatureError> {
    let values = headers.get_all(HeaderName::from_static(CONTENT_DIGEST));
    let mut out = Vec::new();
    for value in values {
        let value = value
            .to_str()
            .map_err(|_| MessageSignatureError::MalformedContentDigest)?;
        out.push(value.trim_matches(|c| c == ' ' || c == '\t').to_owned());
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out.join(", ")))
    }
}

fn byte_sequence_member(member: &str) -> Result<Vec<u8>, MessageSignatureError> {
    let Some(rest) = member.strip_prefix(':') else {
        return Err(MessageSignatureError::MalformedContentDigest);
    };
    let Some(end) = rest.find(':') else {
        return Err(MessageSignatureError::MalformedContentDigest);
    };
    let encoded = &rest[..end];
    let parameters = &rest[end + 1..];
    if !parameters.is_empty() && !parameters.starts_with(';') {
        return Err(MessageSignatureError::MalformedContentDigest);
    }
    base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| MessageSignatureError::MalformedContentDigest)
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use base64::Engine as _;
    use http::HeaderMap;

    use crate::message_signatures::MessageSignatureError;
    use crate::structured_fields;

    pub fn has_content_digest(headers: &HeaderMap) -> bool {
        super::has_content_digest(headers)
    }

    pub fn verify_sha256_content_digest(
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<(), MessageSignatureError> {
        super::verify_sha256_content_digest(headers, body)
    }

    pub fn check_byte_sequence_member(member: &str) -> Result<(), String> {
        let Ok(decoded) = super::byte_sequence_member(member) else {
            return Ok(());
        };
        let canonical = format!(
            ":{}:",
            base64::engine::general_purpose::STANDARD.encode(&decoded)
        );
        let reparsed = super::byte_sequence_member(&canonical)
            .map_err(|err| format!("canonical byte sequence `{canonical}` failed: {err}"))?;
        if reparsed != decoded {
            return Err("byte sequence decode/encode mismatch".to_owned());
        }
        Ok(())
    }

    pub fn check_dictionary_roundtrip(input: &str) -> Result<(), String> {
        let dict_res = structured_fields::parse_dictionary_field(input);
        let raw_res = structured_fields::dictionary(input);
        if dict_res.is_ok() != raw_res.is_ok() {
            return Err(format!(
                "parse_dictionary_field vs dictionary disagreement for {input:?}: {dict_res:?} vs {raw_res:?}"
            ));
        }
        let (Ok(dict), Ok(raw_entries)) = (dict_res, raw_res) else {
            return Ok(());
        };

        let serialized = dict.serialize();
        let reparsed = structured_fields::parse_dictionary_field(&serialized).map_err(|err| {
            format!("re-parsing serialized dictionary {serialized:?} failed: {err:?}")
        })?;
        if reparsed != dict || reparsed.serialize() != serialized {
            return Err(format!(
                "dictionary round-trip mismatch for {input:?}: {serialized:?} vs {:?}",
                reparsed.serialize()
            ));
        }

        let mut deduped: Vec<(String, String)> = Vec::new();
        for (key, value) in &raw_entries {
            if let Some(existing) = deduped.iter_mut().find(|(k, _)| k == key) {
                existing.1 = value.clone();
            } else {
                deduped.push((key.clone(), value.clone()));
            }
        }
        let via_entries = structured_fields::serialize_dictionary(&deduped);
        if via_entries != serialized {
            return Err(format!(
                "serialize_dictionary mismatch for {input:?}: {via_entries:?} vs {serialized:?}"
            ));
        }
        for (key, expected_member) in &deduped {
            let actual = dict.member(key).map(|m| m.serialize());
            if actual.as_deref() != Some(expected_member.as_str()) {
                return Err(format!(
                    "dictionary member lookup mismatch for key {key:?}: {actual:?} vs {expected_member:?}"
                ));
            }
        }

        Ok(())
    }

    pub fn compute_sha256(body: &[u8]) -> [u8; 32] {
        crate::sha256::compute(body)
    }

    pub fn encode_base64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    //= references/rfc/rfc9530.txt#section-2
    //= type=test
    //# The Content-Digest HTTP field can be used in requests and responses
    //# to communicate digests that are calculated using a hashing algorithm
    //# applied to the actual message content (see Section 6.4 of [HTTP]).
    //# It is a Dictionary (see Section 3.2 of [STRUCTURED-FIELDS]), where
    //# each:
    //#
    //# *  key conveys the hashing algorithm (see Section 5) used to compute
    //#    the digest;
    //#
    //# *  value is a Byte Sequence (Section 3.3.5 of [STRUCTURED-FIELDS])
    //#    that conveys an encoded version of the byte output produced by the
    //#    digest calculation.
    //= references/rfc/rfc9530.txt#section-5
    //= type=test
    //# Algorithms with a status value of "Active" are suitable for many
    //# purposes and it is RECOMMENDED that applications use these
    //# algorithms.
    #[test]
    fn formats_sha256_content_digest() {
        let value = sha256_content_digest_value(b"hello");
        assert_eq!(
            value,
            HeaderValue::from_static("sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:")
        );
    }

    #[test]
    fn formats_precomputed_sha256_content_digest() {
        let value = sha256_content_digest_value_from_digest(crate::sha256::compute(b"hello"));
        assert_eq!(
            value,
            HeaderValue::from_static("sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:")
        );
    }

    #[test]
    fn inserts_sha256_content_digest() {
        let mut headers = HeaderMap::new();

        insert_sha256_content_digest(&mut headers, b"hello");

        assert_eq!(
            headers
                .get(HeaderName::from_static(CONTENT_DIGEST))
                .unwrap(),
            HeaderValue::from_static("sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:")
        );
    }

    //= references/rfc/rfc9530.txt#section-2
    //= type=test
    //# The Content-Digest HTTP field can be used in requests and responses
    //# to communicate digests that are calculated using a hashing algorithm
    //# applied to the actual message content (see Section 6.4 of [HTTP]).
    //# It is a Dictionary (see Section 3.2 of [STRUCTURED-FIELDS]), where
    //# each:
    //#
    //# *  key conveys the hashing algorithm (see Section 5) used to compute
    //#    the digest;
    //#
    //# *  value is a Byte Sequence (Section 3.3.5 of [STRUCTURED-FIELDS])
    //#    that conveys an encoded version of the byte output produced by the
    //#    digest calculation.
    #[test]
    fn verifies_sha256_content_digest() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static(CONTENT_DIGEST),
            HeaderValue::from_static("sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:"),
        );

        verify_sha256_content_digest(&headers, b"hello").unwrap();
    }

    #[test]
    fn rejects_mismatched_sha256_content_digest() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static(CONTENT_DIGEST),
            HeaderValue::from_static("sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:"),
        );

        assert!(matches!(
            verify_sha256_content_digest(&headers, b"goodbye"),
            Err(MessageSignatureError::ContentDigestMismatch)
        ));
    }

    //= references/rfc/rfc9530.txt#section-2
    //= type=test
    //# The Content-Digest HTTP field can be used in requests and responses
    //# to communicate digests that are calculated using a hashing algorithm
    //# applied to the actual message content (see Section 6.4 of [HTTP]).
    //# It is a Dictionary (see Section 3.2 of [STRUCTURED-FIELDS]), where
    //# each:
    //#
    //# *  key conveys the hashing algorithm (see Section 5) used to compute
    //#    the digest;
    //#
    //# *  value is a Byte Sequence (Section 3.3.5 of [STRUCTURED-FIELDS])
    //#    that conveys an encoded version of the byte output produced by the
    //#    digest calculation.
    #[test]
    fn matches_rfc9530_sample_vectors_and_rejects_malformed_byte_sequences() {
        // RFC 9530 Appendix B.2: empty content digest.
        let empty = sha256_content_digest_value(b"");
        assert_eq!(
            empty,
            HeaderValue::from_static("sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:")
        );

        // RFC 9530 Appendix D: {"hello": "world"} without trailing LF.
        let json = sha256_content_digest_value(br#"{"hello": "world"}"#);
        assert_eq!(
            json,
            HeaderValue::from_static("sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:")
        );

        // Non-byte-sequence or syntactically invalid values are rejected.
        for malformed in [
            r#"sha-256="LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=""#,
            "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=",
            "sha-256=:!!!not-base64!!!:",
            "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:trailing",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static(CONTENT_DIGEST),
                HeaderValue::from_str(malformed).unwrap(),
            );
            assert!(
                matches!(
                    verify_sha256_content_digest(&headers, b"hello"),
                    Err(MessageSignatureError::MalformedContentDigest)
                ),
                "expected MalformedContentDigest for {malformed}"
            );
        }
    }

    //= references/rfc/rfc9530.txt#section-2
    //= type=test
    //# A recipient MAY ignore any or all digests.  Application-specific
    //# behavior or local policy MAY set additional constraints on the
    //# processing and validation practices of the conveyed digests.
    #[test]
    fn verifies_sha256_among_multiple_algorithms_and_header_lines() {
        let mut headers = HeaderMap::new();
        headers.append(
            HeaderName::from_static(CONTENT_DIGEST),
            HeaderValue::from_static(
                "sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:",
            ),
        );
        headers.append(
            HeaderName::from_static(CONTENT_DIGEST),
            HeaderValue::from_static(
                "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:;foo=1",
            ),
        );

        verify_sha256_content_digest(&headers, b"hello").unwrap();
    }

    //= references/rfc/rfc9530.txt#section-5
    //= type=test
    //# Algorithms with a status value of "Deprecated" either provide none of
    //# these properties or are known to be weak (see [NO-MD5] and [NO-SHA]).
    //# These algorithms MAY be used to preserve integrity against
    //# corruption, but MUST NOT be used in a potentially adversarial
    //# setting, for example, when signing Integrity fields' values for
    //# authenticity.
    #[test]
    fn rejects_deprecated_algorithms_during_signature_verification() {
        // RFC 9530 §7.2 / Appendix D deprecated algorithms.
        for header_val in [
            "md5=:Sd/dVLAcvNLSq16eXua5uQ==:",
            "sha=:07CavjDP4u3/TungoUHJO/Wzr4c=:",
            "unixsum=:GQU=:",
            "unixcksum=:7zsHAA==:",
            "adler=:OZkGFw==:",
            "crc32c=:Q3lHIA==:",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static(CONTENT_DIGEST),
                HeaderValue::from_static(header_val),
            );
            assert!(
                matches!(
                    verify_sha256_content_digest(&headers, br#"{"hello": "world"}"#),
                    Err(MessageSignatureError::UnsupportedContentDigestAlgorithm)
                ),
                "expected deprecated algorithm to be rejected: {header_val}"
            );
        }
    }
}
