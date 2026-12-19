//! Structured, value-typed errors for parallel range downloads.

use std::fmt;

/// Why a `206 Partial Content` response's `Content-Range` header was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContentRangeErrorKind {
    /// The `206 Partial Content` response omitted the required `Content-Range` header.
    Missing,
    /// The `206 Partial Content` response contained multiple `Content-Range` headers.
    Multiple,
    /// The `Content-Range` header value was not valid UTF-8.
    NonUtf8,
    /// The `Content-Range` header value was malformed or an unsatisfied range (`bytes */N`).
    Invalid,
    /// The `Content-Range` byte span overflowed `u64` length arithmetic.
    Overflow,
}

impl fmt::Display for ContentRangeErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "missing required Content-Range header",
            Self::Multiple => "multiple Content-Range headers",
            Self::NonUtf8 => "non-UTF-8 Content-Range header",
            Self::Invalid => "invalid Content-Range",
            Self::Overflow => "overflowed Content-Range",
        })
    }
}

/// Which HTTP representation validator header failed verification during a
/// ranged download (RFC 9110 §§8.8.2, 8.8.3, 13.1.5, 15.3.7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValidatorHeader {
    /// The `ETag` representation validator header.
    Etag,
    /// The `Last-Modified` representation validator header.
    LastModified,
}

impl fmt::Display for ValidatorHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Etag => "ETag",
            Self::LastModified => "Last-Modified",
        })
    }
}

/// Why a ranged download's representation validator check failed (RFC 9110
/// §§8.8.3, 13.1.5, 15.3.7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValidatorMismatchKind {
    /// A `206` part carried a valid strong validator that differed from the
    /// probe's selected validator.
    ValueMismatch,
    /// A `206` part omitted the required strong `ETag` validator.
    Missing,
    /// A `206` part carried a weak or syntactically invalid UTF-8 validator
    /// header (such as `W/"v1"`).
    Unusable,
    /// A `206` part carried a non-UTF-8 unusable `ETag` or non-UTF-8
    /// `Last-Modified` header.
    NonUtf8,
    /// A `206` part carried multiple `ETag` or `Last-Modified` headers.
    MultipleHeaders,
    /// A `206` part carried an unexpected strong `ETag` while combining under
    /// a `Last-Modified`-only precondition.
    UnexpectedEtag,
}

impl fmt::Display for ValidatorMismatchKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ValueMismatch => "validator value mismatch",
            Self::Missing => "missing required validator",
            Self::Unusable => "weak or invalid validator header",
            Self::NonUtf8 => "non-UTF-8 validator header",
            Self::MultipleHeaders => "multiple validator headers",
            Self::UnexpectedEtag => "unexpected ETag under Last-Modified precondition",
        })
    }
}

/// Why a parallel chunk download worker failed outside normal HTTP or sink errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChunkWorkerFailureKind {
    /// A worker task panicked while downloading a chunk.
    Panicked,
    /// A worker task was cancelled or dropped unexpectedly before completing.
    Cancelled,
    /// The coordinator channel closed before any worker reported a terminal signal.
    Aborted,
    /// Workers remained attached to the shared job state after task group drain.
    StillActive,
}

impl fmt::Display for ChunkWorkerFailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Panicked => "parallel chunk download worker panicked",
            Self::Cancelled => "parallel chunk download worker cancelled unexpectedly",
            Self::Aborted => "parallel chunk download aborted unexpectedly",
            Self::StillActive => "parallel chunk download workers still active",
        })
    }
}

/// Structured, value-typed errors produced by parallel range downloads
/// (`chunk_download`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ChunkDownloadError {
    /// The requested inclusive byte range `[start, end]` is invalid for `total`.
    #[error("invalid requested byte range {start}-{end} for total length {total}")]
    InvalidRange {
        /// Inclusive start offset requested.
        start: u64,
        /// Inclusive end offset requested.
        end: u64,
        /// Total length of the representation in bytes.
        total: u64,
    },

    /// A single-range `206 Partial Content` response unexpectedly returned
    /// `multipart/byteranges` (RFC 9110 §15.3.7.2).
    #[error("206 response returned unexpected multipart/byteranges for a single-range request")]
    UnexpectedMultipartByteRanges,

    /// A `206 Partial Content` response had a missing, duplicate, non-UTF-8,
    /// invalid, or overflowing `Content-Range` header (RFC 9110 §§14.4, 15.3.7).
    #[error("{}", invalid_content_range_message(*.kind, .raw.as_deref()))]
    InvalidContentRange {
        /// Machine-readable reason the `Content-Range` header was rejected.
        kind: ContentRangeErrorKind,
        /// Raw `Content-Range` header text when available.
        raw: Option<String>,
    },

    /// A `206 Partial Content` response's `Content-Range` byte span did not
    /// match the requested range or a valid RFC 9110 §15.3.7 prefix subrange.
    #[error(
        "Content-Range mismatch: expected bytes {expected_start}-{expected_end}, got {actual_start}-{actual_end}"
    )]
    ContentRangeSpanMismatch {
        /// Expected inclusive start offset.
        expected_start: u64,
        /// Expected inclusive end offset.
        expected_end: u64,
        /// Observed inclusive start offset.
        actual_start: u64,
        /// Observed inclusive end offset.
        actual_end: u64,
    },

    /// A `206 Partial Content` response reported a `complete-length` that
    /// differed from the representation size established by the probe.
    #[error("Content-Range total mismatch: expected {expected}, got {actual}")]
    ContentRangeTotalMismatch {
        /// Expected complete representation length in bytes.
        expected: u64,
        /// Observed complete representation length in bytes.
        actual: u64,
    },

    /// A `206 Partial Content` response's `Content-Length` disagreed with its
    /// `Content-Range` byte span length (RFC 9110 §15.3.7).
    #[error("Content-Length mismatch: expected {expected} bytes, got {actual}")]
    ContentLengthMismatch {
        /// Expected content length derived from `Content-Range`.
        expected: u64,
        /// Observed `Content-Length` header value.
        actual: u64,
    },

    /// A ranged download could not safely combine responses because the
    /// representation validator changed or was omitted (RFC 9110 §§15.3.7,
    /// 15.3.7.3).
    #[error("{}", validator_mismatch_message(*.header, *.kind, .expected, .actual.as_deref()))]
    ValidatorMismatch {
        /// Which validator header (`ETag` or `Last-Modified`) failed the check.
        header: ValidatorHeader,
        /// Machine-readable reason the validator check failed.
        kind: ValidatorMismatchKind,
        /// Expected strong validator captured from the initial probe response.
        expected: String,
        /// Validator observed on the mismatched response, or `None` when
        /// omitted or ambiguous due to multiple headers.
        actual: Option<String>,
    },

    /// A `206 Partial Content` part reported a different `Content-Encoding`
    /// chain than the representation established earlier in the download.
    #[error("chunk content-encoding mismatch: expected {expected:?}, got {actual:?}")]
    ContentEncodingMismatch {
        /// Expected normalized `Content-Encoding` sequence.
        expected: Vec<String>,
        /// Observed normalized `Content-Encoding` sequence.
        actual: Vec<String>,
    },

    /// A chunk response body delivered fewer or more bytes than its validated
    /// byte range length.
    #[error("{}", body_length_mismatch_message(*.expected, *.actual))]
    BodyLengthMismatch {
        /// Expected byte length of the chunk body.
        expected: u64,
        /// Actual byte count received when truncated, or `None` when the body
        /// exceeded `expected`.
        actual: Option<u64>,
    },

    /// A download or chunk length exceeded `usize::MAX` and cannot be buffered
    /// in addressable memory.
    #[error("download size {bytes} exceeds addressable memory")]
    SizeExceedsAddressableMemory {
        /// Size in bytes that exceeded addressable memory.
        bytes: u64,
    },

    /// Fallible buffer reservation for a chunk or reassembly buffer failed.
    #[error("chunk download buffer allocation failed: {message}")]
    AllocationFailed {
        /// Diagnostic text from the failed reservation.
        message: String,
    },

    /// A parallel chunk download worker failed unexpectedly.
    #[error("{kind}")]
    WorkerFailure {
        /// Machine-readable worker failure classification.
        kind: ChunkWorkerFailureKind,
    },

    /// A caller-supplied `ChunkSink` reported a destination failure.
    #[error("chunk sink error: {0}")]
    Sink(String),
}

fn invalid_content_range_message(kind: ContentRangeErrorKind, raw: Option<&str>) -> String {
    match (kind, raw) {
        (ContentRangeErrorKind::Missing, _) => {
            "206 response is missing required Content-Range header".to_owned()
        }
        (ContentRangeErrorKind::Multiple, _) => {
            "206 response contains multiple Content-Range headers".to_owned()
        }
        (ContentRangeErrorKind::NonUtf8, Some(raw)) => {
            format!("206 response has non-UTF-8 Content-Range header: {raw}")
        }
        (ContentRangeErrorKind::NonUtf8, None) => {
            "206 response has non-UTF-8 Content-Range header".to_owned()
        }
        (ContentRangeErrorKind::Invalid, Some(raw)) => {
            format!("206 response has invalid Content-Range `{raw}`")
        }
        (ContentRangeErrorKind::Invalid, None) => {
            "206 response has invalid Content-Range".to_owned()
        }
        (ContentRangeErrorKind::Overflow, Some(raw)) => {
            format!("206 response has overflowed Content-Range `{raw}`")
        }
        (ContentRangeErrorKind::Overflow, None) => {
            "206 response has overflowed Content-Range".to_owned()
        }
    }
}

fn validator_mismatch_message(
    header: ValidatorHeader,
    kind: ValidatorMismatchKind,
    expected: &str,
    actual: Option<&str>,
) -> String {
    match (kind, actual) {
        (ValidatorMismatchKind::Missing, _) => format!(
            "representation validator mismatch ({header}): expected {expected}, but response omitted validator"
        ),
        (ValidatorMismatchKind::MultipleHeaders, _) => format!(
            "representation validator mismatch ({header}): expected {expected}, but response contained multiple {header} headers"
        ),
        (ValidatorMismatchKind::UnexpectedEtag, Some(actual)) => format!(
            "representation validator mismatch ({header}): expected {expected}, but response carried unexpected ETag {actual}"
        ),
        (ValidatorMismatchKind::UnexpectedEtag, None) => format!(
            "representation validator mismatch ({header}): expected {expected}, but response carried unexpected ETag"
        ),
        (ValidatorMismatchKind::NonUtf8, Some(actual)) => format!(
            "representation validator mismatch ({header}): expected {expected}, got non-UTF-8 {header} header `{actual}`"
        ),
        (ValidatorMismatchKind::NonUtf8, None) => format!(
            "representation validator mismatch ({header}): expected {expected}, got non-UTF-8 {header} header"
        ),
        (ValidatorMismatchKind::ValueMismatch | ValidatorMismatchKind::Unusable, Some(actual)) => {
            format!(
                "representation validator mismatch ({header}): expected {expected}, got {actual}"
            )
        }
        (ValidatorMismatchKind::ValueMismatch | ValidatorMismatchKind::Unusable, None) => {
            format!("representation validator mismatch ({header}): expected {expected} ({kind})")
        }
    }
}

fn body_length_mismatch_message(expected: u64, actual: Option<u64>) -> String {
    match actual {
        Some(actual) => {
            format!("chunk body length mismatch: expected {expected} bytes, got {actual}")
        }
        None => format!(
            "chunk body length mismatch: expected {expected} bytes, received more than {expected} bytes"
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as StdError;

    use super::*;
    use crate::AioductError;

    fn sample_variants() -> Vec<ChunkDownloadError> {
        vec![
            ChunkDownloadError::InvalidRange {
                start: 10,
                end: 5,
                total: 100,
            },
            ChunkDownloadError::UnexpectedMultipartByteRanges,
            ChunkDownloadError::InvalidContentRange {
                kind: ContentRangeErrorKind::Missing,
                raw: None,
            },
            ChunkDownloadError::InvalidContentRange {
                kind: ContentRangeErrorKind::Multiple,
                raw: None,
            },
            ChunkDownloadError::InvalidContentRange {
                kind: ContentRangeErrorKind::NonUtf8,
                raw: Some("invalid utf-8".to_owned()),
            },
            ChunkDownloadError::InvalidContentRange {
                kind: ContentRangeErrorKind::Invalid,
                raw: Some("bytes */12".to_owned()),
            },
            ChunkDownloadError::InvalidContentRange {
                kind: ContentRangeErrorKind::Overflow,
                raw: Some("bytes 0-18446744073709551615/*".to_owned()),
            },
            ChunkDownloadError::ContentRangeSpanMismatch {
                expected_start: 4,
                expected_end: 7,
                actual_start: 0,
                actual_end: 3,
            },
            ChunkDownloadError::ContentRangeTotalMismatch {
                expected: 12,
                actual: 20,
            },
            ChunkDownloadError::ContentLengthMismatch {
                expected: 4,
                actual: 8,
            },
            ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::Etag,
                kind: ValidatorMismatchKind::ValueMismatch,
                expected: "\"v1\"".to_owned(),
                actual: Some("\"v2\"".to_owned()),
            },
            ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::Etag,
                kind: ValidatorMismatchKind::Missing,
                expected: "\"v1\"".to_owned(),
                actual: None,
            },
            ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::Etag,
                kind: ValidatorMismatchKind::Unusable,
                expected: "\"v1\"".to_owned(),
                actual: Some("W/\"v1\"".to_owned()),
            },
            ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::Etag,
                kind: ValidatorMismatchKind::NonUtf8,
                expected: "\"v1\"".to_owned(),
                actual: Some("\\xff".to_owned()),
            },
            ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::Etag,
                kind: ValidatorMismatchKind::MultipleHeaders,
                expected: "\"v1\"".to_owned(),
                actual: None,
            },
            ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::LastModified,
                kind: ValidatorMismatchKind::MultipleHeaders,
                expected: "Wed, 21 Oct 2015 07:28:00 GMT".to_owned(),
                actual: None,
            },
            ChunkDownloadError::ValidatorMismatch {
                header: ValidatorHeader::Etag,
                kind: ValidatorMismatchKind::UnexpectedEtag,
                expected: "Wed, 21 Oct 2015 07:28:00 GMT".to_owned(),
                actual: Some("\"v1\"".to_owned()),
            },
            ChunkDownloadError::ContentEncodingMismatch {
                expected: vec!["gzip".to_owned()],
                actual: vec!["br".to_owned()],
            },
            ChunkDownloadError::BodyLengthMismatch {
                expected: 16,
                actual: Some(8),
            },
            ChunkDownloadError::BodyLengthMismatch {
                expected: 16,
                actual: None,
            },
            ChunkDownloadError::SizeExceedsAddressableMemory { bytes: u64::MAX },
            ChunkDownloadError::AllocationFailed {
                message: "memory allocation failed".to_owned(),
            },
            ChunkDownloadError::WorkerFailure {
                kind: ChunkWorkerFailureKind::Panicked,
            },
            ChunkDownloadError::WorkerFailure {
                kind: ChunkWorkerFailureKind::Cancelled,
            },
            ChunkDownloadError::WorkerFailure {
                kind: ChunkWorkerFailureKind::Aborted,
            },
            ChunkDownloadError::WorkerFailure {
                kind: ChunkWorkerFailureKind::StillActive,
            },
            ChunkDownloadError::Sink("disk full".to_owned()),
        ]
    }

    #[test]
    fn chunk_download_error_clone_eq_display_and_no_source() {
        let variants = sample_variants();
        for (i, err) in variants.iter().enumerate() {
            assert_eq!(err.clone(), *err);
            assert!(!err.to_string().is_empty());
            assert!(
                err.source().is_none(),
                "value-typed ChunkDownloadError must not expose Error::source(): {err:?}"
            );
            for (j, other) in variants.iter().enumerate() {
                assert_eq!(i == j, err == other);
            }

            let wrapped = AioductError::from(err.clone());
            assert!(wrapped.is_chunk_download());
            assert_eq!(wrapped.chunk_download(), Some(err));
            assert!(!wrapped.is_connect());
            assert!(!wrapped.is_timeout());
            assert!(!wrapped.is_closed());
            assert!(wrapped.source().is_none());
            assert_eq!(
                wrapped.is_validator_mismatch(),
                matches!(err, ChunkDownloadError::ValidatorMismatch { .. })
            );
        }
    }

    #[test]
    fn supporting_enums_display_and_equality() {
        let cr_kinds = [
            ContentRangeErrorKind::Missing,
            ContentRangeErrorKind::Multiple,
            ContentRangeErrorKind::NonUtf8,
            ContentRangeErrorKind::Invalid,
            ContentRangeErrorKind::Overflow,
        ];
        for (i, kind) in cr_kinds.iter().enumerate() {
            assert!(!kind.to_string().is_empty());
            for (j, other) in cr_kinds.iter().enumerate() {
                assert_eq!(i == j, kind == other);
            }
        }

        let worker_kinds = [
            ChunkWorkerFailureKind::Panicked,
            ChunkWorkerFailureKind::Cancelled,
            ChunkWorkerFailureKind::Aborted,
            ChunkWorkerFailureKind::StillActive,
        ];
        for (i, kind) in worker_kinds.iter().enumerate() {
            assert!(!kind.to_string().is_empty());
            for (j, other) in worker_kinds.iter().enumerate() {
                assert_eq!(i == j, kind == other);
            }
        }

        let validator_headers = [ValidatorHeader::Etag, ValidatorHeader::LastModified];
        for (i, header) in validator_headers.iter().enumerate() {
            assert!(!header.to_string().is_empty());
            for (j, other) in validator_headers.iter().enumerate() {
                assert_eq!(i == j, header == other);
            }
        }

        let validator_kinds = [
            ValidatorMismatchKind::ValueMismatch,
            ValidatorMismatchKind::Missing,
            ValidatorMismatchKind::Unusable,
            ValidatorMismatchKind::NonUtf8,
            ValidatorMismatchKind::MultipleHeaders,
            ValidatorMismatchKind::UnexpectedEtag,
        ];
        for (i, kind) in validator_kinds.iter().enumerate() {
            assert!(!kind.to_string().is_empty());
            for (j, other) in validator_kinds.iter().enumerate() {
                assert_eq!(i == j, kind == other);
            }
        }
    }
}
