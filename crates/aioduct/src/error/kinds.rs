use super::{AioductError, HttpProtocolError};

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UnsupportedCapability {
    Http3RequestTrailers,
}

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
impl UnsupportedCapability {
    pub(crate) fn into_error(self) -> AioductError {
        AioductError::Unsupported(self.message().to_owned())
    }

    fn message(self) -> &'static str {
        match self {
            Self::Http3RequestTrailers => "HTTP/3 request trailers are not supported by aioduct",
        }
    }
}

/// Request payload format that failed to serialize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BodyEncodeKind {
    /// JSON request body serialization (`serde_json`).
    Json,
    /// URL-encoded HTML form body serialization (`serde_urlencoded`).
    Form,
    /// URL query-string serialization (`serde_urlencoded`).
    Query,
}

impl std::fmt::Display for BodyEncodeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Json => "JSON",
            Self::Form => "form",
            Self::Query => "query",
        })
    }
}

/// Machine-readable category of a JSON decoding error (`serde_json::error::Category`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JsonErrorCategory {
    /// Input was not syntactically valid JSON.
    Syntax,
    /// Input was syntactically valid JSON but did not match the target schema/type.
    Data,
    /// Input ended prematurely while parsing a JSON value.
    Eof,
    /// Underlying reader I/O failure during JSON decoding.
    Io,
}

impl std::fmt::Display for JsonErrorCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Syntax => "syntax",
            Self::Data => "data",
            Self::Eof => "unexpected EOF",
            Self::Io => "I/O",
        })
    }
}

/// Compression algorithm whose response-body decoder failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecompressEncoding {
    /// `gzip` / `x-gzip` content coding (RFC 9110 §8.4.1.3).
    Gzip,
    /// `deflate` zlib content coding (RFC 9110 §8.4.1.2).
    Deflate,
    /// `br` Brotli content coding (RFC 7932).
    Brotli,
    /// `zstd` Zstandard content coding (RFC 8878).
    Zstd,
}

impl std::fmt::Display for DecompressEncoding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Brotli => "brotli",
            Self::Zstd => "zstd",
        })
    }
}

/// Machine-readable classification of a response-body decoding failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BodyDecodeKind {
    /// Strict UTF-8 validation failed on a response body.
    Utf8 {
        /// Byte index in the input up to which the payload was valid UTF-8.
        valid_up_to: usize,
        /// Length of the invalid byte sequence, or `None` on unexpected end of input.
        error_len: Option<usize>,
    },
    /// JSON deserialization failed on a response body.
    Json {
        /// High-level `serde_json` failure category.
        category: JsonErrorCategory,
        /// One-based line number where decoding failed.
        line: usize,
        /// One-based column number where decoding failed (may be `0` before the
        /// first character on a line).
        column: usize,
    },
    /// Content-Encoding decompression failed on a response body.
    Decompress {
        /// Compression algorithm that rejected the payload.
        encoding: DecompressEncoding,
        /// Underlying decoder `std::io::ErrorKind`.
        io_kind: std::io::ErrorKind,
    },
}

impl std::fmt::Display for BodyDecodeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Utf8 { .. } => f.write_str("UTF-8"),
            Self::Json { .. } => f.write_str("JSON"),
            Self::Decompress { encoding, .. } => write!(f, "{encoding} decompression"),
        }
    }
}

/// Why initial endpoint discovery failed, independent of the DNS backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EndpointDiscoveryErrorKind {
    /// An I/O failure, including [`std::io::ErrorKind::TimedOut`].
    Io(std::io::ErrorKind),
    /// A lookup deadline elapsed without an I/O error.
    Timeout,
    /// The DNS server returned `SERVFAIL`.
    ServFail,
    /// Another retryable resolver failure, such as an overloaded resolver.
    Transient,
    /// A non-retryable or unclassified failure.
    Permanent,
}

/// Why no endpoint is eligible for a new request.
///
/// A failed lookup without an established view is reported separately as
/// [`AioductError::EndpointDiscovery`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NoEndpointsReason {
    /// The selected DNS view confirmed that the service has no addresses.
    ConfirmedEmpty,
    /// All previously confirmed addresses exceeded the configured stale limit.
    MaxStaleExceeded,
    /// All members failed active readiness checks.
    AllUnready,
    /// Passive failure isolation excludes every member.
    AllIsolated,
    /// No address matches the client's effective address family.
    AddressFamilyMismatch,
}

impl std::fmt::Display for NoEndpointsReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ConfirmedEmpty => "DNS confirmed an empty address set",
            Self::MaxStaleExceeded => "all addresses exceeded max_stale",
            Self::AllUnready => "all endpoints are unready",
            Self::AllIsolated => "all endpoints are isolated",
            Self::AddressFamilyMismatch => "no address matches the configured address family",
        })
    }
}

/// The specific pool limit that was reached.
///
/// `#[non_exhaustive]` so additional limit kinds (for example a global
/// connection cap or a pending-acquire cap) can be added without a breaking
/// change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PoolLimitKind {
    /// The `pool_max_connections_per_key` cap was reached for the target pool key.
    MaxConnectionsPerKey,
    /// HTTP/2 negotiation is in progress or all allowed connections are busy.
    Http2Busy,
    /// The global `pool_max_waiters` bound was reached.
    MaxWaiters,
}

impl std::fmt::Display for PoolLimitKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let description = match self {
            Self::MaxConnectionsPerKey => "max physical connections per key reached",
            Self::Http2Busy => "no HTTP/2 exchange or negotiation available immediately",
            Self::MaxWaiters => "max pool waiters reached",
        };
        f.write_str(description)
    }
}

impl From<http::Error> for AioductError {
    fn from(error: http::Error) -> Self {
        if error.is::<http::header::InvalidHeaderName>()
            || error.is::<http::header::InvalidHeaderValue>()
            || error.is::<http::header::MaxSizeReached>()
        {
            Self::InvalidHeader(error.to_string())
        } else if error.is::<http::uri::InvalidUri>() || error.is::<http::uri::InvalidUriParts>() {
            Self::InvalidUrl(error.to_string())
        } else if error.is::<http::method::InvalidMethod>() {
            Self::InvalidMethod(error.to_string())
        } else if error.is::<http::status::InvalidStatusCode>() {
            Self::HttpProtocol(HttpProtocolError::Parse {
                message: error.to_string(),
            })
        } else {
            Self::HttpProtocol(HttpProtocolError::Protocol {
                version: None,
                message: error.to_string(),
            })
        }
    }
}

impl AioductError {
    /// Snapshot a strict UTF-8 decoding failure into [`AioductError::BodyDecode`].
    #[cfg(any(
        all(
            not(feature = "charset"),
            any(not(target_arch = "wasm32"), feature = "wasi-p2")
        ),
        test
    ))]
    pub(crate) fn from_utf8_decode_error(error: &std::str::Utf8Error) -> Self {
        Self::BodyDecode {
            kind: BodyDecodeKind::Utf8 {
                valid_up_to: error.valid_up_to(),
                error_len: error.error_len(),
            },
            message: error.to_string(),
        }
    }

    /// Snapshot a `serde_json` serialization failure into [`AioductError::BodyEncode`].
    #[cfg(feature = "json")]
    pub(crate) fn from_serde_json_encode_error(error: &serde_json::Error) -> Self {
        Self::BodyEncode {
            kind: BodyEncodeKind::Json,
            message: error.to_string(),
        }
    }

    /// Snapshot a `serde_json` deserialization failure into [`AioductError::BodyDecode`].
    #[cfg(feature = "json")]
    pub(crate) fn from_serde_json_decode_error(error: &serde_json::Error) -> Self {
        let category = match error.classify() {
            serde_json::error::Category::Io => JsonErrorCategory::Io,
            serde_json::error::Category::Syntax => JsonErrorCategory::Syntax,
            serde_json::error::Category::Data => JsonErrorCategory::Data,
            serde_json::error::Category::Eof => JsonErrorCategory::Eof,
        };
        Self::BodyDecode {
            kind: BodyDecodeKind::Json {
                category,
                line: error.line(),
                column: error.column(),
            },
            message: error.to_string(),
        }
    }
}

pub(super) fn download_too_large_message(limit_bytes: u64, actual_bytes: Option<u64>) -> String {
    match actual_bytes {
        Some(actual) => {
            format!(
                "download exceeded the configured limit of {limit_bytes} bytes (actual: {actual} bytes)"
            )
        }
        None => format!("download exceeded the configured limit of {limit_bytes} bytes"),
    }
}

pub(super) fn pool_limit_message(kind: &PoolLimitKind, limit: &Option<usize>) -> String {
    match limit {
        Some(limit) => format!("pool limit reached: {kind} (limit: {limit})"),
        None => format!("pool limit reached: {kind}"),
    }
}
