use std::net::SocketAddr;
#[cfg(any(
    all(not(target_arch = "wasm32"), feature = "rustls"),
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
use std::{error::Error, io, sync::Arc};

use http::Uri;

pub use crate::chunk_download_error::{
    ChunkDownloadError, ChunkWorkerFailureKind, ContentRangeErrorKind, ValidatorHeader,
    ValidatorMismatchKind,
};
pub use crate::http_protocol_error::{
    Http2Initiator, HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicCloseKind,
    QuicConnectErrorKind, QuicDriverErrorKind,
};
#[cfg(feature = "wasi-p2")]
pub use crate::wasi_p2::{WasiError, WasiRequestOption, WasiResourceOperation};

#[cfg(feature = "http3")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UnsupportedCapability {
    Http3RequestTrailers,
}

#[cfg(feature = "http3")]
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

/// Value-typed snapshot of a [`std::io::Error`].
///
/// Captures the error kind, optional OS error code, and diagnostic message so
/// [`AioductError`] remains `Clone + PartialEq + Eq` without heap-erased
/// `dyn Error` or `Arc` wrappers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct IoError {
    kind: std::io::ErrorKind,
    os_code: Option<i32>,
    message: String,
}

impl IoError {
    /// Create a value-typed I/O error with a kind and diagnostic message.
    ///
    /// An empty message is normalized to the display text of `kind` so
    /// `IoError::new(kind, "")` equals `IoError::from(kind)`.
    pub fn new(kind: std::io::ErrorKind, message: impl Into<String>) -> Self {
        let message = message.into();
        let message = if message.is_empty() {
            kind.to_string()
        } else {
            message
        };
        Self {
            kind,
            os_code: None,
            message,
        }
    }

    /// Attach a raw operating-system error code to this I/O error.
    pub fn with_os_code(mut self, os_code: i32) -> Self {
        self.os_code = Some(os_code);
        self
    }

    /// Snapshot an operating-system error code via `std::io::Error::from_raw_os_error`.
    pub fn from_raw_os_error(code: i32) -> Self {
        Self::from(std::io::Error::from_raw_os_error(code))
    }

    /// Returns the corresponding [`std::io::ErrorKind`].
    pub fn kind(&self) -> std::io::ErrorKind {
        self.kind
    }

    /// Returns the raw operating-system error code, if this error originated from the OS.
    pub fn raw_os_error(&self) -> Option<i32> {
        self.os_code
    }

    /// Returns the diagnostic message captured from the I/O error.
    pub fn message(&self) -> &str {
        &self.message
    }
}

fn format_io_error_message(error: &std::io::Error) -> String {
    let mut message = error.to_string();
    let mut cursor: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(error);
    while let Some(source) = cursor {
        let part = source.to_string();
        if !part.is_empty() && !message.contains(&part) {
            if !message.is_empty() {
                message.push_str(": ");
            }
            message.push_str(&part);
        }
        cursor = source.source();
    }
    if message.is_empty() {
        message = error.kind().to_string();
    }
    message
}

impl From<&std::io::Error> for IoError {
    fn from(error: &std::io::Error) -> Self {
        Self {
            kind: error.kind(),
            os_code: error.raw_os_error(),
            message: format_io_error_message(error),
        }
    }
}

impl From<std::io::Error> for IoError {
    fn from(error: std::io::Error) -> Self {
        Self::from(&error)
    }
}

impl From<std::io::ErrorKind> for IoError {
    fn from(kind: std::io::ErrorKind) -> Self {
        Self {
            kind,
            os_code: None,
            message: kind.to_string(),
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

/// Errors that can occur during HTTP operations.
///
/// This is the public error type for every fallible aioduct API. Match it
/// directly, or use a classifier such as [`is_timeout`], [`is_pool_limit`], or
/// [`url`] when only the failure class matters.
///
/// [`is_timeout`]: AioductError::is_timeout
/// [`is_pool_limit`]: AioductError::is_pool_limit
/// [`url`]: AioductError::url
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AioductError {
    /// A structured HTTP/1.x, HTTP/2, HTTP/3, or QUIC protocol error.
    HttpProtocol(HttpProtocolError),

    /// A value-typed I/O error (connection refused, broken pipe, etc.).
    Io(IoError),

    /// A structured TLS failure (handshake, verification, alert, ALPN, config, or PEM parsing).
    Tls(crate::tls::TlsError),

    /// The request timed out.
    Timeout,

    /// The connection attempt timed out.
    ConnectTimeout,

    /// Reading the response timed out.
    ReadTimeout,

    /// An individual SSE event exceeded the configured payload limit.
    SseEventTooLarge {
        /// The configured maximum event size in bytes.
        limit_bytes: usize,
    },

    /// A decompressed response body exceeded the configured `max_decoded_size` cap.
    DecodedSizeExceeded {
        /// The configured maximum decoded size in bytes.
        limit_bytes: u64,
    },

    /// A download exceeded the configured maximum byte limit.
    DownloadTooLarge {
        /// The configured maximum size in bytes.
        limit_bytes: u64,
        /// The advertised or observed size that exceeded the limit, when known.
        actual_bytes: Option<u64>,
    },

    /// Writing the request body timed out.
    WriteTimeout,

    /// The local bind address conflicts with the address family for load balancing.
    IncompatibleAddressFamily,

    /// Initial endpoint discovery failed without a usable answer.
    ///
    /// Each caller receives its own diagnostic. The original resolver error
    /// is available only to direct callers of `Resolve::resolve_endpoints`.
    EndpointDiscovery {
        /// Machine-readable classification used for timeouts and retries.
        kind: EndpointDiscoveryErrorKind,
        /// Diagnostic text from the resolver. Do not parse it for policy decisions.
        message: String,
    },

    /// No member of the selected service can accept a new request.
    NoAvailableEndpoints {
        /// Why the service has no eligible endpoints.
        reason: NoEndpointsReason,
    },

    /// The URL is invalid or cannot be resolved.
    InvalidUrl(String),

    /// An invalid HTTP method was encountered.
    InvalidMethod(String),

    /// The response had an unexpected or error HTTP status code (such as 4xx/5xx
    /// from `error_for_status` or a non-2xx fallback `GET` in `chunk_download`).
    Status(http::StatusCode),

    /// The redirect did not include a valid Location header.
    Redirect(String),

    /// Too many redirects were followed.
    TooManyRedirects(usize),

    /// HTTPS-only mode rejected a non-HTTPS URL.
    HttpsOnly(String),

    /// An invalid header name or value was encountered.
    InvalidHeader(String),

    /// Failed to serialize a request body or query payload.
    BodyEncode {
        /// The payload format that failed to serialize.
        kind: BodyEncodeKind,
        /// Diagnostic text from the encoder.
        message: String,
    },

    /// Failed to decode or decompress a response body.
    BodyDecode {
        /// Machine-readable decode failure classification.
        kind: BodyDecodeKind,
        /// Diagnostic text from the decoder.
        message: String,
    },

    /// A user-supplied or forwarded request body stream failed.
    BodyStream {
        /// Diagnostic text captured from the failing body stream.
        message: String,
    },

    /// The requested operation is not supported by this runtime or transport.
    Unsupported(String),

    /// A builder option that requires a positive value was set to zero.
    ZeroLimit {
        /// Name of the builder method that set the limit.
        field: &'static str,
    },

    /// A configured pool limit prevented a request from proceeding.
    PoolLimit {
        /// The specific limit that was reached.
        kind: PoolLimitKind,
        /// The configured limit value, when known.
        limit: Option<usize>,
    },

    /// The configured pool wait deadline elapsed before a resource was claimed.
    PoolWaitTimeout,

    /// A blocking client was used from within an async runtime.
    BlockingInAsyncRuntime,

    /// The blocking runtime session lock was poisoned.
    BlockingSessionPoisoned,

    /// A blocking runtime session was entered recursively.
    BlockingNestedSession,

    /// A structured DNS resolution, wire, or transport failure.
    ///
    /// Available on native targets with the `dns` Cargo feature enabled.
    #[cfg(any(
        all(feature = "dns", not(target_arch = "wasm32")),
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    #[cfg_attr(not(all(feature = "dns", not(target_arch = "wasm32"))), doc(hidden))]
    Dns(crate::dns::DnsError),

    /// A proxy configuration, HTTP `CONNECT`, or SOCKS4/SOCKS5 failure.
    Proxy(crate::proxy::ProxyError),

    /// An HTTP Message Signatures error.
    MessageSignature(crate::message_signatures::MessageSignatureError),

    /// A parallel range-download (`chunk_download`) error.
    ChunkDownload(ChunkDownloadError),

    /// WASI HTTP host setup or body/trailer policy failed.
    #[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
    WasiHost(crate::wasmtime::WasiHostError),

    /// A WASI Preview 2 HTTP guest-side error.
    #[cfg(feature = "wasi-p2")]
    Wasi(crate::wasi_p2::WasiError),

    /// An internal invariant violation inside aioduct.
    Internal {
        /// Static diagnostic describing the violated internal invariant.
        message: &'static str,
    },

    /// A failure carrying the request URL and the resolved remote address.
    Context {
        /// The URL being requested, when known.
        url: Option<Box<Uri>>,
        /// The remote address used by the failing operation, when known.
        remote_addr: Option<SocketAddr>,
        /// The underlying failure.
        source: Box<AioductError>,
    },
}

// Implement `Display` and `std::error::Error` explicitly on `AioductError`
// because `#[derive(thiserror::Error)]` resolves `#[source] Box<AioductError>`
// via `Box<T>: Error` to `&Box<AioductError>` instead of `&AioductError`, which
// breaks `Error::source().downcast_ref::<AioductError>()` across callers.
impl std::fmt::Display for AioductError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HttpProtocol(error) => error.fmt(f),
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Tls(error) => error.fmt(f),
            Self::Timeout => f.write_str("request timeout"),
            Self::ConnectTimeout => f.write_str("connect timeout"),
            Self::ReadTimeout => f.write_str("read timeout"),
            Self::SseEventTooLarge { limit_bytes } => {
                write!(f, "SSE event exceeded the configured limit of {limit_bytes} bytes")
            }
            Self::DecodedSizeExceeded { limit_bytes } => {
                write!(f, "decompressed body exceeds max size of {limit_bytes} bytes")
            }
            Self::DownloadTooLarge {
                limit_bytes,
                actual_bytes,
            } => f.write_str(&download_too_large_message(*limit_bytes, *actual_bytes)),
            Self::WriteTimeout => f.write_str("write timeout"),
            Self::IncompatibleAddressFamily => f.write_str(
                "local_address and address_family have no address family in common for client-side load balancing",
            ),
            Self::EndpointDiscovery { message, .. } => {
                write!(f, "endpoint discovery failed: {message}")
            }
            Self::NoAvailableEndpoints { reason } => {
                write!(f, "no available endpoints: {reason}")
            }
            Self::InvalidUrl(message) => write!(f, "invalid URL: {message}"),
            Self::InvalidMethod(message) => write!(f, "invalid HTTP method: {message}"),
            Self::Status(code) => write!(f, "HTTP status error: {code}"),
            Self::Redirect(message) => write!(f, "redirect error: {message}"),
            Self::TooManyRedirects(max) => write!(f, "too many redirects (max {max})"),
            Self::HttpsOnly(scheme) => write!(f, "HTTPS required but URL scheme is {scheme}"),
            Self::InvalidHeader(message) => write!(f, "invalid header: {message}"),
            Self::BodyEncode { kind, message } => {
                write!(f, "failed to encode {kind} payload: {message}")
            }
            Self::BodyDecode { kind, message } => {
                write!(f, "failed to decode {kind} body: {message}")
            }
            Self::BodyStream { message } => write!(f, "request body stream error: {message}"),
            Self::Unsupported(message) => write!(f, "unsupported operation: {message}"),
            Self::ZeroLimit { field } => write!(f, "{field} must be greater than zero"),
            Self::PoolLimit { kind, limit } => f.write_str(&pool_limit_message(kind, limit)),
            Self::PoolWaitTimeout => f.write_str("connection pool wait timed out"),
            Self::BlockingInAsyncRuntime => {
                f.write_str("blocking client cannot be used from within an async runtime")
            }
            Self::BlockingSessionPoisoned => f.write_str("blocking runtime session is poisoned"),
            Self::BlockingNestedSession => f.write_str("nested blocking runtime session"),
            #[cfg(any(
                all(feature = "dns", not(target_arch = "wasm32")),
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            Self::Dns(error) => error.fmt(f),
            Self::Proxy(error) => error.fmt(f),
            Self::MessageSignature(error) => error.fmt(f),
            Self::ChunkDownload(error) => error.fmt(f),
            #[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
            Self::WasiHost(error) => error.fmt(f),
            #[cfg(feature = "wasi-p2")]
            Self::Wasi(error) => error.fmt(f),
            Self::Internal { message } => write!(f, "internal error: {message}"),
            Self::Context {
                url,
                remote_addr,
                source,
            } => f.write_str(&context_message(source, url, remote_addr)),
        }
    }
}

impl std::error::Error for AioductError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Context { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl From<HttpProtocolError> for AioductError {
    #[inline]
    fn from(error: HttpProtocolError) -> Self {
        Self::HttpProtocol(error)
    }
}

impl From<crate::tls::TlsError> for AioductError {
    #[inline]
    fn from(error: crate::tls::TlsError) -> Self {
        Self::Tls(error)
    }
}

#[cfg(any(
    all(feature = "dns", not(target_arch = "wasm32")),
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
impl From<crate::dns::DnsError> for AioductError {
    #[inline]
    fn from(error: crate::dns::DnsError) -> Self {
        Self::Dns(error)
    }
}

impl From<crate::proxy::ProxyError> for AioductError {
    #[inline]
    fn from(error: crate::proxy::ProxyError) -> Self {
        Self::Proxy(error)
    }
}

impl From<crate::message_signatures::MessageSignatureError> for AioductError {
    #[inline]
    fn from(error: crate::message_signatures::MessageSignatureError) -> Self {
        Self::MessageSignature(error)
    }
}

impl From<ChunkDownloadError> for AioductError {
    #[inline]
    fn from(error: ChunkDownloadError) -> Self {
        Self::ChunkDownload(error)
    }
}

#[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
impl From<crate::wasmtime::WasiHostError> for AioductError {
    #[inline]
    fn from(error: crate::wasmtime::WasiHostError) -> Self {
        Self::WasiHost(error)
    }
}

#[cfg(feature = "wasi-p2")]
impl From<crate::wasi_p2::WasiError> for AioductError {
    #[inline]
    fn from(error: crate::wasi_p2::WasiError) -> Self {
        Self::Wasi(error)
    }
}

impl From<IoError> for AioductError {
    #[inline]
    fn from(error: IoError) -> Self {
        Self::Io(error)
    }
}

impl From<std::io::Error> for AioductError {
    fn from(error: std::io::Error) -> Self {
        Self::from_io_ref(&error)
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

impl From<std::convert::Infallible> for AioductError {
    #[inline]
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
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

impl AioductError {
    /// Convert a borrowed [`std::io::Error`] into a value-typed [`AioductError`],
    /// extracting wrapped TLS, QUIC protocol, or decoded-size-limit payloads at
    /// the boundary before snapshotting into [`AioductError::Io`].
    pub(crate) fn from_io_ref(error: &std::io::Error) -> Self {
        #[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
        if let Some(rustls_err) = io_error_payload::<rustls::Error>(error) {
            return Self::Tls(crate::tls::TlsError::from_rustls_error(rustls_err));
        }
        #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
        if crate::h3_transport::error::io_error_embeds_protocol_error(error) {
            return Self::HttpProtocol(HttpProtocolError::QuicDriver {
                kind: QuicDriverErrorKind::Protocol,
                endpoint_lost: false,
                message: format_io_error_message(error),
            });
        }
        #[cfg(any(
            feature = "gzip",
            feature = "deflate",
            feature = "brotli",
            feature = "zstd"
        ))]
        if let Some(limit_bytes) = crate::decompress::io_error_decoded_size_limit(error) {
            return Self::DecodedSizeExceeded { limit_bytes };
        }
        Self::Io(IoError::from(error))
    }

    /// Record the first deferred error on a fluent builder without overwriting
    /// an earlier failure.
    pub(crate) fn set_once(slot: &mut Option<Self>, error: Self) {
        if slot.is_none() {
            *slot = Some(error);
        }
    }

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

    /// Attach the URL that produced this error.
    pub(crate) fn with_url(self, url: Uri) -> Self {
        match self {
            AioductError::Context {
                url: existing,
                remote_addr,
                source,
            } => {
                let url = if existing.is_some() || source.url().is_some() {
                    existing
                } else {
                    Some(Box::new(url))
                };
                AioductError::Context {
                    url,
                    remote_addr,
                    source,
                }
            }
            source => AioductError::Context {
                url: Some(Box::new(url)),
                remote_addr: None,
                source: Box::new(source),
            },
        }
    }

    /// Attach the remote address that produced this error.
    pub(crate) fn with_remote_addr(self, remote_addr: SocketAddr) -> Self {
        match self {
            AioductError::Context {
                url,
                remote_addr: existing,
                source,
            } => {
                let remote_addr = if existing.is_some() || source.remote_addr().is_some() {
                    existing
                } else {
                    Some(remote_addr)
                };
                AioductError::Context {
                    url,
                    remote_addr,
                    source,
                }
            }
            source => AioductError::Context {
                url: None,
                remote_addr: Some(remote_addr),
                source: Box::new(source),
            },
        }
    }

    fn context_source(&self) -> Option<&AioductError> {
        match self {
            AioductError::Context { source, .. } => Some(source),
            _ => None,
        }
    }

    /// Returns the wrapped failure when this error carries request context.
    ///
    /// Send-phase failures are wrapped in [`AioductError::Context`] with the
    /// request URL. Match through this accessor to reach the variant, or use a
    /// classifier such as [`is_timeout`](AioductError::is_timeout), which sees
    /// through the context.
    pub fn inner(&self) -> Option<&AioductError> {
        self.context_source()
    }

    /// Recursively peels all nested [`AioductError::Context`] wrappers.
    pub(crate) fn unwrap_context(&self) -> &AioductError {
        let mut current = self;
        while let Some(inner) = current.context_source() {
            current = inner;
        }
        current
    }

    /// Returns the request URL attached to this error, if known.
    ///
    /// Send-phase failures carry the URL that was requested.
    pub fn url(&self) -> Option<&Uri> {
        match self {
            AioductError::Context { url, source, .. } => url.as_deref().or_else(|| source.url()),
            _ => None,
        }
    }

    /// Returns the deepest source in this error's chain, or this error if it has no source.
    pub fn root_cause(&self) -> &(dyn std::error::Error + 'static) {
        self.unwrap_context()
    }

    /// Returns `true` if the error is a network-level failure (I/O, TLS connection, timeout).
    pub fn is_connect(&self) -> bool {
        match self {
            AioductError::Io(_) | AioductError::ConnectTimeout => true,
            AioductError::Tls(tls) => tls.is_connection_failure(),
            AioductError::Proxy(proxy) => proxy.is_connection_failure(),
            #[cfg(feature = "wasi-p2")]
            AioductError::Wasi(wasi) => wasi.is_connection_failure(),
            AioductError::Context { source, .. } => source.is_connect(),
            AioductError::HttpProtocol(protocol) => protocol.is_connect(),
            _ => false,
        }
    }

    /// Returns `true` if the error is a timeout.
    pub fn is_timeout(&self) -> bool {
        match self {
            AioductError::EndpointDiscovery { kind, .. } => matches!(
                kind,
                EndpointDiscoveryErrorKind::Timeout
                    | EndpointDiscoveryErrorKind::Io(std::io::ErrorKind::TimedOut)
            ),
            #[cfg(any(
                all(feature = "dns", not(target_arch = "wasm32")),
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            AioductError::Dns(error) => error.is_timeout(),
            AioductError::Tls(tls) => tls.is_timeout(),
            AioductError::Proxy(proxy) => proxy.is_timeout(),
            AioductError::HttpProtocol(protocol) => protocol.is_timeout(),
            AioductError::Timeout
            | AioductError::ConnectTimeout
            | AioductError::ReadTimeout
            | AioductError::WriteTimeout
            | AioductError::PoolWaitTimeout => true,
            AioductError::Io(e) => e.kind() == std::io::ErrorKind::TimedOut,
            AioductError::Context { source, .. } => source.is_timeout(),
            _ => false,
        }
    }

    /// Returns the remote address associated with this transport error, if known.
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        match self {
            AioductError::Context {
                remote_addr,
                source,
                ..
            } => remote_addr.or_else(|| source.remote_addr()),
            _ => None,
        }
    }

    /// Returns `true` if the error is an HTTP status error.
    pub fn is_status(&self) -> bool {
        match self {
            AioductError::Status(_) => true,
            AioductError::Context { source, .. } => source.is_status(),
            _ => false,
        }
    }

    /// Returns the status code if this is a [`AioductError::Status`] variant.
    pub fn status(&self) -> Option<http::StatusCode> {
        match self {
            AioductError::Status(code) => Some(*code),
            AioductError::Context { source, .. } => source.status(),
            _ => None,
        }
    }

    /// Returns `true` if the error is a redirect error.
    pub fn is_redirect(&self) -> bool {
        match self {
            AioductError::Redirect(_) | AioductError::TooManyRedirects(_) => true,
            AioductError::Context { source, .. } => source.is_redirect(),
            _ => false,
        }
    }

    /// Returns `true` if the error was caused by a DNS resolution failure.
    pub fn is_dns(&self) -> bool {
        match self {
            AioductError::EndpointDiscovery { .. } => true,
            #[cfg(any(
                all(feature = "dns", not(target_arch = "wasm32")),
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            AioductError::Dns(_) => true,
            AioductError::Context { source, .. } => source.is_dns(),
            AioductError::Io(e) => is_dns_message(e.message()),
            AioductError::HttpProtocol(protocol) => protocol.is_dns(),
            AioductError::InvalidUrl(msg) => {
                msg.contains("no DNS resolver") || msg.contains("cannot resolve")
            }
            _ => false,
        }
    }

    /// Returns `true` if the error indicates a reused connection was closed by the peer.
    ///
    /// This covers both TCP-level closes (RST, FIN) and HTTP-level closes
    /// (GOAWAY, canceled requests). Useful for distinguishing "stale pool
    /// connection" errors from genuine server-side failures.
    pub fn is_closed(&self) -> bool {
        match self {
            AioductError::Context { source, .. } => source.is_closed(),
            AioductError::HttpProtocol(protocol) => protocol.is_closed(),
            AioductError::Io(e) => is_closed_io_kind(e.kind()),
            _ => false,
        }
    }

    /// Returns `true` if the error is a write timeout during body upload.
    pub fn is_write_timeout(&self) -> bool {
        match self {
            AioductError::WriteTimeout => true,
            AioductError::Context { source, .. } => source.is_write_timeout(),
            _ => false,
        }
    }

    /// Returns `true` if the error originates from the connection pool.
    pub fn is_pool(&self) -> bool {
        match self {
            AioductError::PoolLimit { .. } | AioductError::PoolWaitTimeout => true,
            AioductError::Context { source, .. } => source.is_pool(),
            _ => false,
        }
    }

    /// Returns `true` if the error is a connection pool limit (client-side
    /// backpressure), such as `pool_max_connections_per_key` being reached.
    ///
    /// This is not a network failure: it does not satisfy [`is_connect`] or
    /// [`is_timeout`]. Use it to queue, retry later, or reduce concurrency.
    ///
    /// [`is_connect`]: AioductError::is_connect
    /// [`is_timeout`]: AioductError::is_timeout
    pub fn is_pool_limit(&self) -> bool {
        match self {
            AioductError::PoolLimit { .. } => true,
            AioductError::Context { source, .. } => source.is_pool_limit(),
            _ => false,
        }
    }

    /// Returns the specific limit when this is an [`AioductError::PoolLimit`] failure.
    pub fn pool_limit_kind(&self) -> Option<PoolLimitKind> {
        match self {
            AioductError::PoolLimit { kind, .. } => Some(*kind),
            _ => self
                .context_source()
                .and_then(AioductError::pool_limit_kind),
        }
    }

    /// Returns the value-typed I/O detail payload, if this is an I/O failure.
    pub fn io(&self) -> Option<&IoError> {
        match self {
            AioductError::Io(error) => Some(error),
            _ => self.context_source().and_then(AioductError::io),
        }
    }

    /// Returns the structured DNS failure payload, if this is a DNS failure.
    ///
    /// Available on native targets with the `dns` Cargo feature enabled.
    #[cfg(any(
        all(feature = "dns", not(target_arch = "wasm32")),
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    #[cfg_attr(not(all(feature = "dns", not(target_arch = "wasm32"))), doc(hidden))]
    pub fn dns(&self) -> Option<&crate::dns::DnsError> {
        match self {
            AioductError::Dns(error) => Some(error),
            _ => self.context_source().and_then(AioductError::dns),
        }
    }

    /// Returns the RFC 9421 detail payload, if this is a signature failure.
    pub fn message_signature(&self) -> Option<&crate::message_signatures::MessageSignatureError> {
        match self {
            AioductError::MessageSignature(error) => Some(error),
            _ => self
                .context_source()
                .and_then(AioductError::message_signature),
        }
    }

    /// Returns the TLS detail payload, if this is a TLS failure.
    pub fn tls(&self) -> Option<&crate::tls::TlsError> {
        match self {
            AioductError::Tls(error) => Some(error),
            _ => self.context_source().and_then(AioductError::tls),
        }
    }

    /// Returns `true` if this is a TLS failure.
    pub fn is_tls(&self) -> bool {
        self.tls().is_some()
    }

    /// Returns the proxy detail payload, if this is a proxy failure.
    pub fn proxy(&self) -> Option<&crate::proxy::ProxyError> {
        match self {
            AioductError::Proxy(error) => Some(error),
            _ => self.context_source().and_then(AioductError::proxy),
        }
    }

    /// Returns `true` if this is a proxy failure.
    pub fn is_proxy(&self) -> bool {
        self.proxy().is_some()
    }

    /// Returns the structured HTTP/QUIC protocol error payload, if this is a protocol failure.
    pub fn http_protocol(&self) -> Option<&HttpProtocolError> {
        match self {
            AioductError::HttpProtocol(error) => Some(error),
            _ => self.context_source().and_then(AioductError::http_protocol),
        }
    }

    /// Returns `true` if this is an HTTP/1.x, HTTP/2, HTTP/3, or QUIC protocol failure.
    pub fn is_http_protocol(&self) -> bool {
        self.http_protocol().is_some()
    }

    /// Returns the structured parallel range-download payload, if this is a
    /// `chunk_download` failure.
    pub fn chunk_download(&self) -> Option<&ChunkDownloadError> {
        match self {
            AioductError::ChunkDownload(error) => Some(error),
            _ => self.context_source().and_then(AioductError::chunk_download),
        }
    }

    /// Returns `true` if this is a parallel range-download (`chunk_download`) failure.
    pub fn is_chunk_download(&self) -> bool {
        self.chunk_download().is_some()
    }

    /// Returns the configured decoded-size cap if decompression exceeded
    /// `max_decoded_size`.
    pub fn decoded_size_limit(&self) -> Option<u64> {
        match self {
            AioductError::DecodedSizeExceeded { limit_bytes } => Some(*limit_bytes),
            _ => self
                .context_source()
                .and_then(AioductError::decoded_size_limit),
        }
    }

    /// Returns the WASI HTTP host detail payload, if this is a host setup or policy failure.
    #[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
    pub fn wasi_host(&self) -> Option<&crate::wasmtime::WasiHostError> {
        match self {
            AioductError::WasiHost(error) => Some(error),
            _ => self.context_source().and_then(AioductError::wasi_host),
        }
    }

    /// Returns the WASI Preview 2 HTTP detail payload, if this is a WASI-native failure.
    #[cfg(feature = "wasi-p2")]
    pub fn wasi(&self) -> Option<&crate::wasi_p2::WasiError> {
        match self {
            AioductError::Wasi(error) => Some(error),
            _ => self.context_source().and_then(AioductError::wasi),
        }
    }

    /// Returns `true` if the error indicates a download exceeded its configured
    /// maximum byte limit (`max_bytes`).
    pub fn is_download_too_large(&self) -> bool {
        match self {
            AioductError::DownloadTooLarge { .. } => true,
            #[cfg(feature = "wasi-p2")]
            AioductError::Wasi(crate::wasi_p2::WasiError::ResponseBodySizeExceeded) => true,
            AioductError::Context { source, .. } => source.is_download_too_large(),
            _ => false,
        }
    }

    /// Returns `true` if a ranged download failed because the representation
    /// validator changed or was omitted across parts.
    pub fn is_validator_mismatch(&self) -> bool {
        matches!(
            self.chunk_download(),
            Some(ChunkDownloadError::ValidatorMismatch { .. })
        )
    }

    /// Returns the configured limit value when it is known.
    ///
    /// `None` covers a failure that is not a pool limit and a limit that has no
    /// numeric value.
    pub fn pool_limit_value(&self) -> Option<usize> {
        match self {
            AioductError::PoolLimit { limit, .. } => *limit,
            _ => self
                .context_source()
                .and_then(AioductError::pool_limit_value),
        }
    }
}

fn download_too_large_message(limit_bytes: u64, actual_bytes: Option<u64>) -> String {
    match actual_bytes {
        Some(actual) => {
            format!(
                "download exceeded the configured limit of {limit_bytes} bytes (actual: {actual} bytes)"
            )
        }
        None => format!("download exceeded the configured limit of {limit_bytes} bytes"),
    }
}

fn pool_limit_message(kind: &PoolLimitKind, limit: &Option<usize>) -> String {
    match limit {
        Some(limit) => format!("pool limit reached: {kind} (limit: {limit})"),
        None => format!("pool limit reached: {kind}"),
    }
}

fn context_message(
    source: &AioductError,
    url: &Option<Box<Uri>>,
    remote_addr: &Option<SocketAddr>,
) -> String {
    let mut message = source.to_string();

    if let Some(remote_addr) = remote_addr {
        message.push_str(&format!(" (remote address: {remote_addr})"));
    }
    if let Some(url) = url {
        message.push_str(&format!(" for url ({})", redact_url(url)));
    }
    message
}

/// Check wrapped protocol errors before allowing an address switch based on
/// the outer socket error kind. Both Box and Arc forward past their payload.
#[cfg(all(not(target_arch = "wasm32"), feature = "rustls"))]
pub(crate) fn io_error_contains<E: Error + 'static>(error: &io::Error) -> bool {
    io_error_payload::<E>(error).is_some()
}

#[cfg(any(
    all(not(target_arch = "wasm32"), feature = "rustls"),
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
pub(crate) fn io_error_payload<E: Error + 'static>(error: &io::Error) -> Option<&E> {
    // io::Error::source skips the immediate payload, even in nested wrappers.
    let mut cause = error.get_ref().map(|inner| inner as &dyn Error);
    while let Some(err) = cause {
        if let Some(payload) = err
            .downcast_ref::<E>()
            .or_else(|| err.downcast_ref::<Box<E>>().map(Box::as_ref))
            .or_else(|| err.downcast_ref::<Arc<E>>().map(Arc::as_ref))
        {
            return Some(payload);
        }
        // Arc::source forwards past the erased payload, including a
        // terminal protocol error with no source of its own.
        if let Some(shared) = err.downcast_ref::<Arc<dyn Error + Send + Sync>>() {
            cause = Some(shared.as_ref());
            continue;
        }
        let io = err
            .downcast_ref::<io::Error>()
            .or_else(|| err.downcast_ref::<Box<io::Error>>().map(Box::as_ref))
            .or_else(|| err.downcast_ref::<Arc<io::Error>>().map(Arc::as_ref));
        cause = match io {
            Some(io) => io.get_ref().map(|inner| inner as &dyn Error),
            None => err.source(),
        };
    }
    None
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) fn hyper_rustls_payload(error: &hyper::Error) -> Option<&rustls::Error> {
    // Never classify user-originating upload body or service errors as TLS
    // transport failures; otherwise callers such as HTTP/2 connection eviction
    // could tear down a healthy connection over a request-body error.
    if error.is_user() {
        return None;
    }

    let mut current: Option<&(dyn Error + 'static)> = Error::source(error);
    while let Some(source) = current {
        if let Some(rustls_err) = source
            .downcast_ref::<rustls::Error>()
            .or_else(|| source.downcast_ref::<Box<rustls::Error>>().map(Box::as_ref))
            .or_else(|| source.downcast_ref::<Arc<rustls::Error>>().map(Arc::as_ref))
        {
            return Some(rustls_err);
        }
        if let Some(io_err) = source
            .downcast_ref::<io::Error>()
            .or_else(|| source.downcast_ref::<Box<io::Error>>().map(Box::as_ref))
            .or_else(|| source.downcast_ref::<Arc<io::Error>>().map(Arc::as_ref))
            && let Some(rustls_err) = io_error_payload::<rustls::Error>(io_err)
        {
            return Some(rustls_err);
        }
        if let Some(h2_err) = source
            .downcast_ref::<h2::Error>()
            .or_else(|| source.downcast_ref::<Box<h2::Error>>().map(Box::as_ref))
            .or_else(|| source.downcast_ref::<Arc<h2::Error>>().map(Arc::as_ref))
            && let Some(io_err) = h2_err.get_io()
            && let Some(rustls_err) = io_error_payload::<rustls::Error>(io_err)
        {
            return Some(rustls_err);
        }
        if let Some(shared) = source.downcast_ref::<Arc<dyn Error + Send + Sync>>() {
            current = Some(shared.as_ref());
            continue;
        }
        current = source.source();
    }
    None
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn classify_proxy_handshake_io_error(
    protocol: crate::proxy::ProxyProtocol,
    error: std::io::Error,
) -> AioductError {
    #[cfg(feature = "rustls")]
    if let Some(rustls_err) = io_error_payload::<rustls::Error>(&error) {
        return AioductError::Tls(crate::tls::TlsError::from_rustls_error(rustls_err));
    }
    AioductError::Proxy(crate::proxy::ProxyError::Io {
        protocol,
        kind: error.kind(),
        os_code: error.raw_os_error(),
        message: format_io_error_message(&error),
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn is_retryable_endpoint_io(error: &std::io::Error) -> bool {
    #[cfg(feature = "rustls")]
    if io_error_contains::<rustls::Error>(error) {
        return false;
    }
    is_retryable_endpoint_io_kind(error.kind())
}

/// Transport failures for which a pre-request attempt may try another endpoint.
pub(crate) fn is_retryable_endpoint_io_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WriteZero
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
    )
}

pub(crate) fn is_connect_io_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::AddrInUse
            | std::io::ErrorKind::NotConnected
    )
}

pub(crate) fn is_closed_io_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
    )
}

pub(crate) fn is_dns_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("dns")
        || lower.contains("resolve")
        || msg.contains("Name or service not known")
        || msg.contains("nodename nor servname")
}

fn redact_url(uri: &Uri) -> String {
    if let Some(authority) = uri.authority() {
        if authority.as_str().contains('@') {
            let host_port = authority.host().to_owned()
                + &authority
                    .port()
                    .map(|p| format!(":{p}"))
                    .unwrap_or_default();
            format!(
                "{}://[redacted]@{}{}",
                uri.scheme_str().unwrap_or("http"),
                host_port,
                uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/")
            )
        } else {
            uri.to_string()
        }
    } else {
        uri.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_url(error: AioductError, url: Uri) -> AioductError {
        error.with_url(url)
    }

    #[test]
    fn is_connect_for_io() {
        let err = AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        ));
        assert!(err.is_connect());
        assert_eq!(
            err.io(),
            Some(&IoError::new(
                std::io::ErrorKind::ConnectionRefused,
                "refused"
            ))
        );
        assert!(!err.is_status());
        assert!(!err.is_timeout());
        assert!(!err.is_redirect());
    }

    #[test]
    fn blocking_runtime_failures_are_strongly_typed() {
        let cases = [
            (
                AioductError::BlockingInAsyncRuntime,
                "blocking client cannot be used from within an async runtime",
            ),
            (
                AioductError::BlockingSessionPoisoned,
                "blocking runtime session is poisoned",
            ),
            (
                AioductError::BlockingNestedSession,
                "nested blocking runtime session",
            ),
        ];

        for (error, message) in cases {
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn is_connect_for_tls() {
        let cert_err = AioductError::Tls(crate::tls::TlsError::Certificate {
            message: "bad cert".to_owned(),
        });
        assert!(cert_err.is_connect());
        assert!(cert_err.is_tls());
        assert_eq!(
            cert_err.tls(),
            Some(&crate::tls::TlsError::Certificate {
                message: "bad cert".to_owned(),
            })
        );

        let pem_err = AioductError::Tls(crate::tls::TlsError::PemEmpty);
        assert!(pem_err.is_tls());
        assert!(!pem_err.is_connect());

        let tls_timeout = AioductError::Tls(crate::tls::TlsError::Io {
            kind: std::io::ErrorKind::TimedOut,
            os_code: None,
            message: "handshake timed out".to_owned(),
        });
        assert!(tls_timeout.is_connect());
        assert!(tls_timeout.is_timeout());
    }

    #[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn from_io_error_routes_wrapped_rustls_error_to_tls() {
        use std::io;
        use std::sync::Arc;

        let plain = AioductError::from(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "plain socket reset",
        ));
        assert!(matches!(plain, AioductError::Io(_)));

        for wrapped in [
            io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(rustls::AlertDescription::CertificateRequired),
            ),
            io::Error::new(
                io::ErrorKind::InvalidData,
                Box::new(rustls::Error::AlertReceived(
                    rustls::AlertDescription::CertificateRequired,
                )),
            ),
            io::Error::new(
                io::ErrorKind::InvalidData,
                Arc::new(rustls::Error::AlertReceived(
                    rustls::AlertDescription::CertificateRequired,
                )),
            ),
            io::Error::new(
                io::ErrorKind::InvalidData,
                io::Error::other(rustls::Error::AlertReceived(
                    rustls::AlertDescription::CertificateRequired,
                )),
            ),
        ] {
            let err = AioductError::from(wrapped);
            assert!(
                matches!(
                    err.tls(),
                    Some(crate::tls::TlsError::PeerAlert {
                        alert_id: Some(116),
                        ..
                    })
                ),
                "expected wrapped rustls CertificateRequired alert -> TlsError::PeerAlert(116), got {err:?}"
            );
        }
    }

    #[cfg(all(feature = "tokio", feature = "rustls", not(target_arch = "wasm32")))]
    #[tokio::test]
    async fn from_hyper_error_extracts_transport_rustls_but_preserves_user_body_errors() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct FailingTlsReadIo;

        impl hyper::rt::Read for FailingTlsReadIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate),
                )))
            }
        }

        impl hyper::rt::Write for FailingTlsReadIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        // 1. Transport I/O error carrying rustls::Error -> AioductError::Tls(PeerAlert(42)).
        let (mut sender, conn) = hyper::client::conn::http1::handshake(FailingTlsReadIo)
            .await
            .expect("handshake should succeed");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = http::Request::builder()
            .uri("http://example.com/")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .expect("request");
        let hyper_err = sender
            .send_request(req)
            .await
            .expect_err("transport TLS read error must fail request");
        assert!(!hyper_err.is_user());
        let err = AioductError::from(hyper_err);
        assert!(
            matches!(
                err.tls(),
                Some(crate::tls::TlsError::PeerAlert {
                    alert_id: Some(42),
                    ..
                })
            ),
            "expected transport rustls alert -> TlsError::PeerAlert(42), got {err:?}"
        );

        // 2. User request-body error wrapping rustls::Error must stay RequestBody (not Tls).
        struct PendingReadOkWriteIo;

        impl hyper::rt::Read for PendingReadOkWriteIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        impl hyper::rt::Write for PendingReadOkWriteIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (mut sender, conn) = hyper::client::conn::http1::handshake(PendingReadOkWriteIo)
            .await
            .expect("handshake should succeed");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let failing_body = http_body_util::StreamBody::new(futures_util::stream::once(async {
            Err::<http_body::Frame<bytes::Bytes>, io::Error>(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate),
            ))
        }));
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("http://example.com/")
            .body(failing_body)
            .expect("request");
        let hyper_err = sender
            .send_request(req)
            .await
            .expect_err("user body error must fail request");
        assert!(hyper_err.is_user());
        let err = AioductError::from(hyper_err);
        assert!(
            matches!(
                err.http_protocol(),
                Some(HttpProtocolError::RequestBody { .. })
            ),
            "user body error wrapping rustls::Error must map to HttpProtocolError::RequestBody, got {err:?}"
        );
        assert!(!err.is_tls());
    }

    #[test]
    fn is_connect_for_connect_timeout() {
        let err = AioductError::ConnectTimeout;
        assert!(err.is_connect());
        assert!(err.is_timeout());
    }

    #[test]
    fn read_timeout_not_connect() {
        let err = AioductError::ReadTimeout;
        assert!(!err.is_connect());
        assert!(err.is_timeout());
    }

    #[test]
    fn generic_timeout_not_connect() {
        let err = AioductError::Timeout;
        assert!(!err.is_connect());
        assert!(err.is_timeout());
    }

    #[test]
    fn is_status_and_status_accessor() {
        let err = AioductError::Status(http::StatusCode::NOT_FOUND);
        assert!(err.is_status());
        assert_eq!(err.status(), Some(http::StatusCode::NOT_FOUND));
    }

    #[test]
    fn status_returns_none_for_non_status() {
        let err = AioductError::Timeout;
        assert_eq!(err.status(), None);
    }

    #[test]
    fn is_redirect_for_redirect() {
        let err = AioductError::Redirect("missing Location".into());
        assert!(err.is_redirect());
    }

    #[test]
    fn is_redirect_for_too_many() {
        let err = AioductError::TooManyRedirects(10);
        assert!(err.is_redirect());
    }

    #[test]
    fn pool_limit_error_classification_and_details() {
        let err = AioductError::PoolLimit {
            kind: PoolLimitKind::MaxConnectionsPerKey,
            limit: Some(1),
        };

        assert!(err.is_pool());
        assert!(err.is_pool_limit());
        assert!(!err.is_connect());
        assert!(!err.is_timeout());
        assert_eq!(
            err.pool_limit_kind(),
            Some(PoolLimitKind::MaxConnectionsPerKey)
        );
        assert_eq!(err.pool_limit_value(), Some(1));
        assert!(
            err.to_string()
                .contains("max physical connections per key reached")
        );
        assert!(err.to_string().contains("limit: 1"));
    }

    #[test]
    fn url_context_preserves_pool_limit_details() {
        let uri: Uri = "http://example.com/".parse().unwrap();
        let err = with_url(
            AioductError::PoolLimit {
                kind: PoolLimitKind::MaxConnectionsPerKey,
                limit: Some(2),
            },
            uri,
        );

        assert!(err.is_pool());
        assert!(err.is_pool_limit());
        assert_eq!(
            err.pool_limit_kind(),
            Some(PoolLimitKind::MaxConnectionsPerKey)
        );
        assert_eq!(err.pool_limit_value(), Some(2));
        assert_eq!(
            err.url().map(|url| url.to_string()),
            Some("http://example.com/".to_owned())
        );
    }

    #[test]
    fn non_connect_errors() {
        assert!(!AioductError::Timeout.is_connect());
        assert!(!AioductError::ReadTimeout.is_connect());
        assert!(!AioductError::Status(http::StatusCode::OK).is_connect());
        assert!(!AioductError::InvalidUrl("bad".into()).is_connect());
        assert!(!AioductError::Redirect("nope".into()).is_connect());
        assert!(!AioductError::TooManyRedirects(5).is_connect());
        assert!(!AioductError::HttpsOnly("http".into()).is_connect());
        assert!(!AioductError::InvalidHeader("bad".into()).is_connect());
        assert!(!AioductError::InvalidMethod("BAD".into()).is_connect());
        assert!(
            !AioductError::BodyEncode {
                kind: BodyEncodeKind::Json,
                message: "encode".into(),
            }
            .is_connect()
        );
        assert!(
            !AioductError::BodyDecode {
                kind: BodyDecodeKind::Utf8 {
                    valid_up_to: 0,
                    error_len: Some(1),
                },
                message: "utf8".into(),
            }
            .is_connect()
        );
        assert!(
            !AioductError::BodyStream {
                message: "stream".into(),
            }
            .is_connect()
        );
        assert!(!AioductError::Internal { message: "bug" }.is_connect());
    }

    #[test]
    fn display_formats() {
        assert_eq!(AioductError::Timeout.to_string(), "request timeout");
        assert!(
            AioductError::TooManyRedirects(10)
                .to_string()
                .contains("10")
        );
        assert!(
            AioductError::HttpsOnly("http".into())
                .to_string()
                .contains("http")
        );
    }

    #[test]
    fn is_closed_for_io_connection_reset() {
        let err = AioductError::Io(IoError::new(std::io::ErrorKind::ConnectionReset, "reset"));
        assert!(err.is_closed());
    }

    #[test]
    fn is_closed_for_io_broken_pipe() {
        let err = AioductError::Io(IoError::new(std::io::ErrorKind::BrokenPipe, "broken"));
        assert!(err.is_closed());
    }

    #[test]
    fn is_closed_for_io_connection_aborted() {
        let err = AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionAborted,
            "aborted",
        ));
        assert!(err.is_closed());
    }

    #[test]
    fn is_closed_false_for_other_io() {
        let err = AioductError::Io(IoError::new(std::io::ErrorKind::TimedOut, "timed out"));
        assert!(!err.is_closed());
    }

    #[test]
    fn is_closed_false_for_non_io_errors() {
        assert!(!AioductError::Timeout.is_closed());
        assert!(!AioductError::ConnectTimeout.is_closed());
        assert!(!AioductError::ReadTimeout.is_closed());
        assert!(!AioductError::Status(http::StatusCode::OK).is_closed());
        assert!(!AioductError::InvalidUrl("bad".into()).is_closed());
        assert!(!AioductError::InvalidMethod("BAD".into()).is_closed());
        assert!(!AioductError::Redirect("nope".into()).is_closed());
        assert!(!AioductError::TooManyRedirects(5).is_closed());
        assert!(!AioductError::HttpsOnly("http".into()).is_closed());
        assert!(!AioductError::InvalidHeader("bad".into()).is_closed());
        assert!(
            !AioductError::BodyStream {
                message: "misc".into(),
            }
            .is_closed()
        );
        assert!(!AioductError::Internal { message: "misc" }.is_closed());
        assert!(
            !AioductError::Tls(crate::tls::TlsError::Certificate {
                message: "bad cert".to_owned(),
            })
            .is_closed()
        );
    }

    #[test]
    fn send_error_accessors() {
        let uri: Uri = "http://example.com/path".parse().unwrap();
        let err = with_url(AioductError::Timeout, uri.clone());
        assert_eq!(err.url(), Some(&uri));
        assert!(err.is_timeout());
        assert!(!err.is_connect());
        assert!(!err.is_status());
        assert!(!err.is_redirect());
        assert_eq!(err.status(), None);
    }

    #[test]
    fn send_error_status_variant() {
        let uri: Uri = "http://example.com/".parse().unwrap();
        let err = with_url(AioductError::Status(http::StatusCode::NOT_FOUND), uri);
        assert!(err.is_status());
        assert_eq!(err.status(), Some(http::StatusCode::NOT_FOUND));
        assert!(!err.is_timeout());
    }

    #[test]
    fn send_error_connect_variant() {
        let uri: Uri = "http://example.com/".parse().unwrap();
        let err = with_url(AioductError::ConnectTimeout, uri);
        assert!(err.is_connect());
        assert!(err.is_timeout());
    }

    #[test]
    fn remote_addr_error_preserves_inner_classification() {
        let remote_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let err = AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        ))
        .with_remote_addr(remote_addr);

        assert_eq!(err.remote_addr(), Some(remote_addr));
        assert!(err.is_connect());
        assert!(!err.is_timeout());
        assert!(err.root_cause().is::<AioductError>());
        assert_eq!(err.root_cause().to_string(), "I/O error: refused");
    }

    #[test]
    fn send_error_remote_addr_delegates_to_inner_error() {
        let uri: Uri = "http://example.com/".parse().unwrap();
        let remote_addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let err = with_url(
            AioductError::ConnectTimeout.with_remote_addr(remote_addr),
            uri,
        );

        assert_eq!(err.remote_addr(), Some(remote_addr));
        assert!(err.is_connect());
        assert!(err.is_timeout());
    }

    #[test]
    fn send_error_redirect_variant() {
        let uri: Uri = "http://example.com/".parse().unwrap();
        let err = with_url(AioductError::Redirect("no location".into()), uri);
        assert!(err.is_redirect());
    }

    #[test]
    fn send_error_display() {
        let uri: Uri = "http://example.com/path".parse().unwrap();
        let err = with_url(AioductError::Timeout, uri);
        let msg = err.to_string();
        assert!(msg.contains("request timeout"));
        assert!(msg.contains("example.com"));
    }

    #[test]
    fn send_error_source() {
        use std::error::Error as StdError;
        let uri: Uri = "http://example.com/".parse().unwrap();
        let err = with_url(AioductError::Timeout, uri);
        let source = err.source().expect("Context must expose Error::source()");
        assert_eq!(
            source.downcast_ref::<AioductError>(),
            Some(&AioductError::Timeout),
            "Context Error::source() must return &AioductError, not &Box<AioductError>"
        );
    }

    #[test]
    fn tls_error_value_payload_has_no_boxed_source() {
        use std::error::Error as StdError;

        let err = AioductError::Tls(crate::tls::TlsError::Handshake {
            message: "handshake failed".to_owned(),
        });
        assert!(err.source().is_none());
        assert_eq!(
            err.root_cause().to_string(),
            "TLS handshake error: handshake failed"
        );
    }

    #[test]
    fn send_error_root_cause_forwards_to_innermost_aioduct_error() {
        let uri: Uri = "http://example.com/".parse().unwrap();
        let err = with_url(
            AioductError::Io(IoError::new(
                std::io::ErrorKind::ConnectionReset,
                "peer reset",
            )),
            uri,
        );

        assert!(err.root_cause().is::<AioductError>());
        assert_eq!(err.root_cause().to_string(), "I/O error: peer reset");
    }

    #[test]
    fn send_error_display_redacts_url_credentials() {
        let uri: Uri = "http://user:password@example.com/path".parse().unwrap();
        let err = with_url(
            AioductError::BodyStream {
                message: "upstream body failed".to_owned(),
            },
            uri,
        );

        let display = err.to_string();
        assert!(display.contains("upstream body failed"));
        assert!(display.contains("http://[redacted]@example.com/path"));
        assert!(!display.contains("user:password"));
    }

    #[test]
    fn error_from_http_error_maps_each_kind() {
        // Invalid header name
        let bad_header_name = http::Request::builder()
            .method("GET")
            .header("bad\nheader", "value")
            .body(())
            .unwrap_err();
        let err = AioductError::from(bad_header_name);
        assert!(matches!(err, AioductError::InvalidHeader(_)));
        assert!(!err.is_closed());

        // Invalid header value
        let bad_header_val = http::Request::builder()
            .header("x-test", "bad\nvalue")
            .body(())
            .unwrap_err();
        assert!(matches!(
            AioductError::from(bad_header_val),
            AioductError::InvalidHeader(_)
        ));

        // Invalid URI
        let bad_uri = http::Request::builder()
            .uri("http://[::1")
            .body(())
            .unwrap_err();
        assert!(matches!(
            AioductError::from(bad_uri),
            AioductError::InvalidUrl(_)
        ));

        // Invalid URI parts
        let mut parts = http::uri::Parts::default();
        parts.scheme = Some("http".parse().unwrap());
        let bad_parts: http::Error = http::Uri::from_parts(parts).unwrap_err().into();
        assert!(matches!(
            AioductError::from(bad_parts),
            AioductError::InvalidUrl(_)
        ));

        // Invalid method
        let bad_method = http::Request::builder()
            .method("BAD METHOD")
            .body(())
            .unwrap_err();
        assert!(matches!(
            AioductError::from(bad_method),
            AioductError::InvalidMethod(_)
        ));

        // Invalid status code
        let bad_status = http::Response::builder().status(99).body(()).unwrap_err();
        assert!(matches!(
            AioductError::from(bad_status).http_protocol(),
            Some(HttpProtocolError::Parse { .. })
        ));
    }

    #[test]
    fn display_all_variants() {
        assert!(
            AioductError::ConnectTimeout
                .to_string()
                .contains("connect timeout")
        );
        assert!(
            AioductError::ReadTimeout
                .to_string()
                .contains("read timeout")
        );
        assert!(
            AioductError::InvalidUrl("bad".into())
                .to_string()
                .contains("bad")
        );
        assert!(
            AioductError::InvalidMethod("BAD".into())
                .to_string()
                .contains("BAD")
        );
        assert!(
            AioductError::InvalidHeader("hdr".into())
                .to_string()
                .contains("hdr")
        );
        assert!(
            AioductError::Tls(crate::tls::TlsError::Handshake {
                message: "tls err".to_owned(),
            })
            .to_string()
            .contains("TLS handshake error: tls err")
        );
        assert_eq!(
            AioductError::DecodedSizeExceeded { limit_bytes: 1024 }.to_string(),
            "decompressed body exceeds max size of 1024 bytes"
        );
        #[cfg(any(not(target_arch = "wasm32"), feature = "__fuzz"))]
        assert!(
            AioductError::Dns(crate::dns::DnsError::Entropy {
                os_code: None,
                message: "csprng err".to_owned(),
            })
            .to_string()
            .contains("DNS cryptographic RNG failed: csprng err")
        );
        assert!(
            AioductError::BodyEncode {
                kind: BodyEncodeKind::Json,
                message: "nan".into(),
            }
            .to_string()
            .contains("JSON")
        );
        assert!(
            AioductError::BodyDecode {
                kind: BodyDecodeKind::Decompress {
                    encoding: DecompressEncoding::Gzip,
                    io_kind: std::io::ErrorKind::InvalidData,
                },
                message: "corrupt".into(),
            }
            .to_string()
            .contains("gzip decompression")
        );
        assert!(
            AioductError::BodyStream {
                message: "stream broken".into(),
            }
            .to_string()
            .contains("stream broken")
        );
        assert!(
            AioductError::Internal {
                message: "invariant",
            }
            .to_string()
            .contains("invariant")
        );
        let io_err = IoError::from(std::io::Error::other("io"));
        assert!(AioductError::Io(io_err).to_string().contains("io"));
    }

    #[test]
    fn error_debug_format() {
        let err = AioductError::Timeout;
        let dbg = format!("{:?}", err);
        assert!(dbg.contains("Timeout"));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn is_closed_hyper_canceled() {
        // Create a duplex connection and drop server side to trigger a canceled hyper error
        use crate::runtime::tokio_rt::TokioIo;

        let (client_io, server_io) = tokio::io::duplex(1024);
        let io = TokioIo::new(client_io);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .expect("handshake");

        tokio::spawn(async move {
            let _ = conn.await;
        });

        // Drop server side to close the connection
        drop(server_io);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        let req = http::Request::builder()
            .uri("http://example.com/")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let result = sender.send_request(req).await;
        assert!(result.is_err(), "request should fail after server drops");
        let hyper_err = result.unwrap_err();
        // The hyper error should be canceled or closed or incomplete
        assert!(
            hyper_err.is_canceled() || hyper_err.is_closed() || hyper_err.is_incomplete_message(),
            "expected canceled/closed/incomplete, got: {hyper_err:?}"
        );

        let err = AioductError::from(hyper_err);
        assert!(err.is_http_protocol());
        assert!(
            err.is_closed(),
            "AioductError::HttpProtocol with canceled/closed should return true from is_closed()"
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn is_closed_hyper_non_canceled_returns_false() {
        // Create a hyper error that is NOT canceled/closed/incomplete
        // A parse error (sending garbage) is neither canceled nor closed
        use crate::runtime::tokio_rt::TokioIo;
        use tokio::io::AsyncWriteExt;

        let (client_io, mut server_io) = tokio::io::duplex(1024);
        let io = TokioIo::new(client_io);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .expect("handshake");

        tokio::spawn(async move {
            let _ = conn.await;
        });

        // Write garbage HTTP response to trigger a parse error
        let _ = server_io.write_all(b"NOT HTTP/1.1\r\n\r\n").await;

        let req = http::Request::builder()
            .uri("http://example.com/")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let result = sender.send_request(req).await;
        if let Err(hyper_err) = result {
            // If it's a parse error, it should NOT be is_closed
            if !hyper_err.is_canceled()
                && !hyper_err.is_closed()
                && !hyper_err.is_incomplete_message()
            {
                let err = AioductError::from(hyper_err);
                // Check that the io source path returns false for non-matching io errors
                assert!(
                    !err.is_closed(),
                    "parse error should not be considered closed"
                );
            }
        }
    }

    #[test]
    fn is_dns_false_for_addr_not_available() {
        // AddrNotAvailable is a local address binding error (EADDRNOTAVAIL),
        // not a DNS resolution failure.
        let err = AioductError::Io(IoError::new(
            std::io::ErrorKind::AddrNotAvailable,
            "address not available",
        ));
        assert!(!err.is_dns());
    }

    #[test]
    fn is_dns_for_message_containing_dns() {
        let err = AioductError::Io(IoError::new(std::io::ErrorKind::Other, "dns error"));
        assert!(err.is_dns());
    }

    #[test]
    fn is_dns_for_message_containing_resolve() {
        let err = AioductError::Io(IoError::new(
            std::io::ErrorKind::Other,
            "failed to resolve host",
        ));
        assert!(err.is_dns());
    }

    #[test]
    fn is_dns_for_no_dns_resolver() {
        let err = AioductError::InvalidUrl("no DNS resolver configured".into());
        assert!(err.is_dns());
    }

    #[test]
    fn is_dns_false_for_non_io_errors() {
        assert!(!AioductError::Timeout.is_dns());
        assert!(!AioductError::ConnectTimeout.is_dns());
        assert!(!AioductError::ReadTimeout.is_dns());
        assert!(!AioductError::Status(http::StatusCode::OK).is_dns());
        assert!(
            !AioductError::Tls(crate::tls::TlsError::Handshake {
                message: "bad".to_owned(),
            })
            .is_dns()
        );
        assert!(!AioductError::Redirect("nope".into()).is_dns());
        assert!(!AioductError::TooManyRedirects(5).is_dns());
    }

    #[test]
    fn send_error_is_dns_for_os_error() {
        let uri: Uri = "http://example.com/".parse().unwrap();
        // Linux glibc getaddrinfo failure message
        let err = with_url(
            AioductError::Io(IoError::new(
                std::io::ErrorKind::Other,
                "failed to lookup address information: Name or service not known",
            )),
            uri,
        );
        assert!(err.is_dns());
    }

    #[test]
    fn send_error_is_dns_false() {
        let uri: Uri = "http://example.com/".parse().unwrap();
        let err = with_url(AioductError::Timeout, uri);
        assert!(!err.is_dns());
    }

    #[test]
    fn is_dns_false_for_connection_refused() {
        let err = AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        assert!(!err.is_dns());
    }

    #[test]
    fn is_closed_for_connection_refused() {
        let err = AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        // Connection refused means the connection was never established,
        // so is_closed should return false (it's not a "closed" reused connection).
        assert!(!err.is_closed());
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn is_connect_for_hyper_connection_error() {
        // Create a custom IO that fails with ConnectionRefused on read/write.
        // The handshake itself returns immediately; the error surfaces when we
        // drive the connection or send a request.
        use crate::runtime::tokio_rt::TokioIo;
        use std::io;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct FailingIo;

        impl tokio::io::AsyncRead for FailingIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "connection refused",
                )))
            }
        }

        impl tokio::io::AsyncWrite for FailingIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "connection refused",
                )))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let io = TokioIo::new(FailingIo);
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, http_body_util::Empty<bytes::Bytes>>(io)
                .await
                .expect("handshake future should succeed (lazy)");

        // Drive the connection. The first read/write will hit our failing IO
        // and produce a hyper error wrapping ConnectionRefused.
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = http::Request::builder()
            .uri("http://example.com/")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let result = sender.send_request(req).await;
        match result {
            Err(hyper_err) => {
                let err = AioductError::from(hyper_err);
                assert!(
                    matches!(
                        err.http_protocol(),
                        Some(HttpProtocolError::Io {
                            kind: io::ErrorKind::ConnectionRefused,
                            ..
                        })
                    ),
                    "expected HttpProtocolError::Io(ConnectionRefused), got {err:?}"
                );
                assert!(
                    err.is_connect(),
                    "AioductError::HttpProtocol wrapping a connection error should return true from is_connect()"
                );
            }
            Ok(_) => panic!("expected send_request to fail on failing IO"),
        }
    }

    #[test]
    fn is_dns_for_invalid_url_cannot_resolve() {
        let err = AioductError::InvalidUrl("cannot resolve host.invalid:80: dns error".into());
        assert!(
            err.is_dns(),
            "AioductError::InvalidUrl with 'cannot resolve' should match is_dns()"
        );
    }

    #[test]
    fn is_dns_for_invalid_url_no_dns_resolver() {
        let err = AioductError::InvalidUrl("no DNS resolver configured for host:80".into());
        assert!(
            err.is_dns(),
            "AioductError::InvalidUrl with 'no DNS resolver' should match is_dns()"
        );
    }

    #[test]
    fn is_dns_for_invalid_url_unrelated() {
        let err = AioductError::InvalidUrl("bad url format".into());
        assert!(
            !err.is_dns(),
            "AioductError::InvalidUrl without DNS keywords should not match is_dns()"
        );
    }

    #[test]
    fn is_dns_matches_uppercase_dns_and_io_timed_out_is_timeout() {
        let dns_err = AioductError::Io(IoError::new(
            std::io::ErrorKind::Other,
            "DNS resolution failed: servfail",
        ));
        assert!(dns_err.is_dns());

        let timeout_io = AioductError::Io(IoError::new(
            std::io::ErrorKind::TimedOut,
            "DNS resolution failed: timed out",
        ));
        assert!(timeout_io.is_timeout());
        assert!(timeout_io.is_dns());
    }

    #[test]
    fn is_dns_matches_direct_dns_resolver_errors_and_rejects_unrelated_other() {
        #[cfg(any(not(target_arch = "wasm32"), feature = "__fuzz"))]
        {
            use crate::dns::{DnsError, DnsWireKind};

            let url: Uri = "https://service.example/".parse().unwrap();

            let all_servers_failed = AioductError::Dns(DnsError::AllServersFailed {
                last_server: "127.0.0.1:53".parse().unwrap(),
                last_failure: Box::new(DnsError::ServerRcode { rcode: 2 }),
            });
            assert!(all_servers_failed.is_dns());
            assert!(!all_servers_failed.is_timeout());
            assert_eq!(all_servers_failed.dns().and_then(DnsError::rcode), Some(2));
            let wrapped_failed = with_url(all_servers_failed, url.clone());
            assert!(wrapped_failed.is_dns());
            assert_eq!(wrapped_failed.dns().and_then(DnsError::rcode), Some(2));

            let dns_timeout = AioductError::Dns(DnsError::TimedOut);
            assert!(dns_timeout.is_dns());
            assert!(dns_timeout.is_timeout());
            assert!(with_url(dns_timeout, url.clone()).is_timeout());

            let no_servers = AioductError::Dns(DnsError::NoNameServers);
            assert!(no_servers.is_dns());
            assert_eq!(no_servers.dns(), Some(&DnsError::NoNameServers));

            let wire_err = AioductError::Dns(DnsError::Wire(DnsWireKind::EmptyName));
            assert!(wire_err.is_dns());
            assert_eq!(
                wire_err.dns(),
                Some(&DnsError::Wire(DnsWireKind::EmptyName))
            );
            assert!(with_url(wire_err, url.clone()).is_dns());

            let direct_entropy = AioductError::Dns(DnsError::Entropy {
                os_code: Some(12),
                message: "csprng unavailable".to_owned(),
            });
            assert!(direct_entropy.is_dns());
            assert!(!direct_entropy.is_timeout());
            assert!(!direct_entropy.is_connect());
            assert!(!direct_entropy.is_closed());
            assert!(
                direct_entropy
                    .to_string()
                    .contains("DNS cryptographic RNG failed: csprng unavailable")
            );
            assert!(direct_entropy.dns().is_some_and(DnsError::is_entropy));

            let wrapped_entropy = with_url(direct_entropy, url);
            assert!(wrapped_entropy.is_dns());
            assert!(matches!(
                wrapped_entropy.inner(),
                Some(AioductError::Dns(DnsError::Entropy {
                    os_code: Some(12),
                    ..
                }))
            ));
            assert!(wrapped_entropy.dns().is_some_and(DnsError::is_entropy));
            assert_eq!(
                wrapped_entropy.to_string(),
                "DNS cryptographic RNG failed: csprng unavailable for url (https://service.example/)"
            );
        }

        for msg in [
            "DNS lookup: hostname not found in static hosts table",
            "DNS lookup found no addresses for hostname",
        ] {
            let err = AioductError::Io(IoError::new(std::io::ErrorKind::AddrNotAvailable, msg));
            assert!(err.is_dns(), "expected is_dns() for `{msg}`");
        }

        let unrelated_body_stream = AioductError::BodyStream {
            message: "custom body stream error".to_owned(),
        };
        assert!(!unrelated_body_stream.is_dns());
    }

    #[test]
    fn download_too_large_display_and_classifier() {
        let known = AioductError::DownloadTooLarge {
            limit_bytes: 1024,
            actual_bytes: Some(4096),
        };
        assert!(known.is_download_too_large());
        assert!(!known.is_validator_mismatch());
        assert!(known.to_string().contains("1024"));
        assert!(known.to_string().contains("4096"));

        let wrapped = known.with_url("http://example.com/big".parse().unwrap());
        assert!(wrapped.is_download_too_large());
        assert_eq!(
            wrapped.url().map(ToString::to_string).as_deref(),
            Some("http://example.com/big")
        );

        let unknown = AioductError::DownloadTooLarge {
            limit_bytes: 512,
            actual_bytes: None,
        };
        assert!(unknown.is_download_too_large());
        assert!(unknown.to_string().contains("512"));
    }

    #[test]
    fn validator_mismatch_display_and_classifier() {
        let changed = AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch {
            header: ValidatorHeader::Etag,
            kind: ValidatorMismatchKind::ValueMismatch,
            expected: "\"v1\"".to_owned(),
            actual: Some("\"v2\"".to_owned()),
        });
        assert!(changed.is_validator_mismatch());
        assert!(changed.is_chunk_download());
        assert!(!changed.is_download_too_large());
        assert!(changed.to_string().contains("\"v1\""));
        assert!(changed.to_string().contains("\"v2\""));

        let missing = AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch {
            header: ValidatorHeader::Etag,
            kind: ValidatorMismatchKind::Missing,
            expected: "\"v1\"".to_owned(),
            actual: None,
        })
        .with_url("http://example.com/file".parse().unwrap());
        assert!(missing.is_validator_mismatch());
        assert!(missing.is_chunk_download());
        assert!(missing.to_string().contains("omitted"));
        assert_eq!(
            missing.url().map(ToString::to_string).as_deref(),
            Some("http://example.com/file")
        );
    }

    #[test]
    fn proxy_and_http_protocol_accessors_and_classifiers_unwrap_context() {
        let url: Uri = "https://example.com/api".parse().unwrap();

        let proxy_timeout = AioductError::Proxy(crate::proxy::ProxyError::Io {
            protocol: crate::proxy::ProxyProtocol::Http,
            kind: std::io::ErrorKind::TimedOut,
            os_code: None,
            message: "connect timed out".to_owned(),
        });
        let wrapped_proxy = with_url(proxy_timeout, url.clone());
        assert!(wrapped_proxy.is_proxy());
        assert!(wrapped_proxy.proxy().is_some());
        assert!(wrapped_proxy.is_connect());
        assert!(wrapped_proxy.is_timeout());

        let proxy_config = AioductError::Proxy(crate::proxy::ProxyError::EmptyChain);
        assert!(proxy_config.is_proxy());
        assert!(!proxy_config.is_connect());
        assert!(!proxy_config.is_timeout());

        let h3_timeout = AioductError::HttpProtocol(HttpProtocolError::Timeout {
            version: Some(HttpProtocolVersion::Http3),
            message: "idle timeout".to_owned(),
        });
        let wrapped_proto = with_url(h3_timeout, url.clone());
        assert!(wrapped_proto.is_http_protocol());
        assert!(wrapped_proto.http_protocol().is_some());
        assert!(wrapped_proto.is_timeout());
        assert!(!wrapped_proto.is_connect());

        let h2_goaway = AioductError::HttpProtocol(HttpProtocolError::Http2GoAway {
            initiator: Http2Initiator::Remote,
            reason_code: Some(0),
            message: "draining".to_owned(),
        });
        assert!(with_url(h2_goaway, url.clone()).is_closed());

        let dispatch_gone = AioductError::HttpProtocol(HttpProtocolError::DispatchGone {
            message: "dispatch task is gone".to_owned(),
        });
        assert!(!dispatch_gone.is_closed());
        assert!(
            dispatch_gone
                .http_protocol()
                .is_some_and(|p| p.is_h2_disconnect(true))
        );
        assert!(
            !dispatch_gone
                .http_protocol()
                .is_some_and(|p| p.is_h2_disconnect(false))
        );

        let dns_proto = AioductError::HttpProtocol(HttpProtocolError::Io {
            kind: std::io::ErrorKind::Other,
            os_code: None,
            message: "failed to resolve host".to_owned(),
        });
        assert!(with_url(dns_proto, url).is_dns());
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn from_hyper_error_user_body_passes_through_upload_local_and_isolates_transport_errors()
    {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct PendingReadOkWriteIo;

        impl hyper::rt::Read for PendingReadOkWriteIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        impl hyper::rt::Write for PendingReadOkWriteIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        async fn send_body_error(body_err: AioductError) -> AioductError {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(PendingReadOkWriteIo)
                .await
                .expect("handshake");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let body = http_body_util::StreamBody::new(futures_util::stream::once(async move {
                Err::<http_body::Frame<bytes::Bytes>, AioductError>(body_err)
            }));
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri("http://example.com/")
                .body(body)
                .expect("request");
            AioductError::from(sender.send_request(req).await.expect_err("body error"))
        }

        // Upload-local errors pass through directly.
        assert!(matches!(
            send_body_error(AioductError::WriteTimeout).await,
            AioductError::WriteTimeout
        ));
        assert!(matches!(
            send_body_error(AioductError::InvalidHeader("bad cl".to_owned())).await,
            AioductError::InvalidHeader(ref m) if m == "bad cl"
        ));
        assert!(matches!(
            send_body_error(AioductError::Unsupported("trailers".to_owned())).await,
            AioductError::Unsupported(ref m) if m == "trailers"
        ));

        // Upstream transport errors yielded by a forwarding body MUST stay isolated
        // as RequestBody so they cannot trigger stale-connection eviction or H2 replay.
        let reset_body = send_body_error(AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionReset,
            "upstream reset",
        )))
        .await;
        assert!(
            matches!(
                reset_body.http_protocol(),
                Some(HttpProtocolError::RequestBody { .. })
            ),
            "expected RequestBody isolation for Io(ConnectionReset), got {reset_body:?}"
        );
        assert!(!reset_body.is_closed());

        let refused_body =
            send_body_error(AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
                initiator: Http2Initiator::Remote,
                reason_code: Some(HttpProtocolError::H2_REFUSED_STREAM),
                message: "upstream refused".to_owned(),
            }))
            .await;
        assert!(
            matches!(
                refused_body.http_protocol(),
                Some(HttpProtocolError::RequestBody { .. })
            ),
            "expected RequestBody isolation for upstream H2 REFUSED_STREAM, got {refused_body:?}"
        );
        assert!(
            !refused_body
                .http_protocol()
                .is_some_and(HttpProtocolError::is_remote_h2_refused_stream)
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn from_hyper_error_canceled_with_unexpected_eof_remains_closed_and_stale() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct UnexpectedEofReadIo;

        impl hyper::rt::Read for UnexpectedEofReadIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "idle eof",
                )))
            }
        }

        impl hyper::rt::Write for UnexpectedEofReadIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (mut sender, conn) = hyper::client::conn::http1::handshake(UnexpectedEofReadIo)
            .await
            .expect("handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::task::yield_now().await;
        let req = http::Request::builder()
            .uri("http://example.com/")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .expect("request");
        let hyper_err = sender
            .send_request(req)
            .await
            .expect_err("idle UnexpectedEof must fail queued request");
        assert!(
            hyper_err.is_canceled() || hyper_err.is_closed(),
            "expected canceled/closed hyper error, got {hyper_err:?}"
        );
        let err = AioductError::from(hyper_err);
        assert!(
            err.is_closed(),
            "canceled/closed hyper error wrapping UnexpectedEof must report is_closed(): {err:?}"
        );
        assert!(
            crate::client::HttpEngineCore::<crate::body::BoxBodySend>::is_stale_connection_error_pub(
                &err
            ),
            "canceled/closed hyper error wrapping UnexpectedEof must remain stale-retryable: {err:?}"
        );
    }

    #[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn classify_proxy_handshake_io_error_routes_wrapped_rustls_to_tls() {
        use std::io;
        use std::sync::Arc;

        let plain = classify_proxy_handshake_io_error(
            crate::proxy::ProxyProtocol::Https,
            io::Error::new(io::ErrorKind::ConnectionReset, "proxy tcp reset"),
        );
        assert_eq!(
            plain.proxy(),
            Some(&crate::proxy::ProxyError::Io {
                protocol: crate::proxy::ProxyProtocol::Https,
                kind: io::ErrorKind::ConnectionReset,
                os_code: None,
                message: "proxy tcp reset".to_owned(),
            })
        );
        assert!(!plain.is_tls());

        for wrapped in [
            io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate),
            ),
            io::Error::new(
                io::ErrorKind::InvalidData,
                Box::new(rustls::Error::AlertReceived(
                    rustls::AlertDescription::BadCertificate,
                )),
            ),
            io::Error::new(
                io::ErrorKind::InvalidData,
                Arc::new(rustls::Error::AlertReceived(
                    rustls::AlertDescription::BadCertificate,
                )),
            ),
            io::Error::new(
                io::ErrorKind::InvalidData,
                io::Error::other(rustls::Error::AlertReceived(
                    rustls::AlertDescription::BadCertificate,
                )),
            ),
        ] {
            let err =
                classify_proxy_handshake_io_error(crate::proxy::ProxyProtocol::Https, wrapped);
            assert!(
                matches!(
                    err.tls(),
                    Some(crate::tls::TlsError::PeerAlert {
                        alert_id: Some(42),
                        ..
                    })
                ),
                "expected wrapped rustls error to route to TlsError::PeerAlert(42), got {err:?}"
            );
            assert!(!err.is_proxy());
        }
    }

    #[test]
    fn io_error_value_semantics_and_constructors() {
        use std::error::Error as StdError;

        let err = IoError::new(std::io::ErrorKind::ConnectionRefused, "refused").with_os_code(61);
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_eq!(err.raw_os_error(), Some(61));
        assert_eq!(err.message(), "refused");
        assert_eq!(err.to_string(), "refused");
        assert!(err.source().is_none());
        assert_eq!(err.clone(), err);
        assert_ne!(
            err,
            IoError::new(std::io::ErrorKind::ConnectionRefused, "refused")
        );

        // Empty message normalizes to ErrorKind Display so PartialEq and message() agree.
        let empty = IoError::new(std::io::ErrorKind::BrokenPipe, "");
        let from_broken_pipe = IoError::from(std::io::ErrorKind::BrokenPipe);
        let from_std_empty = IoError::from(std::io::Error::new(std::io::ErrorKind::BrokenPipe, ""));
        assert_eq!(empty.message(), std::io::ErrorKind::BrokenPipe.to_string());
        assert_eq!(
            empty.to_string(),
            std::io::ErrorKind::BrokenPipe.to_string()
        );
        assert_eq!(empty, from_broken_pipe);
        assert_eq!(from_std_empty, from_broken_pipe);

        // From<ErrorKind> matches From<std::io::Error::from(kind)>.
        let from_kind = IoError::from(std::io::ErrorKind::TimedOut);
        let from_std = IoError::from(std::io::Error::from(std::io::ErrorKind::TimedOut));
        assert_eq!(from_kind, from_std);

        // from_raw_os_error captures OS code and kind.
        let os = IoError::from_raw_os_error(13);
        assert_eq!(os.raw_os_error(), Some(13));
        assert_eq!(os, IoError::from(std::io::Error::from_raw_os_error(13)));

        // Nested Error::source() causes inside std::io::Error are preserved.
        #[derive(Debug, thiserror::Error)]
        #[error("inner cause")]
        struct InnerCause;

        #[derive(Debug, thiserror::Error)]
        #[error("outer wrapper")]
        struct OuterWrapper(#[source] InnerCause);

        #[derive(Debug, thiserror::Error)]
        #[error("")]
        struct EmptyWrapper(#[source] InnerCause);

        let wrapped = IoError::from(std::io::Error::other(OuterWrapper(InnerCause)));
        assert_eq!(wrapped.message(), "outer wrapper: inner cause");
        assert_eq!(wrapped.to_string(), "outer wrapper: inner cause");

        let empty_wrapped = IoError::from(std::io::Error::other(EmptyWrapper(InnerCause)));
        assert_eq!(empty_wrapped.message(), "inner cause");

        // Nested Context preserves inner url and remote_addr without duplicating Display clauses.
        let inner_url: Uri = "https://inner.example/path".parse().unwrap();
        let outer_url: Uri = "https://outer.example/other".parse().unwrap();
        let inner_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let outer_addr: SocketAddr = "127.0.0.2:8443".parse().unwrap();
        let nested = AioductError::Context {
            url: None,
            remote_addr: None,
            source: Box::new(
                AioductError::Timeout
                    .with_url(inner_url.clone())
                    .with_remote_addr(inner_addr),
            ),
        }
        .with_url(outer_url)
        .with_remote_addr(outer_addr);
        assert_eq!(nested.url(), Some(&inner_url));
        assert_eq!(nested.remote_addr(), Some(inner_addr));
        let rendered = nested.to_string();
        assert_eq!(rendered.matches("for url (").count(), 1, "{rendered}");
        assert_eq!(
            rendered.matches("(remote address:").count(),
            1,
            "{rendered}"
        );
    }

    #[test]
    fn aioduct_error_clone_eq_and_source_contract() {
        use std::error::Error as StdError;

        let url: Uri = "https://example.com/test".parse().unwrap();
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let samples = vec![
            AioductError::HttpProtocol(HttpProtocolError::Protocol {
                version: Some(HttpProtocolVersion::Http1),
                message: "bad frame".to_owned(),
            }),
            AioductError::Io(IoError::new(
                std::io::ErrorKind::ConnectionRefused,
                "refused",
            )),
            AioductError::Tls(crate::tls::TlsError::PemEmpty),
            AioductError::Timeout,
            AioductError::ConnectTimeout,
            AioductError::ReadTimeout,
            AioductError::SseEventTooLarge { limit_bytes: 64 },
            AioductError::DecodedSizeExceeded { limit_bytes: 128 },
            AioductError::DownloadTooLarge {
                limit_bytes: 256,
                actual_bytes: Some(512),
            },
            AioductError::WriteTimeout,
            AioductError::IncompatibleAddressFamily,
            AioductError::EndpointDiscovery {
                kind: EndpointDiscoveryErrorKind::ServFail,
                message: "servfail".to_owned(),
            },
            AioductError::NoAvailableEndpoints {
                reason: NoEndpointsReason::ConfirmedEmpty,
            },
            AioductError::InvalidUrl("bad url".to_owned()),
            AioductError::InvalidMethod("BAD".to_owned()),
            AioductError::Status(http::StatusCode::BAD_GATEWAY),
            AioductError::Redirect("missing location".to_owned()),
            AioductError::TooManyRedirects(10),
            AioductError::HttpsOnly("http".to_owned()),
            AioductError::InvalidHeader("bad header".to_owned()),
            AioductError::BodyEncode {
                kind: BodyEncodeKind::Form,
                message: "encode failed".to_owned(),
            },
            AioductError::BodyDecode {
                kind: BodyDecodeKind::Json {
                    category: JsonErrorCategory::Syntax,
                    line: 1,
                    column: 2,
                },
                message: "syntax error".to_owned(),
            },
            AioductError::BodyStream {
                message: "stream failed".to_owned(),
            },
            AioductError::Unsupported("not supported".to_owned()),
            AioductError::ZeroLimit { field: "max_bytes" },
            AioductError::PoolLimit {
                kind: PoolLimitKind::MaxWaiters,
                limit: Some(8),
            },
            AioductError::PoolWaitTimeout,
            AioductError::BlockingInAsyncRuntime,
            AioductError::BlockingSessionPoisoned,
            AioductError::BlockingNestedSession,
            AioductError::Proxy(crate::proxy::ProxyError::EmptyChain),
            AioductError::MessageSignature(
                crate::message_signatures::MessageSignatureError::InvalidLabel(
                    "bad sig".to_owned(),
                ),
            ),
            AioductError::ChunkDownload(ChunkDownloadError::UnexpectedMultipartByteRanges),
            AioductError::Internal {
                message: "invariant violated",
            },
            AioductError::Timeout.with_url(url).with_remote_addr(addr),
        ];

        for (i, err) in samples.iter().enumerate() {
            assert_eq!(err.clone(), *err);
            assert!(!err.to_string().is_empty());
            assert!(
                err.root_cause().is::<AioductError>(),
                "root_cause() must always be an AioductError: {err:?}"
            );
            let expect_source = matches!(err, AioductError::Context { .. });
            assert_eq!(
                err.source().is_some(),
                expect_source,
                "only Context may expose Error::source(): {err:?}"
            );
            if let Some(source) = err.source() {
                assert!(
                    source.is::<AioductError>(),
                    "Context Error::source() must downcast directly to AioductError: {err:?}"
                );
            }
            for (j, other) in samples.iter().enumerate() {
                assert_eq!(i == j, err == other);
            }
        }
    }

    #[test]
    fn codec_error_helpers_and_kinds_clone_eq_display() {
        let utf8_err = std::str::from_utf8(std::hint::black_box(b"ok\xff")).unwrap_err();
        let decoded = AioductError::from_utf8_decode_error(&utf8_err);
        assert!(matches!(
            decoded,
            AioductError::BodyDecode {
                kind: BodyDecodeKind::Utf8 {
                    valid_up_to: 2,
                    error_len: Some(1),
                },
                ..
            }
        ));
        assert!(decoded.to_string().contains("UTF-8"));

        #[cfg(feature = "json")]
        {
            struct FailSerialize;
            impl serde::Serialize for FailSerialize {
                fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                    Err(serde::ser::Error::custom("cannot serialize"))
                }
            }
            let enc_err = serde_json::to_vec(&FailSerialize).unwrap_err();
            let enc = AioductError::from_serde_json_encode_error(&enc_err);
            assert!(matches!(
                enc,
                AioductError::BodyEncode {
                    kind: BodyEncodeKind::Json,
                    ..
                }
            ));
            assert!(enc.to_string().contains("JSON"));

            let dec_err = serde_json::from_str::<serde_json::Value>("{bad").unwrap_err();
            let dec = AioductError::from_serde_json_decode_error(&dec_err);
            assert!(matches!(
                dec,
                AioductError::BodyDecode {
                    kind: BodyDecodeKind::Json {
                        category: JsonErrorCategory::Syntax,
                        line: 1,
                        ..
                    },
                    ..
                }
            ));
            assert!(dec.to_string().contains("JSON"));
        }

        let encode_kinds = [
            BodyEncodeKind::Json,
            BodyEncodeKind::Form,
            BodyEncodeKind::Query,
        ];
        for (i, kind) in encode_kinds.iter().enumerate() {
            assert!(!kind.to_string().is_empty());
            for (j, other) in encode_kinds.iter().enumerate() {
                assert_eq!(i == j, kind == other);
            }
        }

        let decode_kinds = [
            BodyDecodeKind::Utf8 {
                valid_up_to: 0,
                error_len: Some(1),
            },
            BodyDecodeKind::Utf8 {
                valid_up_to: 1,
                error_len: None,
            },
            BodyDecodeKind::Json {
                category: JsonErrorCategory::Io,
                line: 1,
                column: 1,
            },
            BodyDecodeKind::Json {
                category: JsonErrorCategory::Syntax,
                line: 1,
                column: 1,
            },
            BodyDecodeKind::Json {
                category: JsonErrorCategory::Data,
                line: 1,
                column: 1,
            },
            BodyDecodeKind::Json {
                category: JsonErrorCategory::Eof,
                line: 1,
                column: 1,
            },
            BodyDecodeKind::Decompress {
                encoding: DecompressEncoding::Gzip,
                io_kind: std::io::ErrorKind::InvalidData,
            },
            BodyDecodeKind::Decompress {
                encoding: DecompressEncoding::Deflate,
                io_kind: std::io::ErrorKind::InvalidData,
            },
            BodyDecodeKind::Decompress {
                encoding: DecompressEncoding::Brotli,
                io_kind: std::io::ErrorKind::InvalidData,
            },
            BodyDecodeKind::Decompress {
                encoding: DecompressEncoding::Zstd,
                io_kind: std::io::ErrorKind::InvalidData,
            },
        ];
        for (i, kind) in decode_kinds.iter().enumerate() {
            assert!(!kind.to_string().is_empty());
            for (j, other) in decode_kinds.iter().enumerate() {
                assert_eq!(i == j, kind == other);
            }
        }
    }
}
