mod chunk_download;
pub(crate) mod http_protocol;
mod io;
mod kinds;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;

use http::Uri;

#[cfg(feature = "wasi-p2")]
pub use crate::wasi_p2::{WasiError, WasiRequestOption, WasiResourceOperation};
pub use chunk_download::{
    ChunkDownloadError, ChunkWorkerFailureKind, ContentRangeErrorKind, ValidatorHeader,
    ValidatorMismatchKind,
};
pub use http_protocol::{
    Http2ErrorScope, HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicCloseKind,
    QuicConnectErrorKind, QuicDriverErrorKind,
};
pub use io::IoError;
pub use kinds::{
    BodyDecodeKind, BodyEncodeKind, DecompressEncoding, EndpointDiscoveryErrorKind,
    JsonErrorCategory, NoEndpointsReason, PoolLimitKind,
};

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) use io::hyper_rustls_payload;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) use io::io_error_contains;
#[cfg(any(
    all(not(target_arch = "wasm32"), feature = "rustls"),
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
pub(crate) use io::io_error_payload;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use io::{classify_proxy_handshake_io_error, is_retryable_endpoint_io};
pub(crate) use io::{
    is_closed_io_kind, is_connect_io_kind, is_dns_message, is_retryable_endpoint_io_kind,
};
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) use kinds::UnsupportedCapability;

use kinds::{download_too_large_message, pool_limit_message};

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

    /// A builder option or constructor parameter requiring a positive value was
    /// set to zero.
    ZeroLimit {
        /// Name of the builder option or constructor parameter that was zero.
        field: &'static str,
    },

    /// A configuration field or constructor parameter failed validation (for
    /// example an out-of-range RFC protocol setting or sub-nanosecond rate
    /// limit).
    InvalidConfig {
        /// Name of the configuration field or parameter that failed validation.
        field: &'static str,
        /// Diagnostic explaining the valid range or constraint.
        message: String,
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

    /// An OS cryptographic entropy source call (`getrandom`) failed.
    Entropy {
        /// Raw OS error code reported by `getrandom`, when available.
        os_code: Option<i32>,
        /// Diagnostic text reported by `getrandom`.
        message: String,
    },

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
            Self::InvalidConfig { field, message } => {
                write!(f, "invalid configuration for {field}: {message}")
            }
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
            Self::Entropy { message, .. } => write!(f, "OS entropy source failed: {message}"),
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

impl From<std::convert::Infallible> for AioductError {
    #[inline]
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}

impl AioductError {
    /// Extract a value-typed [`AioductError::Entropy`] from a
    /// [`getrandom::Error`].
    pub(crate) fn from_getrandom(err: getrandom::Error) -> Self {
        Self::Entropy {
            os_code: err.raw_os_error(),
            message: err.to_string(),
        }
    }

    /// Record the first deferred error on a fluent builder without overwriting
    /// an earlier failure.
    pub(crate) fn set_once(slot: &mut Option<Self>, error: Self) {
        if slot.is_none() {
            *slot = Some(error);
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

    /// Returns `true` if this is a TLS failure (including QUIC `CRYPTO_ERROR`
    /// alerts per RFC 9001 §4.8).
    pub fn is_tls(&self) -> bool {
        self.tls().is_some() || self.http_protocol().is_some_and(HttpProtocolError::is_tls)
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
