use std::net::SocketAddr;
#[cfg(all(not(target_arch = "wasm32"), feature = "rustls"))]
use std::{error::Error, io, sync::Arc};

use http::Uri;

pub use crate::http_protocol_error::{
    Http2Initiator, HttpProtocolError, HttpProtocolVersion, PeerOrigin, QuicCloseKind,
    QuicConnectErrorKind, QuicDriverErrorKind,
};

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

/// Boxed error type for dynamic dispatch.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Errors that can occur during HTTP operations.
///
/// This is the public error type for every fallible aioduct API. Match it
/// directly, or use a classifier such as [`is_timeout`], [`is_pool_limit`], or
/// [`url`] when only the failure class matters.
///
/// [`is_timeout`]: AioductError::is_timeout
/// [`is_pool_limit`]: AioductError::is_pool_limit
/// [`url`]: AioductError::url
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AioductError {
    /// An error from the `http` crate (e.g., invalid headers or status).
    #[error("HTTP error: {0}")]
    Http(#[from] http::Error),

    /// A structured HTTP/1.x, HTTP/2, HTTP/3, or QUIC protocol error.
    #[error(transparent)]
    HttpProtocol(#[from] HttpProtocolError),

    /// An I/O error (connection refused, broken pipe, etc.).
    #[error("I/O error: {0}")]
    Io(#[source] std::io::Error),

    /// A structured TLS failure (handshake, verification, alert, ALPN, config, or PEM parsing).
    #[error(transparent)]
    Tls(#[from] crate::tls::TlsError),

    /// The request timed out.
    #[error("request timeout")]
    Timeout,

    /// The connection attempt timed out.
    #[error("connect timeout")]
    ConnectTimeout,

    /// Reading the response timed out.
    #[error("read timeout")]
    ReadTimeout,

    /// An individual SSE event exceeded the configured payload limit.
    #[error("SSE event exceeded the configured limit of {limit_bytes} bytes")]
    SseEventTooLarge {
        /// The configured maximum event size in bytes.
        limit_bytes: usize,
    },

    /// A decompressed response body exceeded the configured `max_decoded_size` cap.
    #[error("decompressed body exceeds max size of {limit_bytes} bytes")]
    DecodedSizeExceeded {
        /// The configured maximum decoded size in bytes.
        limit_bytes: u64,
    },

    /// A download exceeded the configured maximum byte limit.
    #[error("{}", download_too_large_message(*.limit_bytes, *.actual_bytes))]
    DownloadTooLarge {
        /// The configured maximum size in bytes.
        limit_bytes: u64,
        /// The advertised or observed size that exceeded the limit, when known.
        actual_bytes: Option<u64>,
    },

    /// A ranged download could not safely combine responses because the
    /// representation validator changed or was omitted (RFC 9110 §§15.3.7,
    /// 15.3.7.3).
    #[error("{}", validator_mismatch_message(.expected, .actual.as_deref()))]
    ValidatorMismatch {
        /// Expected strong validator captured from the initial probe response.
        expected: String,
        /// Validator observed on the mismatched response, or `None` when omitted.
        actual: Option<String>,
    },

    /// Writing the request body timed out.
    #[error("write timeout")]
    WriteTimeout,

    /// The local bind address conflicts with the address family for load balancing.
    #[error(
        "local_address and address_family have no address family in common for client-side load balancing"
    )]
    IncompatibleAddressFamily,

    /// Initial endpoint discovery failed without a usable answer.
    ///
    /// Each caller receives its own diagnostic. The original resolver error
    /// is available only to direct callers of `Resolve::resolve_endpoints`.
    #[error("endpoint discovery failed: {message}")]
    EndpointDiscovery {
        /// Machine-readable classification used for timeouts and retries.
        kind: EndpointDiscoveryErrorKind,
        /// Diagnostic text from the resolver. Do not parse it for policy decisions.
        message: String,
    },

    /// No member of the selected service can accept a new request.
    #[error("no available endpoints: {reason}")]
    NoAvailableEndpoints {
        /// Why the service has no eligible endpoints.
        reason: NoEndpointsReason,
    },

    /// The URL is invalid or cannot be resolved.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    /// The response had an unexpected or error HTTP status code (such as 4xx/5xx
    /// from `error_for_status` or a non-2xx fallback `GET` in `chunk_download`).
    #[error("HTTP status error: {0}")]
    Status(http::StatusCode),

    /// The redirect did not include a valid Location header.
    #[error("redirect error: {0}")]
    Redirect(String),

    /// Too many redirects were followed.
    #[error("too many redirects (max {0})")]
    TooManyRedirects(usize),

    /// HTTPS-only mode rejected a non-HTTPS URL.
    #[error("HTTPS required but URL scheme is {0}")]
    HttpsOnly(String),

    /// An invalid header name or value was encountered.
    #[error("invalid header: {0}")]
    InvalidHeader(String),

    /// The requested operation is not supported by this runtime or transport.
    #[error("unsupported operation: {0}")]
    Unsupported(String),

    /// A builder option that requires a positive value was set to zero.
    #[error("{field} must be greater than zero")]
    ZeroLimit {
        /// Name of the builder method that set the limit.
        field: &'static str,
    },

    /// A configured pool limit prevented a request from proceeding.
    #[error("{}", pool_limit_message(.kind, .limit))]
    PoolLimit {
        /// The specific limit that was reached.
        kind: PoolLimitKind,
        /// The configured limit value, when known.
        limit: Option<usize>,
    },

    /// The configured pool wait deadline elapsed before a resource was claimed.
    #[error("connection pool wait timed out")]
    PoolWaitTimeout,

    /// A blocking client was used from within an async runtime.
    #[error("blocking client cannot be used from within an async runtime")]
    BlockingInAsyncRuntime,

    /// The blocking runtime session lock was poisoned.
    #[error("blocking runtime session is poisoned")]
    BlockingSessionPoisoned,

    /// A blocking runtime session was entered recursively.
    #[error("nested blocking runtime session")]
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
    #[error(transparent)]
    Dns(#[from] crate::dns::DnsError),

    /// A proxy configuration, HTTP `CONNECT`, or SOCKS4/SOCKS5 failure.
    #[error(transparent)]
    Proxy(#[from] crate::proxy::ProxyError),

    /// An HTTP Message Signatures error.
    #[error(transparent)]
    MessageSignature(#[from] crate::message_signatures::MessageSignatureError),

    /// WASI HTTP host setup or body/trailer policy failed.
    #[cfg(all(feature = "wasmtime", not(target_arch = "wasm32")))]
    #[error(transparent)]
    WasiHost(#[from] crate::wasmtime::WasiHostError),

    /// A catch-all for other errors.
    #[error("{0}")]
    Other(#[source] BoxError),

    /// A failure carrying the request URL and the resolved remote address.
    #[error("{}", context_message(.source, .url, .remote_addr))]
    Context {
        /// The URL being requested, when known.
        url: Option<Box<Uri>>,
        /// The remote address used by the failing operation, when known.
        remote_addr: Option<SocketAddr>,
        /// The underlying failure.
        #[source]
        source: BoxError,
    },
}

impl From<std::io::Error> for AioductError {
    fn from(error: std::io::Error) -> Self {
        #[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
        if let Some(rustls_err) = io_error_payload::<rustls::Error>(&error) {
            return Self::Tls(crate::tls::TlsError::from_rustls_error(rustls_err));
        }
        Self::Io(error)
    }
}

impl From<std::convert::Infallible> for AioductError {
    #[inline]
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}

/// Cloneable error recorded by fluent builders whose setter methods return
/// `Self` and therefore cannot fail immediately.
#[derive(Debug, Clone)]
pub(crate) enum BuilderError {
    InvalidHeader(String),
    InvalidUrl(String),
    #[cfg(feature = "wasi-p2")]
    Unsupported(String),
}

impl BuilderError {
    pub(crate) fn invalid_header(message: impl Into<String>) -> Self {
        Self::InvalidHeader(message.into())
    }

    pub(crate) fn invalid_url(message: impl Into<String>) -> Self {
        Self::InvalidUrl(message.into())
    }

    pub(crate) fn set_once(slot: &mut Option<Self>, error: Self) {
        if slot.is_none() {
            *slot = Some(error);
        }
    }

    pub(crate) fn into_error(self) -> AioductError {
        match self {
            Self::InvalidHeader(message) => AioductError::InvalidHeader(message),
            Self::InvalidUrl(message) => AioductError::InvalidUrl(message),
            #[cfg(feature = "wasi-p2")]
            Self::Unsupported(message) => AioductError::Unsupported(message),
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

impl AioductError {
    /// Attach the URL that produced this error.
    pub(crate) fn with_url(self, url: Uri) -> Self {
        match self {
            AioductError::Context {
                url: existing @ Some(_),
                remote_addr,
                source,
            } => AioductError::Context {
                url: existing,
                remote_addr,
                source,
            },
            AioductError::Context {
                url: None,
                remote_addr,
                source,
            } => AioductError::Context {
                url: Some(Box::new(url)),
                remote_addr,
                source,
            },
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
            } => AioductError::Context {
                url,
                remote_addr: existing.or(Some(remote_addr)),
                source,
            },
            source => AioductError::Context {
                url: None,
                remote_addr: Some(remote_addr),
                source: Box::new(source),
            },
        }
    }

    fn context_source(&self) -> Option<&AioductError> {
        match self {
            AioductError::Context { source, .. } => source.downcast_ref::<AioductError>(),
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
            AioductError::Context { url, source, .. } => url.as_deref().or_else(|| {
                source
                    .downcast_ref::<AioductError>()
                    .and_then(AioductError::url)
            }),
            _ => None,
        }
    }

    /// Returns the deepest source in this error's chain, or this error if it has no source.
    pub fn root_cause(&self) -> &(dyn std::error::Error + 'static) {
        let mut source = self as &(dyn std::error::Error + 'static);
        while let Some(next) = source.source() {
            source = next;
        }
        source
    }

    /// Returns `true` if the error is a network-level failure (I/O, TLS connection, timeout).
    pub fn is_connect(&self) -> bool {
        match self {
            AioductError::Io(_) | AioductError::ConnectTimeout => true,
            AioductError::Tls(tls) => tls.is_connection_failure(),
            AioductError::Proxy(proxy) => proxy.is_connection_failure(),
            AioductError::Context { source, .. } => {
                source
                    .downcast_ref::<AioductError>()
                    .is_some_and(AioductError::is_connect)
                    || source
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(is_connect_io_error)
            }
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
            AioductError::Context { source, .. } => {
                source
                    .downcast_ref::<AioductError>()
                    .is_some_and(AioductError::is_timeout)
                    || source
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
            }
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
            } => remote_addr.or_else(|| {
                source
                    .downcast_ref::<AioductError>()
                    .and_then(AioductError::remote_addr)
            }),
            _ => None,
        }
    }

    /// Returns `true` if the error is an HTTP status error.
    pub fn is_status(&self) -> bool {
        match self {
            AioductError::Status(_) => true,
            AioductError::Context { source, .. } => source
                .downcast_ref::<AioductError>()
                .is_some_and(AioductError::is_status),
            _ => false,
        }
    }

    /// Returns the status code if this is a [`AioductError::Status`] variant.
    pub fn status(&self) -> Option<http::StatusCode> {
        match self {
            AioductError::Status(code) => Some(*code),
            AioductError::Context { source, .. } => source
                .downcast_ref::<AioductError>()
                .and_then(AioductError::status),
            _ => None,
        }
    }

    /// Returns `true` if the error is a redirect error.
    pub fn is_redirect(&self) -> bool {
        match self {
            AioductError::Redirect(_) | AioductError::TooManyRedirects(_) => true,
            AioductError::Context { source, .. } => source
                .downcast_ref::<AioductError>()
                .is_some_and(AioductError::is_redirect),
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
            AioductError::Context { source, .. } => {
                source
                    .downcast_ref::<AioductError>()
                    .is_some_and(AioductError::is_dns)
                    || is_dns_source(source.as_ref())
            }
            AioductError::Other(source) => is_dns_source(source.as_ref()),
            AioductError::Io(e) => is_dns_io_error(e),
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
            AioductError::Context { source, .. } => {
                source
                    .downcast_ref::<AioductError>()
                    .is_some_and(AioductError::is_closed)
                    || source
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(is_closed_io_error)
            }
            AioductError::HttpProtocol(protocol) => protocol.is_closed(),
            AioductError::Io(e) => is_closed_io_error(e),
            _ => false,
        }
    }

    /// Returns `true` if the error is a write timeout during body upload.
    pub fn is_write_timeout(&self) -> bool {
        match self {
            AioductError::WriteTimeout => true,
            AioductError::Context { source, .. } => source
                .downcast_ref::<AioductError>()
                .is_some_and(AioductError::is_write_timeout),
            _ => false,
        }
    }

    /// Returns `true` if the error originates from the connection pool.
    pub fn is_pool(&self) -> bool {
        match self {
            AioductError::PoolLimit { .. } | AioductError::PoolWaitTimeout => true,
            AioductError::Context { source, .. } => source
                .downcast_ref::<AioductError>()
                .is_some_and(AioductError::is_pool),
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
            AioductError::Context { source, .. } => source
                .downcast_ref::<AioductError>()
                .is_some_and(AioductError::is_pool_limit),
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

    /// Returns `true` if the error indicates a download exceeded its configured
    /// maximum byte limit (`max_bytes`).
    pub fn is_download_too_large(&self) -> bool {
        match self {
            AioductError::DownloadTooLarge { .. } => true,
            AioductError::Context { source, .. } => source
                .downcast_ref::<AioductError>()
                .is_some_and(AioductError::is_download_too_large),
            _ => false,
        }
    }

    /// Returns `true` if a ranged download failed because the representation
    /// validator changed or was omitted across parts.
    pub fn is_validator_mismatch(&self) -> bool {
        match self {
            AioductError::ValidatorMismatch { .. } => true,
            AioductError::Context { source, .. } => source
                .downcast_ref::<AioductError>()
                .is_some_and(AioductError::is_validator_mismatch),
            _ => false,
        }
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

fn validator_mismatch_message(expected: &str, actual: Option<&str>) -> String {
    match actual {
        Some(actual) => {
            format!("representation validator mismatch: expected {expected}, got {actual}")
        }
        None => format!(
            "representation validator mismatch: expected {expected}, but response omitted validator"
        ),
    }
}

fn pool_limit_message(kind: &PoolLimitKind, limit: &Option<usize>) -> String {
    match limit {
        Some(limit) => format!("pool limit reached: {kind} (limit: {limit})"),
        None => format!("pool limit reached: {kind}"),
    }
}

fn context_message(
    source: &BoxError,
    url: &Option<Box<Uri>>,
    remote_addr: &Option<SocketAddr>,
) -> String {
    let mut message = source.to_string();

    let mut deepest = source.as_ref() as &(dyn std::error::Error + 'static);
    let mut nested = false;
    while let Some(next) = deepest.source() {
        nested = true;
        deepest = next;
    }
    if nested {
        let root = deepest.to_string();
        if !message.contains(&root) {
            message.push_str(&format!(": {root}"));
        }
    }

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

#[cfg(all(not(target_arch = "wasm32"), feature = "rustls"))]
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
        message: error.to_string(),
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

fn is_connect_io_error(error: &std::io::Error) -> bool {
    is_connect_io_kind(error.kind())
}

pub(crate) fn is_closed_io_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
    )
}

fn is_closed_io_error(error: &std::io::Error) -> bool {
    is_closed_io_kind(error.kind())
}

fn is_dns_source(source: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
    source
        .downcast_ref::<std::io::Error>()
        .is_some_and(is_dns_io_error)
}

pub(crate) fn is_dns_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("dns")
        || lower.contains("resolve")
        || msg.contains("Name or service not known")
        || msg.contains("nodename nor servname")
}

fn is_dns_io_error(error: &std::io::Error) -> bool {
    is_dns_message(&error.to_string())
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

    #[derive(Debug, thiserror::Error)]
    #[error("outer layer")]
    struct OuterLayer {
        #[source]
        source: InnerLayer,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("inner cause")]
    struct InnerLayer;

    #[test]
    fn is_connect_for_io() {
        let err = AioductError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        ));
        assert!(err.is_connect());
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
        assert!(!AioductError::Other("misc".into()).is_connect());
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
        let err = AioductError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset",
        ));
        assert!(err.is_closed());
    }

    #[test]
    fn is_closed_for_io_broken_pipe() {
        let err = AioductError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken",
        ));
        assert!(err.is_closed());
    }

    #[test]
    fn is_closed_for_io_connection_aborted() {
        let err = AioductError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "aborted",
        ));
        assert!(err.is_closed());
    }

    #[test]
    fn is_closed_false_for_other_io() {
        let err = AioductError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out",
        ));
        assert!(!err.is_closed());
    }

    #[test]
    fn is_closed_false_for_non_io_errors() {
        assert!(!AioductError::Timeout.is_closed());
        assert!(!AioductError::ConnectTimeout.is_closed());
        assert!(!AioductError::ReadTimeout.is_closed());
        assert!(!AioductError::Status(http::StatusCode::OK).is_closed());
        assert!(!AioductError::InvalidUrl("bad".into()).is_closed());
        assert!(!AioductError::Redirect("nope".into()).is_closed());
        assert!(!AioductError::TooManyRedirects(5).is_closed());
        assert!(!AioductError::HttpsOnly("http".into()).is_closed());
        assert!(!AioductError::InvalidHeader("bad".into()).is_closed());
        assert!(!AioductError::Other("misc".into()).is_closed());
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
        let err = AioductError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        ))
        .with_remote_addr(remote_addr);

        assert_eq!(err.remote_addr(), Some(remote_addr));
        assert!(err.is_connect());
        assert!(!err.is_timeout());
        assert_eq!(err.root_cause().to_string(), "refused");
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
        assert!(err.source().is_some());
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
    fn boxed_other_error_exposes_source_chain() {
        use std::error::Error as StdError;

        let err = AioductError::Other(Box::new(OuterLayer { source: InnerLayer }));
        let source = err.source().expect("Other should expose boxed source");

        assert_eq!(source.to_string(), "outer layer");
        assert_eq!(err.root_cause().to_string(), "inner cause");
    }

    #[test]
    fn send_error_root_cause_forwards_to_underlying_error() {
        let uri: Uri = "http://example.com/".parse().unwrap();
        let err = with_url(
            AioductError::Other(Box::new(OuterLayer { source: InnerLayer })),
            uri,
        );

        assert_eq!(err.root_cause().to_string(), "inner cause");
    }

    #[test]
    fn send_error_display_includes_hidden_root_cause_and_redacts_url() {
        let uri: Uri = "http://user:password@example.com/path".parse().unwrap();
        let err = with_url(
            AioductError::Other(Box::new(OuterLayer { source: InnerLayer })),
            uri,
        );

        let display = err.to_string();
        assert!(display.contains("outer layer: inner cause"));
        assert!(display.contains("http://[redacted]@example.com/path"));
        assert!(!display.contains("user:password"));
    }

    #[test]
    fn error_from_http_error() {
        let err: Result<http::Request<()>, _> = http::Request::builder()
            .method("GET")
            .header("bad\nheader", "value")
            .body(());
        let http_err = err.unwrap_err();
        let err: AioductError = AioductError::Http(http_err);
        assert!(!err.is_closed());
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
            AioductError::Other("other".into())
                .to_string()
                .contains("other")
        );
        let io_err = std::io::Error::other("io");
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
        let err = AioductError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "address not available",
        ));
        assert!(!err.is_dns());
    }

    #[test]
    fn is_dns_for_message_containing_dns() {
        let err = AioductError::Io(std::io::Error::other("dns error"));
        assert!(err.is_dns());
    }

    #[test]
    fn is_dns_for_message_containing_resolve() {
        let err = AioductError::Io(std::io::Error::other("failed to resolve host"));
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
            AioductError::Io(std::io::Error::other(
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
        let err = AioductError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        assert!(!err.is_dns());
    }

    #[test]
    fn is_closed_for_connection_refused() {
        let err = AioductError::Io(std::io::Error::new(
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
        let dns_err = AioductError::Io(std::io::Error::other("DNS resolution failed: servfail"));
        assert!(dns_err.is_dns());

        let timeout_io = AioductError::Io(std::io::Error::new(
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

        let other_dns_io =
            AioductError::Other(Box::new(std::io::Error::other("DNS resolution failed")));
        assert!(other_dns_io.is_dns());

        for msg in [
            "DNS lookup: hostname not found in static hosts table",
            "DNS lookup found no addresses for hostname",
        ] {
            let err = AioductError::Io(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                msg,
            ));
            assert!(err.is_dns(), "expected is_dns() for `{msg}`");
        }

        let unrelated_other = AioductError::Other(Box::new(InnerLayer));
        assert!(!unrelated_other.is_dns());

        let unrelated_other_io = AioductError::Other(Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        )));
        assert!(!unrelated_other_io.is_dns());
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
        let changed = AioductError::ValidatorMismatch {
            expected: "\"v1\"".to_owned(),
            actual: Some("\"v2\"".to_owned()),
        };
        assert!(changed.is_validator_mismatch());
        assert!(!changed.is_download_too_large());
        assert!(changed.to_string().contains("\"v1\""));
        assert!(changed.to_string().contains("\"v2\""));

        let missing = AioductError::ValidatorMismatch {
            expected: "\"v1\"".to_owned(),
            actual: None,
        }
        .with_url("http://example.com/file".parse().unwrap());
        assert!(missing.is_validator_mismatch());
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
        let reset_body = send_body_error(AioductError::Io(std::io::Error::new(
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
}
