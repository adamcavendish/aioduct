#[cfg(any(
    all(not(target_arch = "wasm32"), feature = "rustls"),
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
use std::{error::Error, io, sync::Arc};

use super::AioductError;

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
            return Self::HttpProtocol(super::HttpProtocolError::QuicDriver {
                kind: super::QuicDriverErrorKind::Protocol,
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
