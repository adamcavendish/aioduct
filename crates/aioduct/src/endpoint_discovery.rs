use std::io::ErrorKind;
use std::time::Duration;

#[cfg(all(feature = "hickory-dns", not(target_arch = "wasm32")))]
use hickory_resolver::{
    net::{DnsError, NetError},
    proto::op::ResponseCode,
};

use crate::AioductError;

/// Endpoint discovery policy for one exact HTTP or HTTPS origin.
///
/// A string passed to `endpoint_discovery` uses these defaults. Use this type to
/// customize the policy for one origin without changing other registrations.
/// The client validates registrations together at build time.
///
/// Registration only stores the policy. Requests that need client-side load
/// balancing return [`Unsupported`](crate::AioductError::Unsupported).
#[derive(Clone)]
#[must_use = "an EndpointDiscovery policy has no effect until passed to .endpoint_discovery()"]
pub struct EndpointDiscovery {
    origin: String,
    refresh_interval: Duration,
    min_refresh_interval: Duration,
    max_stale: Option<Duration>,
}

impl EndpointDiscovery {
    /// Register a DNS name with its scheme and optional port, such as
    /// `https://infer.example.com:8443`. A single trailing slash is allowed.
    pub fn new(origin: impl Into<String>) -> Self {
        Self {
            origin: origin.into(),
            refresh_interval: Duration::from_secs(5),
            min_refresh_interval: Duration::from_secs(1),
            max_stale: None,
        }
    }

    /// Set the refresh interval for answers without an expiry (default 5 seconds).
    /// The interval must be positive.
    pub fn refresh_interval(mut self, interval: Duration) -> Self {
        self.refresh_interval = interval;
        self
    }

    /// Limit how often refreshes may start, including for zero-TTL answers.
    /// Defaults to one second and must be positive. This limit never extends
    /// an answer's lifetime or postpones the start of its stale period.
    pub fn min_refresh_interval(mut self, interval: Duration) -> Self {
        self.min_refresh_interval = interval;
        self
    }

    /// Limit how long a previously confirmed address family may remain usable
    /// past its refresh due time when DNS fails. Zero permits no stale use.
    /// By default, age alone does not remove confirmed addresses.
    pub fn max_stale(mut self, duration: Duration) -> Self {
        self.max_stale = Some(duration);
        self
    }
}

impl<T: Into<String>> From<T> for EndpointDiscovery {
    fn from(origin: T) -> Self {
        Self::new(origin)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::Origins;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscoveryFailure {
    Timeout,
    Transient,
    Permanent,
}

impl DiscoveryFailure {
    pub(crate) fn classify(source: &AioductError) -> Self {
        match source.inner().unwrap_or(source) {
            AioductError::Io(io) => Self::from_io(io.kind()),
            AioductError::Other(cause) => {
                #[cfg(all(feature = "hickory-dns", not(target_arch = "wasm32")))]
                if let Some(error) = cause.downcast_ref::<NetError>() {
                    return match error {
                        NetError::Timeout => Self::Timeout,
                        NetError::Io(io) => Self::from_io(io.kind()),
                        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail))
                        | NetError::Busy => Self::Transient,
                        _ if error.is_connection_closed() => Self::Transient,
                        _ => Self::Permanent,
                    };
                }
                cause
                    .downcast_ref::<std::io::Error>()
                    .map_or(Self::Permanent, |io| Self::from_io(io.kind()))
            }
            error if error.is_timeout() => Self::Timeout,
            _ => Self::Permanent,
        }
    }

    fn from_io(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::TimedOut => Self::Timeout,
            ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionRefused
            | ErrorKind::NotConnected
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof => Self::Transient,
            _ => Self::Permanent,
        }
    }
}

#[cfg(test)]
mod tests;
