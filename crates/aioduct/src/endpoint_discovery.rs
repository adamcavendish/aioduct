#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod membership;
pub(crate) mod types;

use std::io::ErrorKind;

#[cfg(any(test, not(target_arch = "wasm32")))]
use crate::AioductError;
use crate::EndpointDiscoveryErrorKind;
#[cfg(any(
    all(feature = "dns", not(target_arch = "wasm32")),
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use crate::dns::wire::Rcode;
#[cfg(any(
    all(feature = "dns", not(target_arch = "wasm32")),
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use crate::dns::{DnsError, DnsHttpKind};

impl EndpointDiscoveryErrorKind {
    #[cfg(any(test, not(target_arch = "wasm32")))]
    pub(crate) fn classify(source: &AioductError) -> Self {
        match source {
            AioductError::Context { source: cause, .. } => {
                cause.downcast_ref::<AioductError>().map_or_else(
                    || Self::classify_boxed_source(cause.as_ref()),
                    Self::classify,
                )
            }
            AioductError::Io(io) => Self::Io(io.kind()),
            AioductError::Tls(tls) => match tls {
                crate::tls::TlsError::UnexpectedEof => Self::Io(ErrorKind::UnexpectedEof),
                crate::tls::TlsError::Io { kind, .. } => Self::Io(*kind),
                _ => Self::Permanent,
            },
            AioductError::HttpProtocol(protocol) => {
                if let Some(kind) = protocol.io_kind() {
                    Self::Io(kind)
                } else if protocol.is_timeout() {
                    Self::Timeout
                } else if protocol.is_retryable() {
                    Self::Transient
                } else {
                    Self::Permanent
                }
            }
            AioductError::Proxy(proxy) => match proxy {
                crate::proxy::ProxyError::Io { kind, .. } => Self::Io(*kind),
                other if other.is_retryable() => Self::Transient,
                _ => Self::Permanent,
            },
            AioductError::Other(cause) => Self::classify_boxed_source(cause.as_ref()),
            AioductError::EndpointDiscovery { kind, .. } => *kind,
            #[cfg(any(
                all(feature = "dns", not(target_arch = "wasm32")),
                feature = "__fuzz",
                all(test, not(target_arch = "wasm32"))
            ))]
            AioductError::Dns(error) => Self::classify_dns(error),
            error if error.is_timeout() => Self::Timeout,
            _ => Self::Permanent,
        }
    }

    #[cfg(any(
        all(feature = "dns", not(target_arch = "wasm32")),
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub(crate) fn classify_dns(error: &DnsError) -> Self {
        match error.leaf_failure() {
            DnsError::TimedOut => Self::Timeout,
            DnsError::ServerRcode { rcode } if *rcode == Rcode::ServFail.raw_u16() => {
                Self::ServFail
            }
            DnsError::Connect {
                kind: ErrorKind::Other | ErrorKind::AddrNotAvailable,
                ..
            }
            | DnsError::Io {
                kind: ErrorKind::Other | ErrorKind::AddrNotAvailable,
                ..
            } => Self::Transient,
            DnsError::Connect { kind, .. } | DnsError::Io { kind, .. } => Self::Io(*kind),
            DnsError::UnexpectedEof
            | DnsError::Http {
                kind:
                    DnsHttpKind::UnexpectedStatus {
                        status: 408 | 425 | 429 | 500..=599,
                    }
                    | DnsHttpKind::GoAway { .. }
                    | DnsHttpKind::StreamReset { .. }
                    | DnsHttpKind::Canceled
                    | DnsHttpKind::Transport,
                ..
            } => Self::Transient,
            DnsError::NoNameServers
            | DnsError::Entropy { .. }
            | DnsError::InvalidServerTarget { .. }
            | DnsError::ForbiddenDotPort { .. }
            | DnsError::Wire(_)
            | DnsError::MalformedResponse(_)
            | DnsError::ResponseMismatch(_)
            | DnsError::ServerRcode { .. }
            | DnsError::TruncatedTcpResponse
            | DnsError::Framing(_)
            | DnsError::Tls { .. }
            | DnsError::Http { .. }
            | DnsError::UnsupportedTransport
            | DnsError::AllServersFailed { .. } => Self::Permanent,
        }
    }

    #[cfg(any(test, not(target_arch = "wasm32")))]
    fn classify_boxed_source(cause: &(dyn std::error::Error + Send + Sync + 'static)) -> Self {
        cause
            .downcast_ref::<std::io::Error>()
            .map_or(Self::Permanent, |io| Self::Io(io.kind()))
    }

    pub(crate) fn is_retryable(self) -> bool {
        match self {
            Self::Timeout | Self::ServFail | Self::Transient => true,
            Self::Permanent => false,
            Self::Io(kind) => matches!(
                kind,
                ErrorKind::TimedOut
                    | ErrorKind::Interrupted
                    | ErrorKind::WouldBlock
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::NotConnected
                    | ErrorKind::NetworkDown
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
                    | ErrorKind::BrokenPipe
                    | ErrorKind::WriteZero
                    | ErrorKind::UnexpectedEof
            ),
        }
    }
}

#[cfg(test)]
mod tests;
