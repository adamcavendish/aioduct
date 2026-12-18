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
use crate::dns::machine::exchange::{ExchangeError, ExchangeTransportError, ServerFailureKind};
#[cfg(any(
    all(feature = "dns", not(target_arch = "wasm32")),
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
use crate::dns::wire::Rcode;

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
            AioductError::Other(cause) => Self::classify_boxed_source(cause.as_ref()),
            AioductError::EndpointDiscovery { kind, .. } => *kind,
            AioductError::DnsEntropy(_) => Self::Permanent,
            error if error.is_timeout() => Self::Timeout,
            _ => Self::Permanent,
        }
    }

    #[cfg(any(test, not(target_arch = "wasm32")))]
    fn classify_boxed_source(cause: &(dyn std::error::Error + Send + Sync + 'static)) -> Self {
        #[cfg(any(
            all(feature = "dns", not(target_arch = "wasm32")),
            feature = "__fuzz",
            all(test, not(target_arch = "wasm32"))
        ))]
        if let Some(error) = cause.downcast_ref::<ExchangeError>() {
            return match error {
                ExchangeError::TimedOut => Self::Timeout,
                ExchangeError::AllServersFailed { last_failure, .. } => match last_failure {
                    ServerFailureKind::TimedOut => Self::Timeout,
                    ServerFailureKind::ServerRcode(Rcode::ServFail) => Self::ServFail,
                    ServerFailureKind::Transport(
                        ExchangeTransportError::Connect { .. }
                        | ExchangeTransportError::Io { .. }
                        | ExchangeTransportError::UnexpectedEof
                        | ExchangeTransportError::Http {
                            status: Some(429 | 500..=599),
                            ..
                        },
                    ) => Self::Transient,
                    _ => Self::Permanent,
                },
                ExchangeError::NoNameServers
                | ExchangeError::Encode(_)
                | ExchangeError::Entropy(_) => Self::Permanent,
            };
        }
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
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
            ),
        }
    }
}

#[cfg(test)]
mod tests;
