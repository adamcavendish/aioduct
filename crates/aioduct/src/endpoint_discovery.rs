#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod membership;
pub(crate) mod types;

use std::io::ErrorKind;

#[cfg(all(feature = "hickory-dns", not(target_arch = "wasm32")))]
use hickory_resolver::{
    net::{DnsError, NetError},
    proto::op::ResponseCode,
};

#[cfg(any(test, not(target_arch = "wasm32")))]
use crate::AioductError;
use crate::EndpointDiscoveryErrorKind;
#[cfg(any(test, not(target_arch = "wasm32")))]
use crate::dns::machine::exchange::{ExchangeError, ExchangeTransportError, ServerFailureKind};
#[cfg(any(test, not(target_arch = "wasm32")))]
use crate::dns::wire::Rcode;

impl EndpointDiscoveryErrorKind {
    #[cfg(any(test, not(target_arch = "wasm32")))]
    pub(crate) fn classify(source: &AioductError) -> Self {
        match source.inner().unwrap_or(source) {
            AioductError::Io(io) => Self::Io(io.kind()),
            AioductError::Other(cause) => {
                if let Some(error) = cause.downcast_ref::<ExchangeError>() {
                    return match error {
                        ExchangeError::TimedOut => Self::Timeout,
                        ExchangeError::AllServersFailed { last_failure, .. } => {
                            match last_failure {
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
                            }
                        }
                        ExchangeError::NoNameServers | ExchangeError::Encode(_) => Self::Permanent,
                    };
                }
                #[cfg(all(feature = "hickory-dns", not(target_arch = "wasm32")))]
                if let Some(error) = cause.downcast_ref::<NetError>() {
                    return match error {
                        NetError::Timeout => Self::Timeout,
                        NetError::Io(io) => Self::Io(io.kind()),
                        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)) => {
                            Self::ServFail
                        }
                        NetError::Busy => Self::Transient,
                        _ if error.is_connection_closed() => Self::Transient,
                        _ => Self::Permanent,
                    };
                }
                cause
                    .downcast_ref::<std::io::Error>()
                    .map_or(Self::Permanent, |io| Self::Io(io.kind()))
            }
            AioductError::EndpointDiscovery { kind, .. } => *kind,
            error if error.is_timeout() => Self::Timeout,
            _ => Self::Permanent,
        }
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
