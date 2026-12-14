#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod membership;

use std::io::ErrorKind;

#[cfg(all(feature = "hickory-dns", not(target_arch = "wasm32")))]
use hickory_resolver::{
    net::{DnsError, NetError},
    proto::op::ResponseCode,
};

use crate::AioductError;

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
