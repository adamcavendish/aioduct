use std::io;

use thiserror::Error;

/// Structured errors returned by `aioduct-dpdk`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DpdkError {
    /// Invalid configuration supplied by the caller.
    #[error("invalid DPDK configuration: {0}")]
    InvalidConfig(String),
    /// Pure-Rust packet engine error.
    #[error("network engine error: {0}")]
    Net(#[from] aioduct_dpdk_net::NetError),
    /// Standard I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// DPDK C ABI call returned a negative errno code.
    #[error("DPDK `{op}` failed with code {code}")]
    Ffi {
        /// Name of the failing DPDK operation.
        op: &'static str,
        /// Negative errno or DPDK error code.
        code: i32,
    },
    /// DPDK EAL was already initialized in this process.
    #[error("DPDK EAL is already initialized in this process")]
    AlreadyInitialized,
    /// Worker thread shut down before fulfilling a control request.
    #[error("DPDK worker thread has stopped")]
    WorkerStopped,
}

impl DpdkError {
    /// Convert this error into a standard [`io::Error`], preserving semantic [`io::ErrorKind`]
    /// values so callers (such as endpoint failover and Happy Eyeballs racing) can distinguish
    /// unreachable next hops, port conflicts, exhausted ephemeral ports, invalid inputs, and
    /// stopped workers.
    #[must_use]
    pub fn into_io_error(self) -> io::Error {
        use aioduct_dpdk_net::NetError;

        match self {
            Self::Io(err) => err,
            Self::WorkerStopped => io::Error::new(io::ErrorKind::BrokenPipe, self),
            Self::InvalidConfig(_)
            | Self::Net(NetError::InvalidConfig(_) | NetError::DatagramTooLarge { .. }) => {
                io::Error::new(io::ErrorKind::InvalidInput, self)
            }
            Self::Net(NetError::NeighborUnreachable { .. }) => {
                io::Error::new(io::ErrorKind::HostUnreachable, self)
            }
            Self::Net(NetError::PortInUse { .. }) => io::Error::new(io::ErrorKind::AddrInUse, self),
            Self::Net(NetError::EphemeralPortsExhausted) => {
                io::Error::new(io::ErrorKind::AddrNotAvailable, self)
            }
            Self::Net(NetError::MalformedPacket(_)) => {
                io::Error::new(io::ErrorKind::InvalidData, self)
            }
            Self::Ffi { .. } | Self::AlreadyInitialized | Self::Net(_) => io::Error::other(self),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::Ipv4Addr;

    use aioduct_dpdk_net::NetError;

    use super::DpdkError;

    #[test]
    fn into_io_error_preserves_semantic_error_kinds() {
        assert_eq!(
            DpdkError::Io(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
                .into_io_error()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            DpdkError::WorkerStopped.into_io_error().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            DpdkError::InvalidConfig("bad".to_owned())
                .into_io_error()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            DpdkError::Net(NetError::InvalidConfig("bad"))
                .into_io_error()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            DpdkError::Net(NetError::DatagramTooLarge {
                payload_len: 2000,
                max_payload_len: 1472,
            })
            .into_io_error()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            DpdkError::Net(NetError::NeighborUnreachable {
                next_hop: Ipv4Addr::new(10, 0, 0, 9),
            })
            .into_io_error()
            .kind(),
            io::ErrorKind::HostUnreachable
        );
        assert_eq!(
            DpdkError::Net(NetError::PortInUse { port: 8080 })
                .into_io_error()
                .kind(),
            io::ErrorKind::AddrInUse
        );
        assert_eq!(
            DpdkError::Net(NetError::EphemeralPortsExhausted)
                .into_io_error()
                .kind(),
            io::ErrorKind::AddrNotAvailable
        );
        assert_eq!(
            DpdkError::Net(NetError::MalformedPacket("truncated"))
                .into_io_error()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            DpdkError::Ffi {
                op: "rte_flow_create",
                code: -28,
            }
            .into_io_error()
            .kind(),
            io::ErrorKind::Other
        );
        assert_eq!(
            DpdkError::AlreadyInitialized.into_io_error().kind(),
            io::ErrorKind::Other
        );
    }
}
