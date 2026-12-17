use std::io;
use std::net::Ipv4Addr;

use aioduct::AioductError;
use thiserror::Error;

/// Structured errors returned by `aioduct-dpdk`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AioductDpdkError {
    /// Invalid configuration supplied by the caller.
    #[error("invalid DPDK configuration: {0}")]
    InvalidConfig(String),
    /// Requested local UDP or TCP port is already bound on this worker.
    #[error("local port {port} is already bound")]
    PortInUse {
        /// Conflicting local port.
        port: u16,
    },
    /// Ephemeral port range for this worker is exhausted.
    #[error("no ephemeral ports available in worker slice")]
    EphemeralPortsExhausted,
    /// Required static neighbor mapping is missing on a device that does not receive ARP.
    #[error("no static ARP neighbor configured for next hop {next_hop}")]
    NeighborUnreachable {
        /// Next-hop IPv4 address lacking a pinned MAC address.
        next_hop: Ipv4Addr,
    },
    /// Datagram payload exceeds the configured interface or path MTU.
    #[error("UDP payload of {payload_len} bytes exceeds max payload {max_payload_len} bytes")]
    DatagramTooLarge {
        /// Actual UDP payload size.
        payload_len: usize,
        /// Maximum UDP payload supported by the interface or path MTU.
        max_payload_len: usize,
    },
    /// Packet parsing failed due to truncation or invalid header fields.
    #[error("malformed packet: {0}")]
    MalformedPacket(String),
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
    /// Underlying `aioduct` HTTP engine construction or request setup failed.
    #[error("HTTP engine error: {0}")]
    HttpEngine(#[from] AioductError),
}

impl From<aioduct_dpdk_net::AioductDpdkNetError> for AioductDpdkError {
    fn from(err: aioduct_dpdk_net::AioductDpdkNetError) -> Self {
        use aioduct_dpdk_net::AioductDpdkNetError;

        match err {
            AioductDpdkNetError::InvalidConfig(msg) => Self::InvalidConfig(msg.to_owned()),
            AioductDpdkNetError::PortInUse { port } => Self::PortInUse { port },
            AioductDpdkNetError::EphemeralPortsExhausted => Self::EphemeralPortsExhausted,
            AioductDpdkNetError::NeighborUnreachable { next_hop } => {
                Self::NeighborUnreachable { next_hop }
            }
            AioductDpdkNetError::DatagramTooLarge {
                payload_len,
                max_payload_len,
            } => Self::DatagramTooLarge {
                payload_len,
                max_payload_len,
            },
            AioductDpdkNetError::MalformedPacket(msg) => Self::MalformedPacket(msg.to_owned()),
            other => Self::Io(io::Error::other(other)),
        }
    }
}

impl AioductDpdkError {
    /// Convert this error into a standard [`io::Error`], preserving semantic [`io::ErrorKind`]
    /// values so callers (such as endpoint failover and Happy Eyeballs racing) can distinguish
    /// unreachable next hops, port conflicts, exhausted ephemeral ports, invalid inputs, and
    /// stopped workers.
    #[must_use]
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::Io(err) => err,
            Self::WorkerStopped => io::Error::new(io::ErrorKind::BrokenPipe, self),
            Self::InvalidConfig(_) | Self::DatagramTooLarge { .. } => {
                io::Error::new(io::ErrorKind::InvalidInput, self)
            }
            Self::NeighborUnreachable { .. } => {
                io::Error::new(io::ErrorKind::HostUnreachable, self)
            }
            Self::PortInUse { .. } => io::Error::new(io::ErrorKind::AddrInUse, self),
            Self::EphemeralPortsExhausted => io::Error::new(io::ErrorKind::AddrNotAvailable, self),
            Self::MalformedPacket(_) => io::Error::new(io::ErrorKind::InvalidData, self),
            Self::Ffi { .. } | Self::AlreadyInitialized | Self::HttpEngine(_) => {
                io::Error::other(self)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::Ipv4Addr;

    use aioduct_dpdk_net::AioductDpdkNetError;

    use super::AioductDpdkError;

    #[test]
    fn net_error_flattens_into_aioduct_dpdk_error_and_preserves_io_error_kinds() {
        assert_eq!(
            AioductDpdkError::Io(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
                .into_io_error()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            AioductDpdkError::WorkerStopped.into_io_error().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            AioductDpdkError::InvalidConfig("bad".to_owned())
                .into_io_error()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let from_invalid_cfg = AioductDpdkError::from(AioductDpdkNetError::InvalidConfig("bad"));
        assert!(matches!(
            from_invalid_cfg,
            AioductDpdkError::InvalidConfig(ref msg) if msg == "bad"
        ));
        assert_eq!(
            from_invalid_cfg.into_io_error().kind(),
            io::ErrorKind::InvalidInput
        );

        let from_too_large = AioductDpdkError::from(AioductDpdkNetError::DatagramTooLarge {
            payload_len: 2000,
            max_payload_len: 1472,
        });
        assert!(matches!(
            from_too_large,
            AioductDpdkError::DatagramTooLarge {
                payload_len: 2000,
                max_payload_len: 1472,
            }
        ));
        assert_eq!(
            from_too_large.into_io_error().kind(),
            io::ErrorKind::InvalidInput
        );

        let from_unreachable = AioductDpdkError::from(AioductDpdkNetError::NeighborUnreachable {
            next_hop: Ipv4Addr::new(10, 0, 0, 9),
        });
        assert!(matches!(
            from_unreachable,
            AioductDpdkError::NeighborUnreachable { next_hop }
                if next_hop == Ipv4Addr::new(10, 0, 0, 9)
        ));
        assert_eq!(
            from_unreachable.into_io_error().kind(),
            io::ErrorKind::HostUnreachable
        );

        let from_port_in_use =
            AioductDpdkError::from(AioductDpdkNetError::PortInUse { port: 8080 });
        assert!(matches!(
            from_port_in_use,
            AioductDpdkError::PortInUse { port: 8080 }
        ));
        assert_eq!(
            from_port_in_use.into_io_error().kind(),
            io::ErrorKind::AddrInUse
        );

        let from_exhausted = AioductDpdkError::from(AioductDpdkNetError::EphemeralPortsExhausted);
        assert!(matches!(
            from_exhausted,
            AioductDpdkError::EphemeralPortsExhausted
        ));
        assert_eq!(
            from_exhausted.into_io_error().kind(),
            io::ErrorKind::AddrNotAvailable
        );

        let from_malformed =
            AioductDpdkError::from(AioductDpdkNetError::MalformedPacket("truncated"));
        assert!(matches!(
            from_malformed,
            AioductDpdkError::MalformedPacket(ref msg) if msg == "truncated"
        ));
        assert_eq!(
            from_malformed.into_io_error().kind(),
            io::ErrorKind::InvalidData
        );

        assert_eq!(
            AioductDpdkError::Ffi {
                op: "rte_flow_create",
                code: -28,
            }
            .into_io_error()
            .kind(),
            io::ErrorKind::Other
        );
        assert_eq!(
            AioductDpdkError::AlreadyInitialized.into_io_error().kind(),
            io::ErrorKind::Other
        );
    }
}
