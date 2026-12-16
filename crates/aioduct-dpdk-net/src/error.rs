use std::net::Ipv4Addr;

use thiserror::Error;

/// Errors returned by the pure-Rust user-space network stack.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AioductDpdkNetError {
    /// Invalid network or socket configuration.
    #[error("invalid network configuration: {0}")]
    InvalidConfig(&'static str),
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
    MalformedPacket(&'static str),
}
