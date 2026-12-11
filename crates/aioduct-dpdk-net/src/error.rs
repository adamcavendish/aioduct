use thiserror::Error;

/// Errors returned by the pure-Rust user-space network stack.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NetError {
    /// Invalid network or socket configuration.
    #[error("invalid network configuration: {0}")]
    InvalidConfig(&'static str),
    /// Requested UDP port is already bound on this worker.
    #[error("UDP port {port} is already bound")]
    PortInUse {
        /// Conflicting local UDP port.
        port: u16,
    },
    /// Ephemeral UDP port range for this worker is exhausted.
    #[error("no ephemeral UDP ports available in worker slice")]
    EphemeralPortsExhausted,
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
