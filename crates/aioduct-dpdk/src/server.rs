use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use aioduct_dpdk_net::DpdkUdpSocket;

/// Server-side QUIC / HTTP/3 endpoint backed by a user-space [`DpdkUdpSocket`].
///
/// Allows symmetric dual-side DPDK HTTP/3 deployments where both the `aioduct`
/// client and the remote server Pod run over DPDK 24.11 LTS.
pub struct DpdkH3ServerEndpoint {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
}

impl DpdkH3ServerEndpoint {
    /// Create a [`quinn::Endpoint`] bound to `socket` using the current Quinn runtime.
    pub fn new(socket: DpdkUdpSocket, server_config: quinn::ServerConfig) -> io::Result<Self> {
        let local_addr = SocketAddr::V4(socket.bound_addr());
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            Arc::new(socket),
            quinn::default_runtime().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "no Quinn runtime for DPDK HTTP/3",
                )
            })?,
        )?;
        Ok(Self {
            endpoint,
            local_addr,
        })
    }

    /// Return the local DPDK IPv4 address and UDP port bound by this server endpoint.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Borrow the underlying [`quinn::Endpoint`] to accept incoming QUIC / HTTP/3 connections.
    #[must_use]
    pub fn endpoint(&self) -> &quinn::Endpoint {
        &self.endpoint
    }

    /// Consume the wrapper and return the underlying [`quinn::Endpoint`].
    #[must_use]
    pub fn into_inner(self) -> quinn::Endpoint {
        self.endpoint
    }
}
