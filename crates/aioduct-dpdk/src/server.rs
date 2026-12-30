use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use aioduct::{EcnCodepoint, H3UdpSocket, UdpRecvMeta, UdpTransmit};
use aioduct_dpdk_net::{DpdkUdpPoller, DpdkUdpSocket};
use quinn::{AsyncUdpSocket, UdpPoller};

#[derive(Debug)]
struct QuinnUdpPollerAdapter(DpdkUdpPoller);

impl UdpPoller for QuinnUdpPollerAdapter {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_writable(cx)
    }
}

/// Bridges a [`DpdkUdpSocket`] to [`quinn::AsyncUdpSocket`] for server-side
/// `quinn::Endpoint` deployments.
#[derive(Debug)]
struct QuinnUdpSocketAdapter(Arc<DpdkUdpSocket>);

impl AsyncUdpSocket for QuinnUdpSocketAdapter {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(QuinnUdpPollerAdapter(
            Arc::clone(&self.0).create_writable_poller(),
        ))
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let tx = UdpTransmit {
            destination: transmit.destination,
            ecn: transmit.ecn.map(|code| match code {
                quinn::udp::EcnCodepoint::Ect0 => EcnCodepoint::Ect0,
                quinn::udp::EcnCodepoint::Ect1 => EcnCodepoint::Ect1,
                quinn::udp::EcnCodepoint::Ce => EcnCodepoint::Ce,
            }),
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        self.0.try_send(&tx)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        const STACK_META: usize = 64;
        let mut stack_meta = [UdpRecvMeta::default(); STACK_META];
        let mut heap_meta = Vec::new();
        let local_meta: &mut [UdpRecvMeta] = if meta.len() <= STACK_META {
            &mut stack_meta[..meta.len()]
        } else {
            heap_meta.resize(meta.len(), UdpRecvMeta::default());
            heap_meta.as_mut_slice()
        };
        let count = ready!(self.0.poll_recv(cx, bufs, local_meta))?;
        for (dst, src) in meta.iter_mut().zip(local_meta.iter()).take(count) {
            dst.addr = src.addr;
            dst.len = src.len;
            dst.stride = src.stride;
            dst.ecn = src.ecn.map(|code| match code {
                EcnCodepoint::Ect0 => quinn::udp::EcnCodepoint::Ect0,
                EcnCodepoint::Ect1 => quinn::udp::EcnCodepoint::Ect1,
                EcnCodepoint::Ce => quinn::udp::EcnCodepoint::Ce,
            });
            dst.dst_ip = src.dst_ip;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}

/// Server-side QUIC / HTTP/3 endpoint backed by a user-space [`DpdkUdpSocket`].
///
/// Allows symmetric dual-side DPDK HTTP/3 deployments where both the `aioduct`
/// client and the remote server Pod run over DPDK.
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
            Arc::new(QuinnUdpSocketAdapter(Arc::new(socket))),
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
