use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use aioduct::{EcnCodepoint, H3UdpSender, H3UdpSocket, UdpRecvMeta, UdpTransmit};
use aioduct_dpdk_net::DpdkUdpSocket;
use aioduct_test_server::h3::quic::{
    EcnCodepoint as ServerEcn, Endpoint, EndpointConfig, ServerConfig, ServerUdpSender,
    ServerUdpSocket, TokioServerRuntime, UdpRecvMeta as ServerUdpRecvMeta,
    UdpTransmit as ServerUdpTransmit,
};

#[derive(Debug)]
struct DpdkServerUdpSender(Pin<Box<dyn H3UdpSender>>);

impl ServerUdpSender for DpdkServerUdpSender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &ServerUdpTransmit<'_>,
    ) -> Poll<io::Result<()>> {
        let tx = UdpTransmit {
            destination: transmit.destination,
            ecn: transmit.ecn.map(|code| match code {
                ServerEcn::Ect0 => EcnCodepoint::Ect0,
                ServerEcn::Ect1 => EcnCodepoint::Ect1,
                ServerEcn::Ce => EcnCodepoint::Ce,
            }),
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        self.0.as_mut().poll_send(cx, &tx)
    }
}

/// Bridges a [`DpdkUdpSocket`] to `aioduct_test_server::h3::quic::ServerUdpSocket`
/// via its existing [`H3UdpSocket`] implementation.
#[derive(Debug)]
struct DpdkServerUdpSocket(Arc<DpdkUdpSocket>);

impl ServerUdpSocket for DpdkServerUdpSocket {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn ServerUdpSender>> {
        Box::pin(DpdkServerUdpSender(H3UdpSocket::create_sender(Arc::clone(
            &self.0,
        ))))
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [ServerUdpRecvMeta],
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
            *dst = ServerUdpRecvMeta {
                addr: src.addr,
                len: src.len,
                stride: src.stride,
                ecn: src.ecn.map(|code| match code {
                    EcnCodepoint::Ect0 => ServerEcn::Ect0,
                    EcnCodepoint::Ect1 => ServerEcn::Ect1,
                    EcnCodepoint::Ce => ServerEcn::Ce,
                }),
                dst_ip: src.dst_ip,
            };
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
    endpoint: Endpoint,
    local_addr: SocketAddr,
}

impl DpdkH3ServerEndpoint {
    /// Create a `quinn-proto` server [`Endpoint`] bound to `socket` on the active Tokio runtime.
    pub fn new(socket: DpdkUdpSocket, server_config: ServerConfig) -> io::Result<Self> {
        let local_addr = SocketAddr::V4(socket.bound_addr());
        let endpoint = Endpoint::new_with_socket(
            EndpointConfig::default(),
            Some(server_config),
            Arc::new(DpdkServerUdpSocket(Arc::new(socket))),
            Arc::new(TokioServerRuntime),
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

    /// Borrow the underlying [`Endpoint`] to accept incoming QUIC / HTTP/3 connections.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Consume the wrapper and return the underlying [`Endpoint`].
    #[must_use]
    pub fn into_inner(self) -> Endpoint {
        self.endpoint
    }
}
