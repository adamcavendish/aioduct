//! Pure-Rust UDP datagram socket abstractions for HTTP/3 and QUIC transports.
//!
//! Available on all native (non-`wasm32`) targets with no third-party QUIC
//! runtime dependency so custom datagram transports (such as user-space DPDK
//! stacks or in-memory simulators) can implement `aioduct`-owned interfaces
//! directly without enabling `http3` or a specific async runtime.

#![forbid(unsafe_code)]

use std::fmt::Debug;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

/// Explicit Congestion Notification (ECN) codepoint carried in IP packet headers
/// (RFC 3168).
#[repr(u8)]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum EcnCodepoint {
    /// The ECT(0) codepoint, indicating an ECN-capable transport.
    Ect0 = 0b10,
    /// The ECT(1) codepoint, indicating an ECN-capable transport.
    Ect1 = 0b01,
    /// The CE codepoint, signalling that congestion was experienced.
    Ce = 0b11,
}

impl EcnCodepoint {
    /// Decode the low two ECN bits from an IP traffic-class / TOS octet.
    ///
    /// Returns `None` for `0b00` (`Not-ECT`).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits & 0b11 {
            0b10 => Some(Self::Ect0),
            0b01 => Some(Self::Ect1),
            0b11 => Some(Self::Ce),
            _ => None,
        }
    }

    /// Returns `true` if this codepoint is `ECT(0)` or `ECT(1)`.
    #[must_use]
    pub const fn is_ect(self) -> bool {
        matches!(self, Self::Ect0 | Self::Ect1)
    }

    /// Returns `true` if this codepoint is `CE` (Congestion Experienced).
    #[must_use]
    pub const fn is_ce(self) -> bool {
        matches!(self, Self::Ce)
    }
}

/// Outgoing UDP datagram (or GSO-segmented batch) passed to [`H3UdpSender::poll_send`].
#[derive(Debug, Clone)]
pub struct UdpTransmit<'a> {
    /// Remote peer socket address.
    pub destination: SocketAddr,
    /// Optional ECN codepoint to stamp on the IP header.
    pub ecn: Option<EcnCodepoint>,
    /// Payload bytes of one datagram or multiple contiguous GSO segments.
    pub contents: &'a [u8],
    /// Segment size when `contents` carries multiple GSO datagrams, or `None`
    /// for a single datagram.
    pub segment_size: Option<usize>,
    /// Optional local source IP address to use when sending from a wildcard socket.
    pub src_ip: Option<IpAddr>,
}

/// Metadata describing one buffer populated by [`H3UdpSocket::poll_recv`].
///
/// When Generic Receive Offload (GRO) is active, `len` may exceed `stride`,
/// indicating multiple back-to-back datagrams of size `stride` (with the final
/// datagram possibly shorter).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct UdpRecvMeta {
    /// Remote sender socket address.
    pub addr: SocketAddr,
    /// Total number of valid bytes written into the corresponding receive buffer.
    pub len: usize,
    /// Byte stride of each individual datagram in the buffer when GRO coalesced
    /// multiple packets; equal to `len` (or `>= len`) for a single datagram.
    pub stride: usize,
    /// Optional ECN codepoint extracted from the received IP header.
    pub ecn: Option<EcnCodepoint>,
    /// Local destination IP address from packet info, if reported by the transport.
    pub dst_ip: Option<IpAddr>,
}

impl Default for UdpRecvMeta {
    fn default() -> Self {
        Self {
            addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
            len: 0,
            stride: 0,
            ecn: None,
            dst_ip: None,
        }
    }
}

/// Per-connection asynchronous UDP transmit handle created by
/// [`H3UdpSocket::create_sender`].
///
/// Combining transmit and write-readiness registration in a single
/// per-connection handle allows multiple QUIC connections sharing one
/// [`H3UdpSocket`] (and dual-path sockets such as DPDK + kernel fallback) to
/// track backpressure independently without thread-local state or waker
/// overwrites.
pub trait H3UdpSender: Send + Debug + 'static {
    /// Attempt to send `transmit`, registering `cx.waker()` and returning
    /// `Poll::Pending` when the underlying transmit queue is temporarily full.
    ///
    /// Implementations should treat MTU-exceeded (`EMSGSIZE`) rejections as
    /// silent packet loss (returning `Poll::Ready(Ok(()))`) so QUIC path MTU
    /// discovery and black-hole recovery can shrink packet sizes cleanly
    /// (RFC 9000 §14.3).
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &UdpTransmit<'_>,
    ) -> Poll<io::Result<()>>;
}

/// Abstract non-blocking UDP socket backing aioduct's HTTP/3 (QUIC) endpoints.
///
/// Available on all native (non-`wasm32`) targets. Implement this trait to plug
/// in user-space networking (for example DPDK), hybrid kernel/user-space
/// routing, or deterministic simulated datagram links.
pub trait H3UdpSocket: Send + Sync + Debug + 'static {
    /// Create a per-connection asynchronous transmit handle for this socket.
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>>;

    /// Poll for one or more incoming UDP datagrams, writing payloads into `bufs`
    /// and corresponding packet metadata into `meta`.
    ///
    /// Returns the number of populated `(bufs[i], meta[i])` entries:
    /// - Return `Poll::Pending` (after registering `cx.waker()`) when no
    ///   datagram is currently available, rather than `Poll::Ready(Err(WouldBlock))`.
    /// - Returning `Poll::Ready(Ok(0))` causes the endpoint driver to yield and
    ///   re-poll cooperatively.
    /// - `ErrorKind::Interrupted` and unconnected `ErrorKind::ConnectionReset`
    ///   (for example Windows `WSAECONNRESET`) are ignored as transient; other
    ///   `io::Error`s terminate the owning endpoint driver.
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [UdpRecvMeta],
    ) -> Poll<io::Result<usize>>;

    /// Return the local socket address bound to this UDP socket.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Maximum number of GSO datagram segments accepted in a single send call.
    fn max_transmit_segments(&self) -> usize {
        1
    }

    /// Maximum number of GRO datagram segments that may be coalesced into one receive buffer.
    fn max_receive_segments(&self) -> usize {
        1
    }

    /// Returns `true` if IP-layer fragmentation cannot be disabled on this socket.
    ///
    /// When `false` (Don't Fragment enforced), QUIC enables DPLPMTUD path MTU discovery.
    fn may_fragment(&self) -> bool {
        true
    }
}

/// Factory for creating custom QUIC UDP sockets used by HTTP/3 endpoints.
///
/// Pass an implementation to `HttpEngineBuilder::h3_udp_socket_factory` to run
/// HTTP/3 over an alternative datagram transport such as a user-space DPDK UDP
/// stack or an in-memory simulated network.
pub trait H3UdpSocketFactory: Send + Sync + 'static {
    /// Bind a shared UDP socket for the requested local socket address.
    ///
    /// `local.port()` is `0` for an OS/stack-assigned ephemeral port or a fixed
    /// port configured via `HttpEngineBuilder::http3_local_port`. When
    /// `HttpEngineBuilder::local_address` is unset, aioduct calls this once for
    /// IPv4 (`0.0.0.0:<port>`) and once for IPv6 (`[::]:<port>`). Returning an
    /// [`io::Error`] with kind [`io::ErrorKind::AddrNotAvailable`] or
    /// [`io::ErrorKind::Unsupported`] indicates that the address family is
    /// unavailable on this transport.
    fn bind_shared(&self, local: SocketAddr) -> io::Result<Arc<dyn H3UdpSocket>>;

    /// Bind an exclusively owned UDP socket for a single outbound dial candidate.
    ///
    /// Used when the client enforces a finite per-key connection limit.
    /// Returning a `Box<dyn H3UdpSocket>` statically guarantees unique
    /// ownership so aioduct can verify deterministic I/O disposal before
    /// returning pool capacity. The call runs on a blocking worker;
    /// cancellation waits for the worker to release any unclaimed socket before
    /// returning capacity.
    fn bind_exclusive(&self, local: IpAddr, remote: SocketAddr)
    -> io::Result<Box<dyn H3UdpSocket>>;
}

impl<F: H3UdpSocketFactory + ?Sized> H3UdpSocketFactory for Arc<F> {
    fn bind_shared(&self, local: SocketAddr) -> io::Result<Arc<dyn H3UdpSocket>> {
        (**self).bind_shared(local)
    }

    fn bind_exclusive(
        &self,
        local: IpAddr,
        remote: SocketAddr,
    ) -> io::Result<Box<dyn H3UdpSocket>> {
        (**self).bind_exclusive(local, remote)
    }
}
