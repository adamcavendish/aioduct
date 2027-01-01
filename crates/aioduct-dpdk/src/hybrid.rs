use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use aioduct::{
    H3UdpSender, H3UdpSocket, H3UdpSocketFactory, UdpRecvMeta as RecvMeta, UdpTransmit as Transmit,
    runtime::TokioRuntime, wrap_h3_udp_socket,
};
use aioduct_dpdk_net::DpdkUdpSocket;
use socket2::{Domain, Protocol, Socket, Type};

use crate::config::Ipv4Cidr;
use crate::worker::WorkerHandle;

pub(crate) fn matches_dpdk_target(dest: SocketAddr, cidrs: &[Ipv4Cidr]) -> bool {
    let ip4 = match dest {
        SocketAddr::V4(v4) => *v4.ip(),
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => v4,
            None => return false,
        },
    };
    cidrs.iter().any(|cidr| cidr.contains(ip4))
}

fn bind_kernel_udp(addr: SocketAddr) -> io::Result<Box<dyn H3UdpSocket>> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    let std_socket: UdpSocket = socket.into();
    wrap_h3_udp_socket::<TokioRuntime>(std_socket)
}

fn resolve_kernel_bind_ip(local: IpAddr, kernel_local_v4: Option<Ipv4Addr>) -> IpAddr {
    match (local, kernel_local_v4) {
        (IpAddr::V4(ip), Some(k)) if ip.is_unspecified() => IpAddr::V4(k),
        (ip, _) => ip,
    }
}

/// Dual-path QUIC UDP socket routing matching CIDRs over DPDK and all other destinations
/// transparently over a standard OS kernel UDP socket.
pub struct HybridUdpSocket {
    dpdk: Arc<DpdkUdpSocket>,
    kernel: Arc<dyn H3UdpSocket>,
    dpdk_cidrs: Arc<[Ipv4Cidr]>,
    dpdk_rx_streak: AtomicUsize,
    dpdk_tx_count: AtomicUsize,
    kernel_tx_count: AtomicUsize,
}

impl fmt::Debug for HybridUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridUdpSocket")
            .field("dpdk", &self.dpdk)
            .field("kernel", &self.kernel)
            .field("dpdk_cidrs", &self.dpdk_cidrs)
            .finish()
    }
}

impl HybridUdpSocket {
    /// Construct a dual-path UDP socket pairing `dpdk` with `kernel` fallback.
    #[must_use]
    pub fn new(
        dpdk: Arc<DpdkUdpSocket>,
        kernel: Arc<dyn H3UdpSocket>,
        dpdk_cidrs: impl Into<Arc<[Ipv4Cidr]>>,
    ) -> Self {
        Self {
            dpdk,
            kernel,
            dpdk_cidrs: dpdk_cidrs.into(),
            dpdk_rx_streak: AtomicUsize::new(0),
            dpdk_tx_count: AtomicUsize::new(0),
            kernel_tx_count: AtomicUsize::new(0),
        }
    }

    /// Return the count of `poll_send` calls routed onto the DPDK socket.
    #[must_use]
    pub fn dpdk_tx_count(&self) -> usize {
        self.dpdk_tx_count.load(Ordering::Relaxed)
    }

    /// Return the count of `poll_send` calls routed onto the kernel fallback socket.
    #[must_use]
    pub fn kernel_tx_count(&self) -> usize {
        self.kernel_tx_count.load(Ordering::Relaxed)
    }
}

struct HybridUdpSender {
    socket: Arc<HybridUdpSocket>,
    dpdk: Pin<Box<dyn H3UdpSender>>,
    kernel: Pin<Box<dyn H3UdpSender>>,
}

impl fmt::Debug for HybridUdpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridUdpSender").finish()
    }
}

impl H3UdpSender for HybridUdpSender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        if matches_dpdk_target(transmit.destination, &self.socket.dpdk_cidrs) {
            self.socket.dpdk_tx_count.fetch_add(1, Ordering::Relaxed);
            self.dpdk.as_mut().poll_send(cx, transmit)
        } else {
            self.socket.kernel_tx_count.fetch_add(1, Ordering::Relaxed);
            self.kernel.as_mut().poll_send(cx, transmit)
        }
    }
}

impl H3UdpSocket for HybridUdpSocket {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>> {
        let dpdk = Arc::clone(&self.dpdk).create_sender();
        let kernel = Arc::clone(&self.kernel).create_sender();
        Box::pin(HybridUdpSender {
            socket: self,
            dpdk,
            kernel,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Favor the user-space DPDK ring to avoid kernel `recvmmsg` syscalls on every
        // DPDK burst, while periodically polling kernel first every 64 bursts to prevent
        // starvation under sustained DPDK traffic.
        let streak = self.dpdk_rx_streak.load(Ordering::Relaxed);
        let poll_kernel_first = streak >= 64;
        if poll_kernel_first {
            self.dpdk_rx_streak.store(0, Ordering::Relaxed);
            let kernel_yielded = match self.kernel.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) if n > 0 => return Poll::Ready(Ok(n)),
                Poll::Ready(Ok(_)) => true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => false,
            };
            return match self.dpdk.poll_recv(cx, bufs, meta) {
                Poll::Pending if kernel_yielded => Poll::Ready(Ok(0)),
                other => other,
            };
        }

        let dpdk_yielded = match self.dpdk.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) if n > 0 => {
                self.dpdk_rx_streak.fetch_add(1, Ordering::Relaxed);
                return Poll::Ready(Ok(n));
            }
            Poll::Ready(Ok(_)) => true,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => false,
        };
        self.dpdk_rx_streak.store(0, Ordering::Relaxed);
        match self.kernel.poll_recv(cx, bufs, meta) {
            Poll::Pending if dpdk_yielded => Poll::Ready(Ok(0)),
            other => other,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.dpdk.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.dpdk
            .max_transmit_segments()
            .min(self.kernel.max_transmit_segments())
            .max(1)
    }

    fn max_receive_segments(&self) -> usize {
        self.dpdk
            .max_receive_segments()
            .max(self.kernel.max_receive_segments())
            .max(1)
    }

    fn may_fragment(&self) -> bool {
        self.dpdk.may_fragment() || self.kernel.may_fragment()
    }
}

/// [`aioduct::H3UdpSocketFactory`] combining a DPDK worker with automatic OS kernel fallback.
///
/// Kernel fallback sockets are wrapped with `aioduct::wrap_h3_udp_socket::<TokioRuntime>`,
/// so this factory is intended for `TokioClient` / active Tokio runtime contexts and returns
/// [`io::ErrorKind::Unsupported`] if kernel fallback is invoked outside Tokio.
///
/// - In shared mode (`bind_shared`), IPv4 binds a [`HybridUdpSocket`] (routing matching
///   `dpdk_cidrs` over DPDK and all other destinations over the OS kernel) while IPv6
///   falls back directly to a kernel IPv6 UDP socket.
/// - In exclusive finite-cap mode (`bind_exclusive`), each dial candidate inspects
///   `remote` and returns either a uniquely owned `Box<DpdkUdpSocket>` or a uniquely
///   owned kernel `Box<dyn H3UdpSocket>`.
pub struct HybridH3SocketFactory {
    worker: WorkerHandle,
    dpdk_cidrs: Arc<[Ipv4Cidr]>,
    kernel_local_v4: Option<Ipv4Addr>,
    dpdk_shared_binds: AtomicUsize,
    dpdk_exclusive_binds: AtomicUsize,
    kernel_exclusive_binds: AtomicUsize,
}

impl HybridH3SocketFactory {
    /// Create a hybrid H3 UDP socket factory targeting `worker` for `dpdk_cidrs`.
    #[must_use]
    pub fn new(worker: WorkerHandle, dpdk_cidrs: Vec<Ipv4Cidr>) -> Self {
        Self {
            worker,
            dpdk_cidrs: Arc::from(dpdk_cidrs),
            kernel_local_v4: None,
            dpdk_shared_binds: AtomicUsize::new(0),
            dpdk_exclusive_binds: AtomicUsize::new(0),
            kernel_exclusive_binds: AtomicUsize::new(0),
        }
    }

    fn check_local(&self, local: IpAddr) -> io::Result<()> {
        if !local.is_unspecified() && local.to_canonical() != IpAddr::V4(self.worker.local_ip()) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "requested local address differs from the DPDK worker address",
            ));
        }
        Ok(())
    }

    /// Pin the local IPv4 address used by kernel fallback sockets (default: `0.0.0.0`).
    #[must_use = "builder methods consume and return Self; ignoring the return value discards the configured local IPv4 address"]
    pub fn with_kernel_local_v4(mut self, local: Ipv4Addr) -> Self {
        self.kernel_local_v4 = Some(local);
        self
    }

    /// Number of shared IPv4 hybrid sockets created.
    #[must_use]
    pub fn dpdk_shared_binds(&self) -> usize {
        self.dpdk_shared_binds.load(Ordering::Relaxed)
    }

    /// Number of exclusive DPDK sockets created for matching destinations.
    #[must_use]
    pub fn dpdk_exclusive_binds(&self) -> usize {
        self.dpdk_exclusive_binds.load(Ordering::Relaxed)
    }

    /// Number of exclusive kernel fallback sockets created for non-DPDK destinations.
    #[must_use]
    pub fn kernel_exclusive_binds(&self) -> usize {
        self.kernel_exclusive_binds.load(Ordering::Relaxed)
    }
}

impl H3UdpSocketFactory for HybridH3SocketFactory {
    fn bind_shared(&self, local: SocketAddr) -> io::Result<Arc<dyn H3UdpSocket>> {
        if local.is_ipv6() {
            return bind_kernel_udp(local).map(Arc::from);
        }
        self.check_local(local.ip())?;
        let port = local.port();
        let dpdk = Arc::new(self.worker.bind_udp((port != 0).then_some(port))?);
        let kernel_ip = resolve_kernel_bind_ip(local.ip(), self.kernel_local_v4);
        let kernel: Arc<dyn H3UdpSocket> =
            Arc::from(bind_kernel_udp(SocketAddr::new(kernel_ip, port))?);
        self.dpdk_shared_binds.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(HybridUdpSocket::new(
            dpdk,
            kernel,
            Arc::clone(&self.dpdk_cidrs),
        )))
    }

    fn bind_exclusive(
        &self,
        local: IpAddr,
        remote: SocketAddr,
    ) -> io::Result<Box<dyn H3UdpSocket>> {
        if matches_dpdk_target(remote, &self.dpdk_cidrs) {
            self.check_local(local)?;
            let dpdk = self.worker.bind_udp_exclusive()?;
            self.dpdk_exclusive_binds.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(dpdk))
        } else {
            let bind_ip = resolve_kernel_bind_ip(local, self.kernel_local_v4);
            let kernel = bind_kernel_udp(SocketAddr::new(bind_ip, 0))?;
            self.kernel_exclusive_binds.fetch_add(1, Ordering::Relaxed);
            Ok(kernel)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;
    use std::sync::atomic::AtomicBool;
    use std::task::Waker;

    use aioduct_dpdk_net::{UdpPortTable, UdpPortTableConfig};
    use atomic_waker::AtomicWaker;

    use super::*;

    #[derive(Debug)]
    struct MockKernelSocket {
        writable: Arc<AtomicBool>,
        max_tx_segs: usize,
        may_frag: bool,
    }

    #[derive(Debug)]
    struct MockSender(Arc<AtomicBool>);

    impl H3UdpSender for MockSender {
        fn poll_send(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _transmit: &Transmit<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0.load(Ordering::Acquire) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    impl H3UdpSocket for MockKernelSocket {
        fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>> {
            Box::pin(MockSender(Arc::clone(&self.writable)))
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _bufs: &mut [IoSliceMut<'_>],
            _meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9999)))
        }

        fn max_transmit_segments(&self) -> usize {
            self.max_tx_segs
        }

        fn may_fragment(&self) -> bool {
            self.may_frag
        }
    }

    #[test]
    fn hybrid_sender_tracks_per_path_backpressure_without_cross_path_deadlock() {
        let waker = Arc::new(AtomicWaker::new());
        let mut cfg = UdpPortTableConfig::new(Ipv4Addr::new(10, 0, 0, 1), 1472);
        cfg.tx_ring_capacity = 4;
        cfg.max_transmit_segments = 1;
        let mut table = UdpPortTable::new(cfg, waker);
        let dpdk = Arc::new(table.bind(Some(40001)).unwrap());

        let kernel_writable = Arc::new(AtomicBool::new(true));
        let kernel: Arc<dyn H3UdpSocket> = Arc::new(MockKernelSocket {
            writable: Arc::clone(&kernel_writable),
            max_tx_segs: 8,
            may_frag: true,
        });

        let cidr: Ipv4Cidr = "10.0.0.0/24".parse().unwrap();
        let hybrid = Arc::new(HybridUdpSocket::new(dpdk, kernel, Arc::from([cidr])));
        assert_eq!(hybrid.max_transmit_segments(), 1);
        assert!(hybrid.may_fragment());

        let mut dpdk_sender = Arc::clone(&hybrid).create_sender();
        let mut cx = Context::from_waker(Waker::noop());

        // Fill the 4-slot DPDK TX ring until Pending while kernel stays writable.
        let dpdk_tx = Transmit {
            destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 443)),
            ecn: None,
            contents: b"pkt",
            segment_size: None,
            src_ip: None,
        };
        for _ in 0..4 {
            assert!(matches!(
                dpdk_sender.as_mut().poll_send(&mut cx, &dpdk_tx),
                Poll::Ready(Ok(()))
            ));
        }

        // Even though kernel is writable, DPDK sends MUST stay Pending (no busy-spin) until drained.
        assert!(matches!(
            dpdk_sender.as_mut().poll_send(&mut cx, &dpdk_tx),
            Poll::Pending
        ));

        // A second connection waits independently on the kernel socket.
        let mut kernel_sender = hybrid.clone().create_sender();
        kernel_writable.store(false, Ordering::Release);
        let kernel_tx = Transmit {
            destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 2), 443)),
            ecn: None,
            contents: b"kern",
            segment_size: None,
            src_ip: None,
        };
        assert!(matches!(
            kernel_sender.as_mut().poll_send(&mut cx, &kernel_tx),
            Poll::Pending
        ));

        kernel_writable.store(true, Ordering::Release);
        assert!(matches!(
            kernel_sender.as_mut().poll_send(&mut cx, &kernel_tx),
            Poll::Ready(Ok(()))
        ));

        // DPDK sender still blocks until the TX ring is drained.
        assert!(matches!(
            dpdk_sender.as_mut().poll_send(&mut cx, &dpdk_tx),
            Poll::Pending
        ));
        let mut drained = Vec::new();
        assert_eq!(table.drain_tx(&mut drained, 4), 4);
        assert!(matches!(
            dpdk_sender.as_mut().poll_send(&mut cx, &dpdk_tx),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn hybrid_udp_socket_accepts_vec_and_slice_cidrs() {
        let waker = Arc::new(AtomicWaker::new());
        let cfg = UdpPortTableConfig::new(Ipv4Addr::new(10, 0, 0, 1), 1472);
        let mut table = UdpPortTable::new(cfg, waker);
        let dpdk = Arc::new(table.bind(Some(40002)).unwrap());
        let kernel: Arc<dyn H3UdpSocket> = Arc::new(MockKernelSocket {
            writable: Arc::new(AtomicBool::new(true)),
            max_tx_segs: 8,
            may_frag: true,
        });
        let cidr: Ipv4Cidr = "10.0.0.0/24".parse().unwrap();

        let from_vec = HybridUdpSocket::new(Arc::clone(&dpdk), Arc::clone(&kernel), vec![cidr]);
        assert_eq!(from_vec.dpdk_cidrs.as_ref(), &[cidr]);

        let cidrs = [cidr];
        let from_slice = HybridUdpSocket::new(dpdk, kernel, cidrs.as_slice());
        assert_eq!(from_slice.dpdk_cidrs.as_ref(), &[cidr]);
    }
}
