use std::cell::Cell;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use aioduct::H3UdpSocketFactory;
use aioduct_dpdk_net::DpdkUdpSocket;
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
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

fn bind_kernel_udp(ip: IpAddr) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let addr = SocketAddr::new(ip, 0);
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    let std_socket: UdpSocket = socket.into();
    quinn::default_runtime()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "no Quinn runtime for kernel UDP",
            )
        })?
        .wrap_udp_socket(std_socket)
}

fn resolve_kernel_bind_ip(local: IpAddr, kernel_local_v4: Option<Ipv4Addr>) -> IpAddr {
    match (local, kernel_local_v4) {
        (IpAddr::V4(ip), Some(k)) if ip.is_unspecified() => IpAddr::V4(k),
        (ip, _) => ip,
    }
}

#[derive(Clone, Copy)]
enum Path {
    Dpdk,
    Kernel,
}

// Quinn's drive_transmit pairs a ready poll with a synchronous try_send
// on the same thread. Only this handoff is thread-local. A failed attempt
// records its path on the actual poller, even if the next poll migrates to
// another executor thread or another connection sends before the retry.
struct Attempt {
    socket: usize,
    blocked: Mutex<Option<Path>>,
}

thread_local! {
    static ATTEMPT: Cell<Weak<Attempt>> = const { Cell::new(Weak::new()) };
}

/// Dual-path QUIC UDP socket routing matching CIDRs over DPDK and all other destinations
/// transparently over a standard OS kernel UDP socket.
pub struct HybridUdpSocket {
    dpdk: Arc<DpdkUdpSocket>,
    kernel: Arc<dyn AsyncUdpSocket>,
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
        kernel: Arc<dyn AsyncUdpSocket>,
        dpdk_cidrs: Arc<[Ipv4Cidr]>,
    ) -> Self {
        Self {
            dpdk,
            kernel,
            dpdk_cidrs,
            dpdk_rx_streak: AtomicUsize::new(0),
            dpdk_tx_count: AtomicUsize::new(0),
            kernel_tx_count: AtomicUsize::new(0),
        }
    }

    /// Return the count of `try_send` calls routed onto the DPDK socket.
    #[must_use]
    pub fn dpdk_tx_count(&self) -> usize {
        self.dpdk_tx_count.load(Ordering::Relaxed)
    }

    /// Return the count of `try_send` calls routed onto the kernel fallback socket.
    #[must_use]
    pub fn kernel_tx_count(&self) -> usize {
        self.kernel_tx_count.load(Ordering::Relaxed)
    }
}

struct HybridUdpPoller {
    dpdk: Pin<Box<dyn UdpPoller>>,
    kernel: Pin<Box<dyn UdpPoller>>,
    attempt: Arc<Attempt>,
}

impl fmt::Debug for HybridUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridUdpPoller").finish()
    }
}

impl UdpPoller for HybridUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let blocked = *self.attempt.blocked.lock();
        if let Some(path) = blocked {
            let poller = match path {
                Path::Dpdk => &mut self.dpdk,
                Path::Kernel => &mut self.kernel,
            };
            std::task::ready!(poller.as_mut().poll_writable(cx))?;
            *self.attempt.blocked.lock() = None;
        }
        ATTEMPT.set(Arc::downgrade(&self.attempt));
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for HybridUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(HybridUdpPoller {
            dpdk: Arc::clone(&self.dpdk).create_io_poller(),
            kernel: Arc::clone(&self.kernel).create_io_poller(),
            attempt: Arc::new(Attempt {
                socket: Arc::as_ptr(&self).addr(),
                blocked: Mutex::new(None),
            }),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let attempt = ATTEMPT.take();
        let (path, result) = if matches_dpdk_target(transmit.destination, &self.dpdk_cidrs) {
            self.dpdk_tx_count.fetch_add(1, Ordering::Relaxed);
            (Path::Dpdk, self.dpdk.try_send(transmit))
        } else {
            self.kernel_tx_count.fetch_add(1, Ordering::Relaxed);
            (Path::Kernel, self.kernel.try_send(transmit))
        };
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
            && let Some(attempt) = attempt.upgrade()
            && attempt.socket == std::ptr::from_ref(self).addr()
        {
            *attempt.blocked.lock() = Some(path);
        }
        result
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
            match self.kernel.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) if n > 0 => return Poll::Ready(Ok(n)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                _ => {}
            }
            return self.dpdk.poll_recv(cx, bufs, meta);
        }

        match self.dpdk.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) if n > 0 => {
                self.dpdk_rx_streak.fetch_add(1, Ordering::Relaxed);
                return Poll::Ready(Ok(n));
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            _ => {}
        }
        self.dpdk_rx_streak.store(0, Ordering::Relaxed);
        self.kernel.poll_recv(cx, bufs, meta)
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
/// - In shared mode (`bind_shared`), IPv4 binds a [`HybridUdpSocket`] (routing matching
///   `dpdk_cidrs` over DPDK and all other destinations over the OS kernel) while IPv6
///   falls back directly to a kernel IPv6 UDP socket.
/// - In exclusive finite-cap mode (`bind_exclusive`), each dial candidate inspects
///   `remote` and returns either a uniquely owned `Arc<DpdkUdpSocket>` or a uniquely
///   owned kernel `AsyncUdpSocket` (`Arc::strong_count == 1`).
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
    fn bind_shared(&self, local: IpAddr) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        if local.is_ipv6() {
            return bind_kernel_udp(local);
        }
        self.check_local(local)?;
        let dpdk = Arc::new(self.worker.bind_udp(None)?);
        let kernel_ip = resolve_kernel_bind_ip(local, self.kernel_local_v4);
        let kernel = bind_kernel_udp(kernel_ip)?;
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
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        if matches_dpdk_target(remote, &self.dpdk_cidrs) {
            self.check_local(local)?;
            let dpdk = self.worker.bind_udp_exclusive()?;
            self.dpdk_exclusive_binds.fetch_add(1, Ordering::Relaxed);
            Ok(Arc::new(dpdk))
        } else {
            let bind_ip = resolve_kernel_bind_ip(local, self.kernel_local_v4);
            let kernel = bind_kernel_udp(bind_ip)?;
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
    struct MockPoller(Arc<AtomicBool>);

    impl UdpPoller for MockPoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.0.load(Ordering::Acquire) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    impl AsyncUdpSocket for MockKernelSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(MockPoller(Arc::clone(&self.writable)))
        }

        fn try_send(&self, _transmit: &Transmit<'_>) -> io::Result<()> {
            if self.writable.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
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
    fn hybrid_poller_tracks_per_path_backpressure_without_cross_path_deadlock() {
        let waker = Arc::new(AtomicWaker::new());
        let mut cfg = UdpPortTableConfig::new(Ipv4Addr::new(10, 0, 0, 1), 1472);
        cfg.tx_ring_capacity = 4;
        cfg.max_transmit_segments = 1;
        let mut table = UdpPortTable::new(cfg, waker);
        let dpdk = Arc::new(table.bind(Some(40001)).unwrap());

        let kernel_writable = Arc::new(AtomicBool::new(true));
        let kernel: Arc<dyn AsyncUdpSocket> = Arc::new(MockKernelSocket {
            writable: Arc::clone(&kernel_writable),
            max_tx_segs: 8,
            may_frag: true,
        });

        let cidr: Ipv4Cidr = "10.0.0.0/24".parse().unwrap();
        let hybrid = Arc::new(HybridUdpSocket::new(dpdk, kernel, Arc::from([cidr])));
        assert_eq!(hybrid.max_transmit_segments(), 1);
        assert!(hybrid.may_fragment());

        let mut poller = Arc::clone(&hybrid).create_io_poller();
        let mut cx = Context::from_waker(Waker::noop());

        // Fill the 4-slot DPDK TX ring until WouldBlock while kernel stays writable.
        let dpdk_tx = Transmit {
            destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 443)),
            ecn: None,
            contents: b"pkt",
            segment_size: None,
            src_ip: None,
        };
        for _ in 0..4 {
            assert!(poller.as_mut().poll_writable(&mut cx).is_ready());
            hybrid.try_send(&dpdk_tx).unwrap();
        }
        assert!(poller.as_mut().poll_writable(&mut cx).is_ready());
        assert_eq!(
            hybrid.try_send(&dpdk_tx).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // Even though kernel is writable, poller MUST stay Pending (no busy-spin) until DPDK frees space.
        assert!(matches!(
            poller.as_mut().poll_writable(&mut cx),
            Poll::Pending
        ));

        // A second Quinn connection waits independently on the kernel socket.
        let mut kernel_poller = hybrid.clone().create_io_poller();
        assert!(kernel_poller.as_mut().poll_writable(&mut cx).is_ready());
        kernel_writable.store(false, Ordering::Release);
        let kernel_tx = Transmit {
            destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 2), 443)),
            ecn: None,
            contents: b"kern",
            segment_size: None,
            src_ip: None,
        };
        assert_eq!(
            hybrid.try_send(&kernel_tx).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(matches!(
            kernel_poller.as_mut().poll_writable(&mut cx),
            Poll::Pending
        ));

        kernel_writable.store(true, Ordering::Release);
        assert!(matches!(
            kernel_poller.as_mut().poll_writable(&mut cx),
            Poll::Ready(Ok(()))
        ));

        // Next poll still tracks DPDK as blocked until drained.
        assert!(matches!(
            poller.as_mut().poll_writable(&mut cx),
            Poll::Pending
        ));
        let mut drained = Vec::new();
        assert_eq!(table.drain_tx(&mut drained, 4), 4);
        assert!(matches!(
            poller.as_mut().poll_writable(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
}
