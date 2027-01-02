use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use aioduct::{
    H3UdpSender, H3UdpSocket, H3UdpSocketFactory, RuntimePoll, UdpRecvMeta as RecvMeta,
    UdpTransmit as Transmit, runtime::TokioRuntime, wrap_h3_udp_socket,
};
use aioduct_dpdk_net::DpdkUdpSocket;
use socket2::{Domain, Protocol, Socket, Type};

use crate::config::Ipv4Cidr;
use crate::discovery::{
    DpdkEndpointDirectory, EndpointTransport, canonical_socket_addr, to_ipv4_socket_addr,
};
use crate::worker::WorkerHandle;

const MAX_PINNED_OVERFLOW_DESTS: usize = 256;

pub(crate) type RoutePredicate = Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>;
type KernelUdpBinder = fn(UdpSocket) -> io::Result<Box<dyn H3UdpSocket>>;

#[derive(Clone)]
pub(crate) enum RouteMatcher {
    Cidrs(Arc<[Ipv4Cidr]>),
    Directory(DpdkEndpointDirectory),
    Predicate(RoutePredicate),
}

impl fmt::Debug for RouteMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cidrs(cidrs) => f.debug_tuple("Cidrs").field(cidrs).finish(),
            Self::Directory(dir) => f.debug_tuple("Directory").field(dir).finish(),
            Self::Predicate(_) => f.write_str("Predicate(<fn>)"),
        }
    }
}

impl RouteMatcher {
    pub(crate) fn matches(&self, dest: SocketAddr) -> bool {
        let Some(v4) = to_ipv4_socket_addr(dest) else {
            return false;
        };
        let canonical = SocketAddr::V4(v4);
        match self {
            Self::Cidrs(cidrs) => cidrs.iter().any(|cidr| cidr.contains(*v4.ip())),
            Self::Directory(dir) => dir.should_use_dpdk(canonical),
            Self::Predicate(pred) => pred(canonical),
        }
    }

    pub(crate) fn transport_for(&self, dest: SocketAddr) -> EndpointTransport {
        if self.matches(dest) {
            EndpointTransport::Dpdk
        } else {
            EndpointTransport::Kernel
        }
    }
}

fn bind_kernel_udp(addr: SocketAddr, binder: KernelUdpBinder) -> io::Result<Box<dyn H3UdpSocket>> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    let std_socket: UdpSocket = socket.into();
    binder(std_socket)
}

fn resolve_kernel_bind_ip(local: IpAddr, kernel_local_v4: Option<Ipv4Addr>) -> IpAddr {
    match (local, kernel_local_v4) {
        (IpAddr::V4(ip), Some(k)) if ip.is_unspecified() => IpAddr::V4(k),
        (ip, _) => ip,
    }
}

/// Dual-path QUIC UDP socket routing matching IPv4 destinations (via CIDRs, a
/// [`DpdkEndpointDirectory`], or a custom predicate) over DPDK and all other destinations
/// transparently over a standard OS kernel UDP socket.
pub struct HybridUdpSocket {
    dpdk: Arc<DpdkUdpSocket>,
    kernel: Arc<dyn H3UdpSocket>,
    route: RouteMatcher,
    dpdk_rx_streak: AtomicUsize,
    dpdk_tx_count: AtomicUsize,
    kernel_tx_count: AtomicUsize,
}

impl fmt::Debug for HybridUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridUdpSocket")
            .field("dpdk", &self.dpdk)
            .field("kernel", &self.kernel)
            .field("route", &self.route)
            .finish()
    }
}

impl HybridUdpSocket {
    /// Construct a dual-path UDP socket pairing `dpdk` with `kernel` fallback using static CIDRs.
    #[must_use]
    pub fn new(
        dpdk: Arc<DpdkUdpSocket>,
        kernel: Arc<dyn H3UdpSocket>,
        dpdk_cidrs: impl Into<Arc<[Ipv4Cidr]>>,
    ) -> Self {
        Self::with_route_matcher(dpdk, kernel, RouteMatcher::Cidrs(dpdk_cidrs.into()))
    }

    /// Construct a dual-path UDP socket using a dynamic `predicate` to decide whether each
    /// IPv4 (or IPv4-mapped IPv6) destination routes through `dpdk` or `kernel`.
    #[must_use]
    pub fn with_predicate<F>(
        dpdk: Arc<DpdkUdpSocket>,
        kernel: Arc<dyn H3UdpSocket>,
        predicate: F,
    ) -> Self
    where
        F: Fn(SocketAddr) -> bool + Send + Sync + 'static,
    {
        Self::with_route_matcher(dpdk, kernel, RouteMatcher::Predicate(Arc::new(predicate)))
    }

    /// Construct a dual-path UDP socket backed by a live [`DpdkEndpointDirectory`].
    ///
    /// Each `H3UdpSender` created by [`H3UdpSocket::create_sender`] latches the selected
    /// transport per canonical destination so in-flight QUIC connections drain cleanly across
    /// endpoint removals or kill-switch flips; note that a QUIC endpoint's shared stateless
    /// sender also retains pinned destinations (up to 1 primary + 256 FIFO overflow entries)
    /// until the endpoint is rotated or dropped.
    #[must_use]
    pub fn with_directory(
        dpdk: Arc<DpdkUdpSocket>,
        kernel: Arc<dyn H3UdpSocket>,
        directory: DpdkEndpointDirectory,
    ) -> Self {
        Self::with_route_matcher(dpdk, kernel, RouteMatcher::Directory(directory))
    }

    fn with_route_matcher(
        dpdk: Arc<DpdkUdpSocket>,
        kernel: Arc<dyn H3UdpSocket>,
        route: RouteMatcher,
    ) -> Self {
        Self {
            dpdk,
            kernel,
            route,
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

struct PinnedOverflow {
    entries: HashMap<SocketAddr, EndpointTransport>,
    order: VecDeque<SocketAddr>,
}

impl PinnedOverflow {
    fn get(&self, dest: SocketAddr) -> Option<EndpointTransport> {
        self.entries.get(&dest).copied()
    }

    fn insert(&mut self, dest: SocketAddr, transport: EndpointTransport) {
        if self.entries.insert(dest, transport).is_none() {
            if self.order.len() >= MAX_PINNED_OVERFLOW_DESTS
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
            self.order.push_back(dest);
        }
    }
}

struct HybridUdpSender {
    socket: Arc<HybridUdpSocket>,
    dpdk: Pin<Box<dyn H3UdpSender>>,
    kernel: Pin<Box<dyn H3UdpSender>>,
    // Per-sender destination pinning preserves transport affinity for in-flight QUIC
    // connections during rolling updates or kill-switch cutovers (each QUIC connection
    // owns a dedicated `H3UdpSender`, while new connections obtain a fresh sender and
    // observe updated routes immediately; an endpoint's shared stateless sender also
    // pins until engine rotation via `DpdkClient::rotate_all_shards()`).
    pinned_primary: Option<(SocketAddr, EndpointTransport)>,
    pinned_overflow: Option<PinnedOverflow>,
}

impl fmt::Debug for HybridUdpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridUdpSender").finish()
    }
}

impl HybridUdpSender {
    fn select_transport(&mut self, dest: SocketAddr) -> EndpointTransport {
        let key = canonical_socket_addr(dest);
        if let Some((primary_dest, transport)) = self.pinned_primary {
            if primary_dest == key {
                return transport;
            }
            if let Some(overflow) = &self.pinned_overflow
                && let Some(transport) = overflow.get(key)
            {
                return transport;
            }
            let transport = self.socket.route.transport_for(dest);
            self.pinned_overflow
                .get_or_insert_with(|| PinnedOverflow {
                    entries: HashMap::new(),
                    order: VecDeque::new(),
                })
                .insert(key, transport);
            return transport;
        }
        let transport = self.socket.route.transport_for(dest);
        self.pinned_primary = Some((key, transport));
        transport
    }
}

impl H3UdpSender for HybridUdpSender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        match self.select_transport(transmit.destination) {
            EndpointTransport::Dpdk => {
                self.socket.dpdk_tx_count.fetch_add(1, Ordering::Relaxed);
                self.dpdk.as_mut().poll_send(cx, transmit)
            }
            EndpointTransport::Kernel => {
                self.socket.kernel_tx_count.fetch_add(1, Ordering::Relaxed);
                // Kernel fallback binds an `AF_INET` IPv4 socket; unmap IPv4-mapped IPv6
                // destination/source addresses so the OS socket never fails with `EAFNOSUPPORT`.
                let canonical_dest = canonical_socket_addr(transmit.destination);
                let canonical_src = transmit.src_ip.map(|ip| ip.to_canonical());
                if canonical_dest != transmit.destination || canonical_src != transmit.src_ip {
                    let canonical_tx = Transmit {
                        destination: canonical_dest,
                        ecn: transmit.ecn,
                        contents: transmit.contents,
                        segment_size: transmit.segment_size,
                        src_ip: canonical_src,
                    };
                    self.kernel.as_mut().poll_send(cx, &canonical_tx)
                } else {
                    self.kernel.as_mut().poll_send(cx, transmit)
                }
            }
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
            pinned_primary: None,
            pinned_overflow: None,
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
/// Constructors default kernel UDP fallback wrapping to `aioduct::wrap_h3_udp_socket::<TokioRuntime>`
/// (which requires an active Tokio runtime when `bind_shared` / `bind_exclusive` runs). Call
/// [`Self::with_runtime`] to bind kernel UDP sockets for `SmolRuntime` or another [`RuntimePoll`]
/// implementation; [`crate::DpdkClientBuilder`] binds `R` automatically.
///
/// - In shared mode (`bind_shared`), IPv4 binds a [`HybridUdpSocket`] (routing matching
///   targets over DPDK and all other destinations over the OS kernel) while IPv6 falls back
///   directly to a kernel IPv6 UDP socket.
/// - In exclusive finite-cap mode (`bind_exclusive`), each dial candidate inspects `remote`
///   and returns either a uniquely owned `Box<DpdkUdpSocket>` or a uniquely owned kernel
///   `Box<dyn H3UdpSocket>`.
pub struct HybridH3SocketFactory {
    worker: WorkerHandle,
    route: RouteMatcher,
    kernel_binder: KernelUdpBinder,
    kernel_local_v4: Option<Ipv4Addr>,
    dpdk_shared_binds: AtomicUsize,
    dpdk_exclusive_binds: AtomicUsize,
    kernel_exclusive_binds: AtomicUsize,
}

impl fmt::Debug for HybridH3SocketFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridH3SocketFactory")
            .field("local_ip", &self.worker.local_ip())
            .field("route", &self.route)
            .field("kernel_local_v4", &self.kernel_local_v4)
            .field("dpdk_shared_binds", &self.dpdk_shared_binds())
            .field("dpdk_exclusive_binds", &self.dpdk_exclusive_binds())
            .field("kernel_exclusive_binds", &self.kernel_exclusive_binds())
            .finish()
    }
}

impl HybridH3SocketFactory {
    /// Create a hybrid H3 UDP socket factory targeting `worker` for `dpdk_cidrs`.
    ///
    /// Defaults OS kernel fallback sockets to `TokioRuntime`; chain [`Self::with_runtime`] for
    /// `SmolRuntime` or another [`RuntimePoll`].
    #[must_use]
    pub fn new(worker: WorkerHandle, dpdk_cidrs: Vec<Ipv4Cidr>) -> Self {
        Self::with_route_matcher_for_runtime::<TokioRuntime>(
            worker,
            RouteMatcher::Cidrs(Arc::from(dpdk_cidrs)),
        )
    }

    /// Create a hybrid H3 UDP socket factory using a dynamic `predicate`.
    ///
    /// Defaults OS kernel fallback sockets to `TokioRuntime`; chain [`Self::with_runtime`] for
    /// `SmolRuntime` or another [`RuntimePoll`].
    #[must_use]
    pub fn with_predicate<F>(worker: WorkerHandle, predicate: F) -> Self
    where
        F: Fn(SocketAddr) -> bool + Send + Sync + 'static,
    {
        Self::with_route_matcher_for_runtime::<TokioRuntime>(
            worker,
            RouteMatcher::Predicate(Arc::new(predicate)),
        )
    }

    /// Create a hybrid H3 UDP socket factory backed by a live [`DpdkEndpointDirectory`].
    ///
    /// Defaults OS kernel fallback sockets to `TokioRuntime`; chain [`Self::with_runtime`] for
    /// `SmolRuntime` or another [`RuntimePoll`]. See [`HybridUdpSocket::with_directory`] for
    /// per-sender destination pinning semantics during rolling updates and kill-switch cutovers.
    #[must_use]
    pub fn with_directory(worker: WorkerHandle, directory: DpdkEndpointDirectory) -> Self {
        Self::with_route_matcher_for_runtime::<TokioRuntime>(
            worker,
            RouteMatcher::Directory(directory),
        )
    }

    /// Wrap OS kernel UDP fallback sockets using runtime `R` (`TokioRuntime`, `SmolRuntime`, or a
    /// custom [`RuntimePoll`]).
    #[must_use = "builder methods consume and return Self; ignoring the return value discards the configured runtime"]
    pub fn with_runtime<R: RuntimePoll>(mut self) -> Self {
        self.kernel_binder = wrap_h3_udp_socket::<R>;
        self
    }

    pub(crate) fn with_route_matcher_for_runtime<R: RuntimePoll>(
        worker: WorkerHandle,
        route: RouteMatcher,
    ) -> Self {
        Self {
            worker,
            route,
            kernel_binder: wrap_h3_udp_socket::<R>,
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
            return bind_kernel_udp(local, self.kernel_binder).map(Arc::from);
        }
        self.check_local(local.ip())?;
        let port = local.port();
        let dpdk = Arc::new(self.worker.bind_udp((port != 0).then_some(port))?);
        let kernel_ip = resolve_kernel_bind_ip(local.ip(), self.kernel_local_v4);
        let kernel: Arc<dyn H3UdpSocket> = Arc::from(bind_kernel_udp(
            SocketAddr::new(kernel_ip, port),
            self.kernel_binder,
        )?);
        self.dpdk_shared_binds.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(HybridUdpSocket::with_route_matcher(
            dpdk,
            kernel,
            self.route.clone(),
        )))
    }

    fn bind_exclusive(
        &self,
        local: IpAddr,
        remote: SocketAddr,
    ) -> io::Result<Box<dyn H3UdpSocket>> {
        if self.route.matches(remote) {
            self.check_local(local)?;
            let dpdk = self.worker.bind_udp_exclusive()?;
            self.dpdk_exclusive_binds.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(dpdk))
        } else {
            let bind_ip = resolve_kernel_bind_ip(local, self.kernel_local_v4);
            let kernel = bind_kernel_udp(SocketAddr::new(bind_ip, 0), self.kernel_binder)?;
            self.kernel_exclusive_binds.fetch_add(1, Ordering::Relaxed);
            Ok(kernel)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;
    use std::net::SocketAddrV6;
    use std::sync::atomic::AtomicBool;
    use std::task::Waker;

    use aioduct_dpdk_net::{UdpPortTable, UdpPortTableConfig};
    use atomic_waker::AtomicWaker;
    use parking_lot::Mutex;

    use super::*;
    use crate::discovery::DpdkEndpoint;

    type RecordedSend = Arc<Mutex<Option<(SocketAddr, Option<IpAddr>)>>>;

    #[derive(Debug)]
    struct MockKernelSocket {
        writable: Arc<AtomicBool>,
        max_tx_segs: usize,
        may_frag: bool,
        last_sent: RecordedSend,
    }

    impl MockKernelSocket {
        fn new(writable: Arc<AtomicBool>) -> Self {
            Self {
                writable,
                max_tx_segs: 8,
                may_frag: true,
                last_sent: Arc::new(Mutex::new(None)),
            }
        }
    }

    #[derive(Debug)]
    struct MockSender {
        writable: Arc<AtomicBool>,
        last_sent: RecordedSend,
    }

    impl H3UdpSender for MockSender {
        fn poll_send(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            transmit: &Transmit<'_>,
        ) -> Poll<io::Result<()>> {
            if self.writable.load(Ordering::Acquire) {
                *self.last_sent.lock() = Some((transmit.destination, transmit.src_ip));
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    impl H3UdpSocket for MockKernelSocket {
        fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>> {
            Box::pin(MockSender {
                writable: Arc::clone(&self.writable),
                last_sent: Arc::clone(&self.last_sent),
            })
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
        let kernel: Arc<dyn H3UdpSocket> =
            Arc::new(MockKernelSocket::new(Arc::clone(&kernel_writable)));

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
        let kernel: Arc<dyn H3UdpSocket> =
            Arc::new(MockKernelSocket::new(Arc::new(AtomicBool::new(true))));
        let cidr: Ipv4Cidr = "10.0.0.0/24".parse().unwrap();

        let from_vec = HybridUdpSocket::new(Arc::clone(&dpdk), Arc::clone(&kernel), vec![cidr]);
        assert!(matches!(&from_vec.route, RouteMatcher::Cidrs(c) if c.as_ref() == [cidr]));

        let cidrs = [cidr];
        let from_slice = HybridUdpSocket::new(dpdk, kernel, cidrs.as_slice());
        assert!(matches!(&from_slice.route, RouteMatcher::Cidrs(c) if c.as_ref() == [cidr]));
    }

    #[test]
    fn hybrid_udp_sender_pins_canonical_destinations_across_kill_switch_and_unmaps_kernel_v4() {
        let waker = Arc::new(AtomicWaker::new());
        let cfg = UdpPortTableConfig::new(Ipv4Addr::new(10, 0, 0, 1), 1472);
        let mut table = UdpPortTable::new(cfg, waker);
        let dpdk = Arc::new(table.bind(Some(40003)).unwrap());
        let mock_kernel = Arc::new(MockKernelSocket::new(Arc::new(AtomicBool::new(true))));
        let last_sent = Arc::clone(&mock_kernel.last_sent);
        let kernel: Arc<dyn H3UdpSocket> = mock_kernel;

        // Dynamic directory pins an existing QUIC connection's sender to DPDK while draining,
        // whereas newly created senders immediately cut over to kernel after kill-switch or
        // endpoint removal.
        let dir = DpdkEndpointDirectory::new();
        let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 99, 0, 2), 4433));
        dir.replace_service("h3.svc", [DpdkEndpoint::dpdk(target)])
            .unwrap();
        let hybrid_dir = Arc::new(HybridUdpSocket::with_directory(dpdk, kernel, dir.clone()));
        let mut existing_sender = Arc::clone(&hybrid_dir).create_sender();
        let mut cx = Context::from_waker(Waker::noop());
        let tx = Transmit {
            destination: target,
            ecn: None,
            contents: b"h3",
            segment_size: None,
            src_ip: None,
        };
        assert!(matches!(
            existing_sender.as_mut().poll_send(&mut cx, &tx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hybrid_dir.dpdk_tx_count(), 1);
        assert_eq!(hybrid_dir.kernel_tx_count(), 0);

        dir.set_dpdk_enabled(false);
        // In-flight sender stays pinned on DPDK (including IPv4-mapped IPv6 spelling of the same
        // peer) so ACKs/STREAM/CONNECTION_CLOSE drain cleanly.
        assert!(matches!(
            existing_sender.as_mut().poll_send(&mut cx, &tx),
            Poll::Ready(Ok(()))
        ));
        let mapped_tx = Transmit {
            destination: SocketAddr::V6(SocketAddrV6::new(
                Ipv4Addr::new(10, 99, 0, 2).to_ipv6_mapped(),
                4433,
                0,
                0,
            )),
            ecn: None,
            contents: b"h3-mapped",
            segment_size: None,
            src_ip: Some(IpAddr::V6(Ipv4Addr::new(10, 99, 0, 1).to_ipv6_mapped())),
        };
        assert!(matches!(
            existing_sender.as_mut().poll_send(&mut cx, &mapped_tx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hybrid_dir.dpdk_tx_count(), 3);
        assert_eq!(hybrid_dir.kernel_tx_count(), 0);

        // A new QUIC connection creates a fresh sender that cuts over to kernel and unmaps
        // IPv4-mapped IPv6 destination and source addresses to plain IPv4 for the `AF_INET` socket.
        let mut fresh_sender = Arc::clone(&hybrid_dir).create_sender();
        assert!(matches!(
            fresh_sender.as_mut().poll_send(&mut cx, &mapped_tx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hybrid_dir.dpdk_tx_count(), 3);
        assert_eq!(hybrid_dir.kernel_tx_count(), 1);
        assert_eq!(
            *last_sent.lock(),
            Some((target, Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)))))
        );
    }

    #[test]
    fn hybrid_udp_socket_with_predicate_canonicalizes_ipv4_mapped_destinations() {
        let waker = Arc::new(AtomicWaker::new());
        let cfg = UdpPortTableConfig::new(Ipv4Addr::new(10, 0, 0, 1), 1472);
        let mut table = UdpPortTable::new(cfg, waker);
        let dpdk = Arc::new(table.bind(Some(40004)).unwrap());
        let kernel: Arc<dyn H3UdpSocket> =
            Arc::new(MockKernelSocket::new(Arc::new(AtomicBool::new(true))));

        // Predicate explicitly checks `SocketAddr::is_ipv4()`: `RouteMatcher::matches` must
        // canonicalize IPv4-mapped IPv6 so mapped and plain IPv4 targets evaluate identically.
        let hybrid = Arc::new(HybridUdpSocket::with_predicate(dpdk, kernel, |addr| {
            addr.is_ipv4() && addr.port() == 4433
        }));
        let mut sender = Arc::clone(&hybrid).create_sender();
        let mut cx = Context::from_waker(Waker::noop());
        let mapped_dpdk = Transmit {
            destination: SocketAddr::V6(SocketAddrV6::new(
                Ipv4Addr::new(10, 50, 0, 2).to_ipv6_mapped(),
                4433,
                0,
                0,
            )),
            ecn: None,
            contents: b"pred-dpdk",
            segment_size: None,
            src_ip: None,
        };
        assert!(matches!(
            sender.as_mut().poll_send(&mut cx, &mapped_dpdk),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hybrid.dpdk_tx_count(), 1);
        assert_eq!(hybrid.kernel_tx_count(), 0);

        let kernel_tx = Transmit {
            destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 50, 0, 2), 9000)),
            ecn: None,
            contents: b"pred-kernel",
            segment_size: None,
            src_ip: None,
        };
        assert!(matches!(
            sender.as_mut().poll_send(&mut cx, &kernel_tx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(hybrid.dpdk_tx_count(), 1);
        assert_eq!(hybrid.kernel_tx_count(), 1);
    }

    #[test]
    fn pinned_overflow_bounds_entries_and_evicts_oldest_fifo() {
        let mut overflow = PinnedOverflow {
            entries: HashMap::new(),
            order: VecDeque::new(),
        };
        for i in 0..(MAX_PINNED_OVERFLOW_DESTS + 4) {
            let addr = SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8),
                443,
            ));
            overflow.insert(addr, EndpointTransport::Dpdk);
            // Duplicate insert must not grow the queue or duplicate entries.
            overflow.insert(addr, EndpointTransport::Dpdk);
        }
        assert_eq!(overflow.entries.len(), MAX_PINNED_OVERFLOW_DESTS);
        assert_eq!(overflow.order.len(), MAX_PINNED_OVERFLOW_DESTS);
        let evicted = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 0), 443));
        assert_eq!(overflow.get(evicted), None);
        let retained = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 4), 443));
        assert_eq!(overflow.get(retained), Some(EndpointTransport::Dpdk));
    }
}
