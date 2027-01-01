use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::mem;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::{ConnectorLocal, ConnectorSend, SocketConfig, TransportLifetime};
use aioduct_dpdk_net::{DpdkTcpStream, TcpConnStats};
use hyper::rt::{Read, ReadBufCursor, Write};

use crate::config::Ipv4Cidr;
use crate::hybrid::matches_dpdk_target;
use crate::worker::{ConnectTcpReply, TcpConnId, WorkerHandle};

fn to_ipv4_socket_addr(addr: SocketAddr) -> Option<SocketAddrV4> {
    match addr {
        SocketAddr::V4(v4) => Some(v4),
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip4| SocketAddrV4::new(ip4, v6.port())),
    }
}

/// Connected DPDK user-space TCP stream paired with its [`TransportLifetime`] disposal authority.
///
/// Implements [`hyper::rt::Read`], [`hyper::rt::Write`], and [`SocketConfig`]. Dropping this
/// transport initiates graceful TCP close / `RST` on the owning worker and confirms
/// [`TransportLifetime::finish`] only after the TCB leaves active state and any `rte_flow` /
/// steering rule has been removed.
pub struct DpdkTcpTransport {
    stream: Option<DpdkTcpStream>,
    worker: WorkerHandle,
    id: TcpConnId,
    lifetime: Option<TransportLifetime>,
}

impl fmt::Debug for DpdkTcpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkTcpTransport")
            .field("local_ip", &self.worker.local_ip())
            .field("local_port", &self.id.tuple.local_port)
            .field("remote", &self.id.tuple.remote)
            .finish()
    }
}

impl DpdkTcpTransport {
    /// Return the local IPv4 address and TCP port of this transport.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.worker.local_ip(), self.id.tuple.local_port)
    }

    /// Return the remote IPv4 address and TCP port of this transport.
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddrV4 {
        self.id.tuple.remote
    }

    /// Return lock-free RTT, throughput, retransmit, and ECN statistics for this connection.
    #[must_use]
    pub fn stats(&self) -> TcpConnStats {
        self.stream
            .as_ref()
            .map(DpdkTcpStream::stats)
            .unwrap_or_default()
    }
}

impl Drop for DpdkTcpTransport {
    fn drop(&mut self) {
        // Drop `DpdkTcpStream` FIRST so `app_dropped = true` is visible to the worker before
        // `attach_tcp_lifetime` is processed.
        drop(self.stream.take());
        if let Some(lifetime) = self.lifetime.take() {
            self.worker.attach_tcp_lifetime(self.id, lifetime);
        }
    }
}

impl Read for DpdkTcpTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match self.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_read(cx, buf),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

impl Write for DpdkTcpTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_write(cx, buf),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_flush(cx),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_shutdown(cx),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.as_ref().is_some_and(Write::is_write_vectored)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

impl SocketConfig for DpdkTcpTransport {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        match self.stream.as_ref() {
            Some(stream) => stream.set_keepalive(time, interval, retries),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn set_fast_open(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Pure DPDK TCP connector implementing both [`ConnectorSend`] and [`ConnectorLocal`].
///
/// Dials IPv4 endpoints through a single [`crate::DpdkWorker`] via its [`WorkerHandle`].
/// Works unchanged on `tokio`, `smol`, and `compio` executors.
#[derive(Clone)]
pub struct DpdkTcpConnector {
    worker: WorkerHandle,
}

impl fmt::Debug for DpdkTcpConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkTcpConnector")
            .field("local_ip", &self.worker.local_ip())
            .finish()
    }
}

impl DpdkTcpConnector {
    /// Create a TCP connector backed by `worker`.
    #[must_use]
    pub fn new(worker: WorkerHandle) -> Self {
        Self { worker }
    }

    /// Borrow the underlying [`WorkerHandle`].
    #[must_use]
    pub fn worker(&self) -> &WorkerHandle {
        &self.worker
    }

    async fn dial(
        &self,
        addr: SocketAddr,
        local: Option<IpAddr>,
        lifetime: TransportLifetime,
    ) -> io::Result<DpdkTcpTransport> {
        let Some(remote) = to_ipv4_socket_addr(addr) else {
            lifetime.finish(Ok(()));
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "DPDK TCP connector supports IPv4 destinations only",
            ));
        };
        if let Some(local_ip) = local
            && !local_ip.is_unspecified()
            && local_ip.to_canonical() != IpAddr::V4(self.worker.local_ip())
        {
            lifetime.finish(Ok(()));
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "requested local address differs from the DPDK worker address",
            ));
        }

        enum DialPhase {
            PreConnect(ConnectTcpReply),
            Handshaking {
                id: TcpConnId,
                connect_fut: aioduct_dpdk_net::DpdkTcpConnect,
            },
            Done,
        }

        struct DialGuard {
            worker: WorkerHandle,
            phase: DialPhase,
            lifetime: Option<TransportLifetime>,
        }

        impl Drop for DialGuard {
            fn drop(&mut self) {
                let Some(lifetime) = self.lifetime.take() else {
                    return;
                };
                match mem::replace(&mut self.phase, DialPhase::Done) {
                    DialPhase::PreConnect(mut reply) => {
                        reply.cancel_with_lifetime(lifetime);
                    }
                    DialPhase::Handshaking { id, connect_fut } => {
                        // Drop `connect_fut` first so `app_dropped = true` before attaching
                        // `lifetime` to the worker.
                        drop(connect_fut);
                        self.worker.attach_tcp_lifetime(id, lifetime);
                    }
                    DialPhase::Done => {
                        lifetime.finish(Ok(()));
                    }
                }
            }
        }

        let mut guard = DialGuard {
            worker: self.worker.clone(),
            phase: DialPhase::PreConnect(self.worker.connect_tcp_async(remote, None)),
            lifetime: Some(lifetime),
        };

        let dial_res = if let Some(lifetime) = guard.lifetime.as_mut() {
            let mut close_fut = pin!(lifetime.close_requested());
            let phase = &mut guard.phase;
            poll_fn(|cx| {
                if close_fut.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
                }
                loop {
                    match phase {
                        DialPhase::PreConnect(reply) => match Pin::new(reply).poll(cx) {
                            Poll::Ready(Ok((connect_fut, id))) => {
                                *phase = DialPhase::Handshaking { id, connect_fut };
                            }
                            Poll::Ready(Err(err)) => {
                                *phase = DialPhase::Done;
                                return Poll::Ready(Err(err));
                            }
                            Poll::Pending => return Poll::Pending,
                        },
                        DialPhase::Handshaking { id, connect_fut } => {
                            match Pin::new(connect_fut).poll(cx) {
                                Poll::Ready(Ok(stream)) => {
                                    let id = *id;
                                    *phase = DialPhase::Done;
                                    return Poll::Ready(Ok((stream, id)));
                                }
                                Poll::Ready(Err(err)) => {
                                    return Poll::Ready(Err(err));
                                }
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        DialPhase::Done => {
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
                        }
                    }
                }
            })
            .await
        } else {
            Err(io::Error::from(io::ErrorKind::Interrupted))
        };

        match dial_res {
            Ok((stream, id)) => Ok(DpdkTcpTransport {
                stream: Some(stream),
                worker: self.worker.clone(),
                id,
                lifetime: guard.lifetime.take(),
            }),
            // `DialGuard::drop` runs here: revokes an unclaimed `ConnectTcpReply`, drops
            // `connect_fut` before `attach_tcp_lifetime` if handshaking, or finishes `lifetime`
            // if pre-connect failed.
            Err(err) => Err(err),
        }
    }
}

impl ConnectorLocal for DpdkTcpConnector {
    type Stream = DpdkTcpTransport;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.dial(addr, None, lifetime).await
    }

    async fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.dial(addr, Some(local), lifetime).await
    }
}

impl ConnectorSend for DpdkTcpConnector {
    type Stream = DpdkTcpTransport;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        self.dial(addr, None, lifetime)
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        self.dial(addr, Some(local), lifetime)
    }
}

/// Dual-path TCP stream produced by [`HybridTcpConnector`].
#[derive(Debug)]
pub enum HybridTcpStream<K> {
    /// Connection established over the DPDK user-space TCP engine.
    Dpdk(DpdkTcpTransport),
    /// Connection established via the OS kernel fallback connector.
    Kernel(K),
}

impl<K> HybridTcpStream<K> {
    /// Return `true` if this stream runs over the DPDK user-space TCP path.
    #[must_use]
    pub fn is_dpdk(&self) -> bool {
        matches!(self, Self::Dpdk(_))
    }
}

impl<K: Read + Unpin> Read for HybridTcpStream<K> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Dpdk(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Kernel(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<K: Write + Unpin> Write for HybridTcpStream<K> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Dpdk(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Kernel(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Dpdk(stream) => Pin::new(stream).poll_flush(cx),
            Self::Kernel(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Dpdk(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Kernel(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Dpdk(stream) => stream.is_write_vectored(),
            Self::Kernel(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Dpdk(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::Kernel(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }
}

impl<K: SocketConfig> SocketConfig for HybridTcpStream<K> {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        match self {
            Self::Dpdk(stream) => stream.set_keepalive(time, interval, retries),
            Self::Kernel(stream) => stream.set_keepalive(time, interval, retries),
        }
    }

    fn set_fast_open(&self) -> io::Result<()> {
        match self {
            Self::Dpdk(stream) => stream.set_fast_open(),
            Self::Kernel(stream) => stream.set_fast_open(),
        }
    }

    #[cfg(target_os = "linux")]
    fn bind_device(&self, interface: &str) -> io::Result<()> {
        match self {
            Self::Dpdk(stream) => stream.bind_device(interface),
            Self::Kernel(stream) => stream.bind_device(interface),
        }
    }
}

pub(crate) type RoutePredicate = Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>;

struct HybridTcpShared {
    dpdk_cidrs: Box<[Ipv4Cidr]>,
    route_predicate: Option<RoutePredicate>,
    dpdk_connects: AtomicUsize,
    kernel_connects: AtomicUsize,
}

/// Dual-path TCP connector routing matching IPv4 CIDRs (or a custom endpoint predicate) through
/// DPDK and transparently falling back to a kernel connector `K` for all other destinations
/// (including IPv6, loopback, and DNS).
///
/// Implements [`ConnectorSend`] when `K: ConnectorSend` and [`ConnectorLocal`] when `K: ConnectorLocal`,
/// enabling a single [`aioduct::HttpEngine`] to serve both DPDK data-plane pods and standard OS
/// kernel endpoints over HTTP/1.1, HTTPS, HTTP/2, and WebSocket.
#[derive(Clone)]
pub struct HybridTcpConnector<K> {
    dpdk: DpdkTcpConnector,
    kernel: K,
    shared: Arc<HybridTcpShared>,
}

impl<K> fmt::Debug for HybridTcpConnector<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridTcpConnector")
            .field("dpdk", &self.dpdk)
            .field("dpdk_cidrs", &self.shared.dpdk_cidrs)
            .field("has_predicate", &self.shared.route_predicate.is_some())
            .field("dpdk_connects", &self.dpdk_connects())
            .field("kernel_connects", &self.kernel_connects())
            .finish()
    }
}

impl<K> HybridTcpConnector<K> {
    /// Create a hybrid TCP connector pairing `worker` (for `dpdk_cidrs`) with `kernel` fallback.
    #[must_use]
    pub fn new(worker: WorkerHandle, kernel: K, dpdk_cidrs: Vec<Ipv4Cidr>) -> Self {
        Self {
            dpdk: DpdkTcpConnector::new(worker),
            kernel,
            shared: Arc::new(HybridTcpShared {
                dpdk_cidrs: dpdk_cidrs.into_boxed_slice(),
                route_predicate: None,
                dpdk_connects: AtomicUsize::new(0),
                kernel_connects: AtomicUsize::new(0),
            }),
        }
    }

    /// Create a hybrid TCP connector using a per-endpoint `predicate` (for example from dynamic
    /// service discovery) to choose between `worker` (when `predicate(addr)` returns `true` for
    /// an IPv4 / IPv4-mapped target) and `kernel` fallback.
    #[must_use]
    pub fn with_predicate<F>(worker: WorkerHandle, kernel: K, predicate: F) -> Self
    where
        F: Fn(SocketAddr) -> bool + Send + Sync + 'static,
    {
        Self::with_shared_predicate(worker, kernel, Arc::new(predicate))
    }

    pub(crate) fn with_shared_predicate(
        worker: WorkerHandle,
        kernel: K,
        predicate: RoutePredicate,
    ) -> Self {
        Self {
            dpdk: DpdkTcpConnector::new(worker),
            kernel,
            shared: Arc::new(HybridTcpShared {
                dpdk_cidrs: Box::default(),
                route_predicate: Some(predicate),
                dpdk_connects: AtomicUsize::new(0),
                kernel_connects: AtomicUsize::new(0),
            }),
        }
    }

    fn should_use_dpdk(&self, addr: SocketAddr) -> bool {
        if let Some(predicate) = &self.shared.route_predicate {
            to_ipv4_socket_addr(addr).is_some() && predicate(addr)
        } else {
            matches_dpdk_target(addr, &self.shared.dpdk_cidrs)
        }
    }

    /// Return the total number of connection attempts routed to the DPDK TCP path.
    #[must_use]
    pub fn dpdk_connects(&self) -> usize {
        self.shared.dpdk_connects.load(Ordering::Relaxed)
    }

    /// Return the total number of connection attempts routed to the kernel fallback connector.
    #[must_use]
    pub fn kernel_connects(&self) -> usize {
        self.shared.kernel_connects.load(Ordering::Relaxed)
    }
}

impl<K: ConnectorLocal> HybridTcpConnector<K> {
    async fn dial_local(
        &self,
        addr: SocketAddr,
        local: Option<IpAddr>,
        lifetime: TransportLifetime,
    ) -> io::Result<HybridTcpStream<K::Stream>> {
        if self.should_use_dpdk(addr) {
            self.shared.dpdk_connects.fetch_add(1, Ordering::Relaxed);
            self.dpdk
                .dial(addr, local, lifetime)
                .await
                .map(HybridTcpStream::Dpdk)
        } else {
            self.shared.kernel_connects.fetch_add(1, Ordering::Relaxed);
            match local {
                Some(local_ip) => self.kernel.connect_bound(addr, local_ip, lifetime).await,
                None => self.kernel.connect(addr, lifetime).await,
            }
            .map(HybridTcpStream::Kernel)
        }
    }
}

impl<K: ConnectorLocal> ConnectorLocal for HybridTcpConnector<K> {
    type Stream = HybridTcpStream<K::Stream>;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.dial_local(addr, None, lifetime).await
    }

    async fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.dial_local(addr, Some(local), lifetime).await
    }
}

impl<K: ConnectorSend> HybridTcpConnector<K> {
    fn dial_send(
        &self,
        addr: SocketAddr,
        local: Option<IpAddr>,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<HybridTcpStream<K::Stream>>> + Send {
        let use_dpdk = self.should_use_dpdk(addr);
        let dpdk = self.dpdk.clone();
        let kernel = self.kernel.clone();
        let shared = Arc::clone(&self.shared);
        async move {
            if use_dpdk {
                shared.dpdk_connects.fetch_add(1, Ordering::Relaxed);
                dpdk.dial(addr, local, lifetime)
                    .await
                    .map(HybridTcpStream::Dpdk)
            } else {
                shared.kernel_connects.fetch_add(1, Ordering::Relaxed);
                match local {
                    Some(local_ip) => kernel.connect_bound(addr, local_ip, lifetime).await,
                    None => kernel.connect(addr, lifetime).await,
                }
                .map(HybridTcpStream::Kernel)
            }
        }
    }
}

impl<K: ConnectorSend> ConnectorSend for HybridTcpConnector<K> {
    type Stream = HybridTcpStream<K::Stream>;

    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        self.dial_send(addr, None, lifetime)
    }

    fn connect_bound(
        &self,
        addr: SocketAddr,
        local: IpAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        self.dial_send(addr, Some(local), lifetime)
    }
}
