use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use compio_driver::{ToSharedFd, op::Connect};
use compio_runtime::FutureExt;

use super::executor::Session;
use super::system_resolver::{discover, finalize_resolved_addrs};
use super::{
    BlockingRuntime, ConnectorLocal, EndpointPlan, EndpointQuery, Resolve, ResolvePlan,
    ResolveRequest, RuntimeCompletion, RuntimeLocal, TransportLifetime,
};
use crate::core::time::MonoTime;
use crate::io::{
    PollRead, PollWrite, ReadStatus, empty_read_buf_error, poll_retry_interrupted,
    read_status_from_len, total_io_slice_len, validate_write_len,
};

type CompioPollFd = compio_runtime::fd::PollFd<compio_net::SocketWithState>;

/// Compio async runtime implementation using native io_uring/IOCP for TCP I/O.
pub struct CompioRuntime;

#[derive(Clone)]
/// Thread-local runtime session used by the blocking compio client.
pub struct CompioBlockingSession(Rc<(compio_runtime::Runtime, std::cell::RefCell<()>)>);

// ── New trait impls (v0.2) ──────────────────────────────────────────────────

impl RuntimeCompletion for CompioRuntime {
    type Mode = crate::mode::LocalMode;
    type Sleep = CompioSleep;

    fn now() -> MonoTime {
        crate::clock::MonoClock::system().now()
    }

    fn system_time() -> SystemTime {
        SystemTime::now()
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        CompioSleep {
            inner: super::time::SegmentedAsyncIoSleep::after(duration),
        }
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        CompioSleep {
            inner: super::time::SegmentedAsyncIoSleep::until_mono(deadline),
        }
    }

    fn default_resolver() -> Option<Arc<dyn Resolve>> {
        Some(Arc::new(DefaultResolver))
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, crate::error::AioductError> {
        let rt = compio_runtime::Runtime::new().map_err(crate::error::AioductError::from)?;
        Ok(rt.block_on(future))
    }
}

impl BlockingRuntime for CompioRuntime {
    type Session = CompioBlockingSession;

    fn new_session() -> Result<Self::Session, crate::error::AioductError> {
        let runtime = compio_runtime::Runtime::new().map_err(crate::error::AioductError::from)?;
        Ok(CompioBlockingSession(Rc::new((
            runtime,
            std::cell::RefCell::new(()),
        ))))
    }

    fn block_on_session<F: Future>(
        session: &Self::Session,
        future: F,
    ) -> Result<F::Output, crate::error::AioductError> {
        let _guard = session
            .0
            .1
            .try_borrow_mut()
            .map_err(|_| crate::error::AioductError::BlockingNestedSession)?;
        Ok(Session::enter(&session.0.0, || {
            session.0.0.block_on(future)
        }))
    }
}

impl RuntimeLocal for CompioRuntime {
    fn spawn_local<F: Future<Output = ()> + 'static>(future: F) {
        compio_runtime::spawn(future).detach();
    }
}

/// Thread-local token identifying the currently executing Compio runtime,
/// allowing crate-internal subsystems (such as the DNS connection pool) to
/// isolate `!Send` per-runtime resources and spawn local tasks without
/// importing `compio_runtime` directly.
///
/// Holds only the runtime's [`std::task::Waker`] (never a cloned
/// `compio_runtime::Runtime`), so dropping the owning runtime synchronously
/// drops its spawned tasks and sentinels on that thread. Marked `!Send + !Sync`
/// so a runtime scope token cannot escape its owning thread.
#[cfg(feature = "dns")]
#[derive(Clone)]
pub(crate) struct CompioRuntimeScope {
    waker: std::task::Waker,
    _not_send_sync: std::marker::PhantomData<Rc<()>>,
}

#[cfg(feature = "dns")]
impl CompioRuntimeScope {
    /// Capture a scope token for the active Compio runtime on the current
    /// thread, or return `None` when called outside a Compio runtime context.
    pub(crate) fn try_current() -> Option<Self> {
        compio_runtime::Runtime::try_with_current(|rt| Self {
            waker: rt.waker(),
            _not_send_sync: std::marker::PhantomData,
        })
        .ok()
    }

    /// Return `true` when `self` and `other` belong to the same Compio runtime
    /// instance.
    pub(crate) fn is_same_runtime(&self, other: &Self) -> bool {
        self.waker.will_wake(&other.waker)
    }

    /// Spawn a `!Send` background task onto this Compio runtime.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Compio runtime or while a different Compio
    /// runtime is active on the current thread. (`CompioRuntimeScope` holds
    /// only the runtime's [`std::task::Waker`] rather than a strong `Runtime`
    /// handle so dropping the owning runtime tears down its sentinels
    /// synchronously.)
    pub(crate) fn spawn_local<F: Future<Output = ()> + 'static>(&self, future: F) {
        let mut future = Some(future);
        let matched = matches!(
            compio_runtime::Runtime::try_with_current(|rt| {
                if self.waker.will_wake(&rt.waker()) {
                    if let Some(future) = future.take() {
                        rt.spawn(future).detach();
                    }
                    true
                } else {
                    false
                }
            }),
            Ok(true)
        );
        drop(future);
        assert!(
            matched,
            "CompioRuntimeScope::spawn_local must be called on its owning Compio runtime"
        );
    }
}

// CompioRuntime does NOT implement RuntimePoll — its local executor is
// single-threaded, so streams remain on the runtime that owns them.

// ── SocketConfig ──────────────────────────────────────────────────────────

impl super::SocketConfig for CompioTcpStream {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        use socket2::SockRef;
        let sock_ref = SockRef::from(&self.socket_handle);
        let mut keepalive = socket2::TcpKeepalive::new().with_time(time);
        if let Some(interval) = interval {
            keepalive = keepalive.with_interval(interval);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
        ))]
        if let Some(retries) = retries {
            keepalive = keepalive.with_retries(retries);
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
        )))]
        let _ = retries;
        sock_ref.set_tcp_keepalive(&keepalive)
    }

    #[cfg(target_os = "linux")]
    fn set_fast_open(&self) -> io::Result<()> {
        use std::os::unix::io::AsRawFd;

        unsafe extern "C" {
            fn setsockopt(
                sockfd: std::ffi::c_int,
                level: std::ffi::c_int,
                optname: std::ffi::c_int,
                optval: *const std::ffi::c_void,
                optlen: u32,
            ) -> std::ffi::c_int;
        }

        let fd = self.socket_handle.as_raw_fd();
        const IPPROTO_TCP: std::ffi::c_int = 6;
        const TCP_FASTOPEN_CONNECT: std::ffi::c_int = 30;
        let optval: std::ffi::c_int = 1;
        // SAFETY: the borrowed socket stays open for this synchronous call.
        // The pointer and length describe the live c_int option value.
        unsafe {
            let ret = setsockopt(
                fd,
                IPPROTO_TCP,
                TCP_FASTOPEN_CONNECT,
                &optval as *const std::ffi::c_int as *const std::ffi::c_void,
                std::mem::size_of::<std::ffi::c_int>() as u32,
            );
            if ret != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn bind_device(&self, interface: &str) -> io::Result<()> {
        use socket2::SockRef;
        let sock_ref = SockRef::from(&self.socket_handle);
        sock_ref.bind_device(Some(interface.as_bytes()))
    }
}

// ── TcpConnector ──────────────────────────────────────────────────────────

/// TCP connector for the Compio runtime.
///
/// Uses the native `compio_net::TcpStream` and its `PollFd` adapter for
/// readiness-driven socket I/O on Linux and Windows.
#[derive(Clone, Copy, Default)]
pub struct TcpConnector;

impl ConnectorLocal for TcpConnector {
    type Stream = CompioTcpStream;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        connect_tcp(addr, None, lifetime).await
    }

    async fn connect_bound(
        &self,
        addr: SocketAddr,
        local: std::net::IpAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        connect_tcp(addr, Some(local), lifetime).await
    }
}

async fn connect_tcp(
    addr: SocketAddr,
    local: Option<std::net::IpAddr>,
    mut lifetime: TransportLifetime,
) -> io::Result<CompioTcpStream> {
    let control = lifetime.defer_start();
    let socket = match new_tcp_socket(addr).await {
        Ok(socket) => socket,
        Err(error) => {
            lifetime.finish(Ok(()));
            return Err(error);
        }
    };
    // Register the single close owner on the originating runtime before any
    // fallible bind, connect, option setting or readiness registration.
    let close_owner = socket.clone();
    let cancel = compio_runtime::CancelToken::new();
    let cancel_dial = cancel.clone();
    let stream_close = lifetime.close_on_drop();
    CompioRuntime::spawn_local(async move {
        lifetime.close_requested().await;
        cancel_dial.cancel();
        // The readiness handle and any pending operations must first release
        // their fd references. Cleanup runs on this runtime even if a stream
        // is dropped between calls to the blocking client.
        let result = close_owner.close().await;
        lifetime.finish(result);
    });

    async move {
        // Windows ConnectEx requires a bound socket even for an unbound dial.
        #[cfg(windows)]
        let local = local.or_else(|| {
            Some(if addr.is_ipv4() {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            })
        });
        if let Some(ip) = local {
            let local = SocketAddr::new(ip, 0).into();
            #[cfg(unix)]
            compio_runtime::submit(compio_driver::op::Bind::new(socket.to_shared_fd(), local))
                .await
                .0?;
            #[cfg(windows)]
            socket2::SockRef::from(&socket).bind(&local)?;
        }
        let (result, _connect) = control
            .begin_connect()?
            .observe(async {
                compio_runtime::submit(Connect::new(socket.to_shared_fd(), addr.into())).await
            })
            .await
            .into_parts();
        result?;
        #[cfg(windows)]
        _connect.update_context()?;
        socket.set_nodelay(true)?;
        CompioTcpStream::new(socket, stream_close)
    }
    .with_cancel(cancel)
    .await
}

// TcpSocket::connect consumes the only handle even on failure. A TcpStream
// built from the same unconnected socket lets the close task keep a clone
// through bind, connect and readiness registration.
async fn new_tcp_socket(addr: SocketAddr) -> io::Result<compio_net::TcpStream> {
    use socket2::{Domain, Protocol, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    #[cfg(unix)]
    let socket = {
        use compio_buf::IntoInner;
        let create = compio_driver::op::CreateSocket::new(
            domain.into(),
            Type::STREAM.into(),
            Protocol::TCP.into(),
        );
        let (result, create) = compio_runtime::submit(create).await.into_parts();
        result?;
        create.into_inner()
    };
    #[cfg(windows)]
    let socket = socket2::Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    compio_net::TcpStream::from_std(socket.into())
}

// ── CompioTcpStream ──────────────────────────────────────────────────────────

/// Compio TCP stream backed by direct readiness I/O on the native socket.
/// Socket configuration and the readiness adapter share one underlying fd.
pub struct CompioTcpStream {
    socket_handle: compio_net::TcpStream,
    poll_fd: CompioPollFd,
    /// RAII close guard; must remain the last field so `socket_handle` and
    /// `poll_fd` release their fd references before close is requested.
    _close: super::transport::DialGuard,
}

impl CompioTcpStream {
    /// Create a stream with one native readiness handle for all HTTP I/O.
    fn new(stream: compio_net::TcpStream, _close: super::transport::DialGuard) -> io::Result<Self> {
        let poll_fd = stream.to_poll_fd()?;
        Ok(Self {
            socket_handle: stream,
            poll_fd,
            _close,
        })
    }
}

impl PollRead for CompioTcpStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        let cap = buf.len();
        match poll_retry_interrupted(|| {
            futures_io::AsyncRead::poll_read(Pin::new(&mut self.poll_fd), cx, buf)
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(read_status_from_len(n, cap)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl PollWrite for CompioTcpStream {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match poll_retry_interrupted(|| {
            futures_io::AsyncWrite::poll_write(Pin::new(&mut self.poll_fd), cx, buf)
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, buf.len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_retry_interrupted(|| {
            futures_io::AsyncWrite::poll_flush(Pin::new(&mut self.poll_fd), cx)
        })
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_retry_interrupted(|| {
            futures_io::AsyncWrite::poll_close(Pin::new(&mut self.poll_fd), cx)
        })
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let offered = total_io_slice_len(bufs);
        if offered == 0 {
            return Poll::Ready(Ok(0));
        }
        match poll_retry_interrupted(|| {
            futures_io::AsyncWrite::poll_write_vectored(Pin::new(&mut self.poll_fd), cx, bufs)
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, offered)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }
}

/// Compio-backed sleep future using bounded-segment `async_io::Timer` waits so
/// far-future and `Duration::MAX` deadlines never hit OS `kevent`/`epoll`/
/// `IOCP` timeout ceilings.
pub struct CompioSleep {
    inner: super::time::SegmentedAsyncIoSleep,
}

impl Future for CompioSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.inner.poll_sleep(cx)
    }
}

/// Adapter bridging `futures-io` `AsyncRead`/`AsyncWrite` to
/// [`PollRead`] and [`PollWrite`] for Compio.
pub struct CompioIo<T> {
    inner: T,
    vectored: bool,
}

impl<T> CompioIo<T> {
    /// Wrap a `futures-io` stream.
    ///
    /// Reports [`PollWrite::is_write_vectored`] as `false` because
    /// `futures_io::AsyncWrite` does not expose a runtime vectored-write
    /// capability query.
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            vectored: false,
        }
    }

    /// Wrap a `futures-io` stream known to support native vectored writes
    /// (such as `compio_runtime::fd::PollFd`).
    #[cfg(any(feature = "dns", test))]
    pub(crate) fn new_vectored(inner: T) -> Self {
        Self {
            inner,
            vectored: true,
        }
    }

    /// Get a reference to the inner I/O type.
    pub fn inner(&self) -> &T {
        &self.inner
    }

    /// Consume the adapter and return the inner I/O type.
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T> PollRead for CompioIo<T>
where
    T: futures_io::AsyncRead + Unpin,
{
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        let cap = buf.len();
        match poll_retry_interrupted(|| {
            futures_io::AsyncRead::poll_read(Pin::new(&mut self.inner), cx, buf)
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(read_status_from_len(n, cap)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> PollWrite for CompioIo<T>
where
    T: futures_io::AsyncWrite + Unpin,
{
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match poll_retry_interrupted(|| {
            futures_io::AsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf)
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, buf.len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_retry_interrupted(|| futures_io::AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx))
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_retry_interrupted(|| futures_io::AsyncWrite::poll_close(Pin::new(&mut self.inner), cx))
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let offered = total_io_slice_len(bufs);
        if offered == 0 {
            return Poll::Ready(Ok(0));
        }
        match poll_retry_interrupted(|| {
            futures_io::AsyncWrite::poll_write_vectored(Pin::new(&mut self.inner), cx, bufs)
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, offered)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.vectored
    }
}

// ── DefaultResolver ───────────────────────────────────────────────────────

/// Uses `compio_runtime::spawn_blocking` for ordinary lookups and dedicated
/// system workers for endpoint discovery.
pub struct DefaultResolver;

impl Resolve for DefaultResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let addr = format!("{}:{}", request.host, request.port);
        let family = request.address_family;
        let timeout = request.timeout;
        ResolvePlan::from_future(async move {
            let addrs = compio_runtime::spawn_blocking(move || {
                use std::net::ToSocketAddrs;
                addr.to_socket_addrs().map(|iter| iter.collect::<Vec<_>>())
            })
            .await
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
            Ok(finalize_resolved_addrs(addrs?, family)?)
        })
        .with_timeout(timeout)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        discover(query)
    }

    #[cfg(feature = "rustls")]
    fn __supports_service_binding(&self, _token: super::ResolveInternalToken) -> bool {
        false
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    async fn start_pending_read(stream: &mut CompioTcpStream) {
        std::future::poll_fn(|cx| {
            let mut buf = [0u8; 1];
            assert!(stream.poll_read(cx, &mut buf).is_pending());
            Poll::Ready(())
        })
        .await
    }

    #[test]
    fn compio_io_vectored_opt_in_and_into_inner() {
        let plain = CompioIo::new(futures_util::io::Cursor::new(Vec::<u8>::new()));
        assert!(!PollWrite::is_write_vectored(&plain));
        assert!(plain.into_inner().into_inner().is_empty());

        let vectored = CompioIo::new_vectored(futures_util::io::Cursor::new(b"ok".to_vec()));
        assert!(PollWrite::is_write_vectored(&vectored));
        assert_eq!(vectored.into_inner().into_inner(), b"ok");
    }

    #[test]
    fn connector_connect_works() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let stream = connector
                .connect(addr, crate::runtime::transport::test_lifetime())
                .await
                .unwrap();
            assert!(PollWrite::is_write_vectored(&stream));
        });
    }

    #[test]
    fn receipt_waits_for_retained_fd_after_readiness_drop() {
        use crate::runtime::transport::{DialTicket, connect_local};
        use std::io::Read as _;

        CompioRuntime::block_on(async {
            compio_runtime::time::timeout(Duration::from_secs(5), async {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let (ticket, receipt) = DialTicket::new();
                let addr = listener.local_addr().unwrap();
                let mut stream =
                    connect_local::<CompioRuntime, _>(&TcpConnector, addr, None, ticket)
                        .await
                        .unwrap();
                let (mut peer, _) = listener.accept().unwrap();
                let retained = stream.socket_handle.to_shared_fd();
                start_pending_read(&mut stream).await;
                drop(stream);
                let mut receipt = std::pin::pin!(receipt.disposed());
                assert!(
                    crate::timeout::race_deadline(
                        receipt.as_mut(),
                        compio_runtime::time::sleep(Duration::from_millis(1))
                    )
                    .await
                    .is_none()
                );
                drop(retained);
                receipt.await.unwrap();
                // A successful local close can precede delivery of FIN to the peer.
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                assert_eq!(peer.read(&mut [0]).unwrap(), 0);
            })
            .await
            .unwrap();
        })
        .unwrap();
    }

    #[test]
    fn runtime_teardown_drops_a_pending_close_without_confirming_disposal() {
        use crate::runtime::transport::{DialTicket, connect_local};
        use std::io::Read as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (retained, receipt) = CompioRuntime::block_on(async {
            let (ticket, receipt) = DialTicket::new();
            let mut stream = connect_local::<CompioRuntime, _>(&TcpConnector, addr, None, ticket)
                .await
                .unwrap();
            let retained = stream.socket_handle.to_shared_fd();
            start_pending_read(&mut stream).await;
            drop(stream);
            (retained, receipt)
        })
        .unwrap();

        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            std::pin::pin!(receipt.disposed()).poll(&mut cx),
            Poll::Ready(Err(_))
        ));
        let (mut peer, _) = listener.accept().unwrap();
        drop(retained);
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn native_bind_error_confirms_disposal_without_a_stream() {
        use crate::runtime::transport::{DialTicket, connect_local};

        CompioRuntime::block_on(async {
            let (ticket, receipt) = DialTicket::new();
            let addr = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 9));
            let bad_bind = std::net::Ipv6Addr::LOCALHOST.into();
            assert!(
                connect_local::<CompioRuntime, _>(&TcpConnector, addr, Some(bad_bind), ticket)
                    .await
                    .is_err()
            );
            compio_runtime::time::timeout(Duration::from_secs(5), receipt.disposed())
                .await
                .unwrap()
                .unwrap();
        })
        .unwrap();
    }

    // ── New trait tests (v0.2) ──────────────────────────────────────────────

    #[test]
    fn runtime_completion_sleep() {
        use crate::runtime::RuntimeCompletion;
        assert!(<CompioRuntime as RuntimeCompletion>::system_time() > SystemTime::UNIX_EPOCH);
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let start = <CompioRuntime as RuntimeCompletion>::now();
            <CompioRuntime as RuntimeCompletion>::sleep(Duration::from_millis(10)).await;
            assert!(
                <CompioRuntime as RuntimeCompletion>::now().saturating_duration_since(start)
                    >= Duration::from_millis(10)
            );

            let deadline =
                <CompioRuntime as RuntimeCompletion>::now().plus(Duration::from_millis(5));
            <CompioRuntime as RuntimeCompletion>::sleep_until(deadline).await;
            assert!(<CompioRuntime as RuntimeCompletion>::now() >= deadline);

            if let Some(past) =
                <CompioRuntime as RuntimeCompletion>::now().checked_sub(Duration::from_secs(1))
            {
                <CompioRuntime as RuntimeCompletion>::sleep_until(past).await;
            }
        });
    }

    #[test]
    fn runtime_local_spawn_local() {
        use crate::runtime::RuntimeLocal;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let flag = Arc::new(AtomicBool::new(false));
            let flag2 = flag.clone();
            CompioRuntime::spawn_local(async move {
                flag2.store(true, Ordering::SeqCst);
            });
            compio_runtime::time::sleep(Duration::from_millis(10)).await;
            assert!(flag.load(Ordering::SeqCst));
        });
    }

    #[test]
    fn connector_connect_bound_works() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let local: std::net::IpAddr = "127.0.0.1".parse().unwrap();
            let stream = crate::runtime::ConnectorLocal::connect_bound(
                &connector,
                addr,
                local,
                crate::runtime::transport::test_lifetime(),
            )
            .await;
            assert!(stream.is_ok());
        });
    }

    // ── ConnectorLocal connect_bound IPv6 path ─────────────────────────────

    #[test]
    fn connector_connect_bound_ipv6() {
        let listener = match std::net::TcpListener::bind("[::1]:0") {
            Ok(l) => l,
            Err(_) => return, // Skip if IPv6 not available
        };
        let addr = listener.local_addr().unwrap();
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let connector = TcpConnector;
            let local: std::net::IpAddr = "::1".parse().unwrap();
            let stream = crate::runtime::ConnectorLocal::connect_bound(
                &connector,
                addr,
                local,
                crate::runtime::transport::test_lifetime(),
            )
            .await;
            assert!(stream.is_ok());
        });
    }

    // ── DefaultResolver invalid host & localhost ──────────────────────

    #[test]
    fn default_resolver_invalid_host_errors() {
        use crate::runtime::{Resolve, ResolveRequest};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let resolver = DefaultResolver;
            let result = resolver
                .resolve(ResolveRequest::new("this.host.does.not.exist.invalid", 80))
                .drive::<CompioRuntime>()
                .await;
            assert!(result.is_err());
        });
    }

    #[test]
    fn default_resolver_resolves_localhost() {
        use crate::runtime::{Resolve, ResolveRequest};
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let resolver = DefaultResolver;
            let addrs = resolver
                .resolve(ResolveRequest::new("localhost", 80))
                .drive::<CompioRuntime>()
                .await
                .unwrap();
            assert!(!addrs.is_empty());
            for addr in &addrs {
                assert_eq!(addr.port(), 80);
            }
        });
    }

    #[test]
    fn block_on_works() {
        use crate::runtime::RuntimeCompletion;
        let result = CompioRuntime::block_on(async { 42 }).unwrap();
        assert_eq!(result, 42);
    }

    #[test]
    fn blocking_session_rejects_nested_calls() {
        use crate::runtime::BlockingRuntime;
        let session = CompioRuntime::new_session().unwrap();
        let nested_session = session.clone();
        let result = CompioRuntime::block_on_session(&session, async move {
            CompioRuntime::block_on_session(&nested_session, async { 42 })
        })
        .unwrap();
        assert!(matches!(
            result,
            Err(crate::error::AioductError::BlockingNestedSession)
        ));
    }

    #[test]
    fn compio_io_inner_accessor() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let io = CompioIo::new(
            async_io::Async::<std::net::TcpStream>::try_from(
                std::net::TcpStream::connect(addr).unwrap(),
            )
            .unwrap(),
        );
        let _inner = io.inner();
    }

    // ── CompioIo tests ─────────────────────────────────────────────────

    #[test]
    fn compio_io_new_inner_into_inner_and_vectored_default() {
        let val = 42u32;
        let io = CompioIo::new(val);
        assert_eq!(*io.inner(), 42u32);
        assert_eq!(io.into_inner(), 42u32);

        let wrapped = CompioIo::new(futures_util::io::Cursor::new(Vec::<u8>::new()));
        assert!(!wrapped.is_write_vectored());
    }

    // ── CompioSleep new() constructor ──────────────────────────────────

    #[test]
    fn compio_sleep_new_completes() {
        use std::pin::pin;
        use std::task::{Context, Waker};

        use crate::core::time::MonoTime;
        use crate::runtime::RuntimeCompletion;

        compio_runtime::Runtime::new().unwrap().block_on(async {
            let start = std::time::Instant::now();
            let sleep = CompioRuntime::sleep(Duration::from_millis(5));
            sleep.await;
            assert!(start.elapsed() >= Duration::from_millis(5));

            let mut cx = Context::from_waker(Waker::noop());
            let mut max_rel = pin!(CompioRuntime::sleep(Duration::MAX));
            assert!(max_rel.as_mut().poll(&mut cx).is_pending());

            let hundred_years =
                CompioRuntime::now().saturating_add(Duration::from_secs(3_000_000_000));
            let mut far_abs = pin!(CompioRuntime::sleep_until(hundred_years));
            assert!(far_abs.as_mut().poll(&mut cx).is_pending());

            let mut max_abs = pin!(CompioRuntime::sleep_until(MonoTime::MAX));
            assert!(max_abs.as_mut().poll(&mut cx).is_pending());
        });
    }

    // ── RuntimeLocal ───────────────────────────────────────────────────

    #[test]
    fn runtime_completion_block_on_nested() {
        use crate::runtime::RuntimeCompletion;
        // block_on should work for simple computations
        let result = CompioRuntime::block_on(async { "hello".len() }).unwrap();
        assert_eq!(result, 5);
    }

    fn parse_require_io_uring(raw: Option<&std::ffi::OsStr>) -> Result<bool, String> {
        let Some(raw) = raw else {
            return Ok(false);
        };
        let value = raw
            .to_str()
            .ok_or_else(|| "invalid AIODUCT_REQUIRE_IO_URING: non-UTF-8 value".to_owned())?;
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "0" | "false" | "no" => Ok(false),
            "1" | "true" | "yes" => Ok(true),
            other => Err(format!(
                "invalid AIODUCT_REQUIRE_IO_URING value `{other}`: expected one of 1, true, yes, 0, false, no, or empty"
            )),
        }
    }

    #[test]
    fn parse_require_io_uring_handles_booleans_and_rejects_invalid_values() {
        use std::ffi::OsStr;

        assert!(!parse_require_io_uring(None).unwrap());
        for falsy in ["", "   ", "0", "false", "FALSE", "No", " no "] {
            assert!(
                !parse_require_io_uring(Some(OsStr::new(falsy))).unwrap(),
                "expected `{falsy}` to parse as false"
            );
        }
        for truthy in ["1", " 1 ", "true", "TRUE", "Yes", " yes "] {
            assert!(
                parse_require_io_uring(Some(OsStr::new(truthy))).unwrap(),
                "expected `{truthy}` to parse as true"
            );
        }
        for invalid in ["2", "maybe", "on", "off", "enabled"] {
            let err = parse_require_io_uring(Some(OsStr::new(invalid))).unwrap_err();
            assert!(
                err.contains("AIODUCT_REQUIRE_IO_URING") && err.contains(invalid),
                "unexpected error for `{invalid}`: {err}"
            );
        }
    }

    struct EchoPeerGuard {
        addr: SocketAddr,
        cancelled: Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl EchoPeerGuard {
        fn spawn(payload: &'static [u8]) -> Self {
            use std::io::{Read as _, Write as _};
            use std::sync::atomic::{AtomicBool, Ordering};

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let cancelled = Arc::new(AtomicBool::new(false));
            let peer_cancelled = Arc::clone(&cancelled);
            let thread = std::thread::spawn(move || {
                let Ok((mut socket, _)) = listener.accept() else {
                    return;
                };
                if peer_cancelled.load(Ordering::SeqCst) {
                    return;
                }
                socket.set_nodelay(true).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buf = vec![0_u8; payload.len()];
                socket.read_exact(&mut buf).unwrap();
                assert_eq!(buf.as_slice(), payload);
                socket.write_all(&buf).unwrap();
                socket.flush().unwrap();
            });
            Self {
                addr,
                cancelled,
                thread: Some(thread),
            }
        }

        fn finish(mut self) {
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap();
            }
        }
    }

    impl Drop for EchoPeerGuard {
        fn drop(&mut self) {
            use std::sync::atomic::Ordering;

            self.cancelled.store(true, Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = std::net::TcpStream::connect(self.addr);
                let _ = thread.join();
            }
        }
    }

    fn assert_loopback_tcp_echo(rt: &compio_runtime::Runtime) {
        use std::future::poll_fn;

        const PAYLOAD: &[u8] = b"compio-driver-echo";

        let peer = EchoPeerGuard::spawn(PAYLOAD);
        let addr = peer.addr;

        let echoed = rt.block_on(async {
            compio_runtime::time::timeout(Duration::from_secs(5), async {
                let connector = TcpConnector;
                let mut stream = connector
                    .connect(addr, crate::runtime::transport::test_lifetime())
                    .await
                    .unwrap();

                let mut written = 0;
                while written < PAYLOAD.len() {
                    let n = poll_fn(|cx| stream.poll_write(cx, &PAYLOAD[written..]))
                        .await
                        .unwrap();
                    assert!(n > 0, "unexpected zero-byte write on loopback socket");
                    written += n;
                }
                poll_fn(|cx| stream.poll_flush(cx)).await.unwrap();

                let mut received = [0_u8; PAYLOAD.len()];
                let mut filled = 0;
                while filled < PAYLOAD.len() {
                    match poll_fn(|cx| stream.poll_read(cx, &mut received[filled..]))
                        .await
                        .unwrap()
                    {
                        ReadStatus::Bytes(n) => filled += n,
                        ReadStatus::Eof => panic!("unexpected EOF before echo payload completed"),
                    }
                }
                received
            })
            .await
            .unwrap()
        });

        peer.finish();
        assert_eq!(&echoed, PAYLOAD);
    }

    #[test]
    fn compio_driver_backend_matches_platform_policy() {
        use compio_driver::DriverType;

        #[cfg(target_os = "windows")]
        {
            let rt = compio_runtime::Runtime::new().unwrap();
            assert_eq!(rt.driver_type(), DriverType::IOCP);
            assert_loopback_tcp_echo(&rt);
        }

        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let rt = compio_runtime::Runtime::new().unwrap();
            assert_eq!(rt.driver_type(), DriverType::Poll);
            assert_loopback_tcp_echo(&rt);
        }

        #[cfg(target_os = "linux")]
        {
            let require_io_uring =
                parse_require_io_uring(std::env::var_os("AIODUCT_REQUIRE_IO_URING").as_deref())
                    .unwrap_or_else(|msg| panic!("{msg}"));

            let mut proactor = compio_driver::ProactorBuilder::new();
            proactor
                .driver_type(DriverType::IoUring)
                .detect_opcode_support(compio_driver::op::OpCodeFlag::basic());
            let mut builder = compio_runtime::Runtime::builder();
            builder.with_proactor(proactor);
            match builder.build() {
                Ok(rt) => {
                    assert_eq!(rt.driver_type(), DriverType::IoUring);
                    assert_loopback_tcp_echo(&rt);

                    let default_rt = compio_runtime::Runtime::new().unwrap();
                    assert_eq!(
                        default_rt.driver_type(),
                        DriverType::IoUring,
                        "default Linux compio runtime must select io_uring when available"
                    );
                }
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ENOSYS | libc::EPERM | libc::EACCES)
                    ) || err.kind() == io::ErrorKind::Unsupported =>
                {
                    if require_io_uring {
                        panic!(
                            "AIODUCT_REQUIRE_IO_URING is enabled, but explicit io_uring creation failed: {err}"
                        );
                    }
                    let default_rt = compio_runtime::Runtime::new().unwrap();
                    assert_eq!(
                        default_rt.driver_type(),
                        DriverType::Poll,
                        "default Linux compio runtime must fall back to Poll when io_uring is blocked"
                    );
                    assert_loopback_tcp_echo(&default_rt);
                }
                Err(err) => {
                    panic!("unexpected error creating explicit io_uring compio runtime: {err}");
                }
            }
        }
    }

    #[cfg(feature = "dns")]
    #[test]
    fn compio_runtime_scope_tracks_identity_and_spawns_local_tasks() {
        struct DropFlag(Rc<std::cell::Cell<bool>>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        assert!(CompioRuntimeScope::try_current().is_none());

        let rt1 = compio_runtime::Runtime::new().unwrap();
        let sentinel_dropped = Rc::new(std::cell::Cell::new(false));
        let s1 = rt1.block_on(async {
            let a = CompioRuntimeScope::try_current().expect("inside rt1");
            let b = CompioRuntimeScope::try_current().expect("inside rt1");
            assert!(a.is_same_runtime(&b));

            let ran = Rc::new(std::cell::Cell::new(false));
            let ran_task = Rc::clone(&ran);
            let (tx, rx) = futures_channel::oneshot::channel();
            a.spawn_local(async move {
                ran_task.set(true);
                let _ = tx.send(());
            });
            rx.await.unwrap();
            assert!(ran.get());

            // Pin weak-ownership guarantee: holding `CompioRuntimeScope` must
            // not prevent `drop(rt1)` from synchronously dropping pending tasks.
            let flag = DropFlag(Rc::clone(&sentinel_dropped));
            a.spawn_local(async move {
                let _flag = flag;
                std::future::pending::<()>().await;
            });
            a
        });

        let rt2 = compio_runtime::Runtime::new().unwrap();
        let s2 = rt2.block_on(async { CompioRuntimeScope::try_current().expect("inside rt2") });
        assert!(!s1.is_same_runtime(&s2));

        // Dropping `rt1` while `s1` is still alive must synchronously drop
        // pending local tasks and must not allow a fresh runtime to alias `s1`.
        assert!(!sentinel_dropped.get());
        drop(rt1);
        assert!(sentinel_dropped.get());

        let rt3 = compio_runtime::Runtime::new().unwrap();
        let s3 = rt3.block_on(async { CompioRuntimeScope::try_current().expect("inside rt3") });
        assert!(!s1.is_same_runtime(&s3));
    }

    #[cfg(feature = "dns")]
    #[test]
    #[should_panic(expected = "owning Compio runtime")]
    fn compio_runtime_scope_spawn_local_panics_outside_runtime() {
        let rt = compio_runtime::Runtime::new().unwrap();
        let scope = rt.block_on(async { CompioRuntimeScope::try_current().expect("inside rt") });
        scope.spawn_local(async {});
    }

    #[cfg(feature = "dns")]
    #[test]
    #[should_panic(expected = "owning Compio runtime")]
    fn compio_runtime_scope_spawn_local_panics_on_foreign_runtime() {
        let rt1 = compio_runtime::Runtime::new().unwrap();
        let s1 = rt1.block_on(async { CompioRuntimeScope::try_current().expect("inside rt1") });
        let rt2 = compio_runtime::Runtime::new().unwrap();
        rt2.block_on(async {
            s1.spawn_local(async {});
        });
    }
}
