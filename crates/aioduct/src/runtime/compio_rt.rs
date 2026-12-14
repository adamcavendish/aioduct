use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use compio_driver::{ToSharedFd, op::Connect};
use compio_runtime::FutureExt;
use hyper::rt::{self, Read, Write};
use pin_project_lite::pin_project;

use super::executor::Session;
use super::system_resolver::discover;
use super::{
    BlockingRuntime, ConnectorLocal, EndpointAnswers, EndpointQuery, Resolve, RuntimeCompletion,
    RuntimeLocal, TransportLifetime,
};

type CompioPollFd = compio_runtime::fd::PollFd<compio_net::SocketWithState>;

/// Compio async runtime implementation using native io_uring/IOCP for TCP I/O.
pub struct CompioRuntime;

#[derive(Clone)]
/// Thread-local runtime session used by the blocking compio client.
pub struct CompioBlockingSession(std::rc::Rc<(compio_runtime::Runtime, std::cell::RefCell<()>)>);

// ── New trait impls (v0.2) ──────────────────────────────────────────────────

impl RuntimeCompletion for CompioRuntime {
    type Sleep = CompioSleep;

    fn sleep(duration: Duration) -> Self::Sleep {
        CompioSleep::new(async_io::Timer::after(duration))
    }

    fn default_resolver() -> Option<Arc<dyn Resolve>> {
        Some(Arc::new(DefaultResolver))
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, crate::error::AioductError> {
        let rt = compio_runtime::Runtime::new().map_err(crate::error::AioductError::Io)?;
        Ok(rt.block_on(future))
    }
}

impl BlockingRuntime for CompioRuntime {
    type Session = CompioBlockingSession;

    fn new_session() -> Result<Self::Session, crate::error::AioductError> {
        let runtime = compio_runtime::Runtime::new().map_err(crate::error::AioductError::Io)?;
        Ok(CompioBlockingSession(std::rc::Rc::new((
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
        let (result, _connect) =
            compio_runtime::submit(Connect::new(socket.to_shared_fd(), addr.into()))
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

pin_project! {
    /// Compio TCP stream backed by direct readiness I/O on the native socket.
    /// Socket configuration and the readiness adapter share one underlying fd.
    pub struct CompioTcpStream {
        socket_handle: compio_net::TcpStream,
        #[pin]
        poll_fd: CompioPollFd,
        close: super::transport::DialGuard,
    }
}

impl CompioTcpStream {
    /// Create a stream with one native readiness handle for all HTTP I/O.
    fn new(stream: compio_net::TcpStream, close: super::transport::DialGuard) -> io::Result<Self> {
        let poll_fd = stream.to_poll_fd()?;
        Ok(Self {
            socket_handle: stream,
            poll_fd,
            close,
        })
    }
}

impl Read for CompioTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().project();
        let dst = unsafe {
            std::slice::from_raw_parts_mut(buf.as_mut().as_mut_ptr() as *mut u8, buf.as_mut().len())
        };
        match this.poll_fd.poll_read(cx, dst) {
            Poll::Ready(Ok(n)) => {
                unsafe { buf.advance(n) };
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Write for CompioTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().project();
        this.poll_fd.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().project();
        this.poll_fd.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_io::AsyncWrite::poll_close(self.project().poll_fd, cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().project();
        this.poll_fd.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }
}

pin_project! {
    /// Compio-backed sleep future using async_io::Timer.
    ///
    /// Uses async_io's timer because compio_runtime's `TimerFuture` is `!Send`.
    pub struct CompioSleep {
        #[pin]
        inner: async_io::Timer,
    }
}

impl CompioSleep {
    pub(crate) fn new(inner: async_io::Timer) -> Self {
        Self { inner }
    }
}

impl Future for CompioSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project().inner.poll(cx) {
            Poll::Ready(_instant) => Poll::Ready(()),
            Poll::Pending => Poll::Pending,
        }
    }
}

pin_project! {
    /// Adapter bridging futures-io `AsyncRead`/`AsyncWrite` to hyper's `Read`/`Write` for compio.
    pub struct CompioIo<T> {
        #[pin]
        inner: T,
    }
}

impl<T> CompioIo<T> {
    /// Wrap an async-io type.
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Get a reference to the inner I/O type.
    pub fn inner(&self) -> &T {
        &self.inner
    }
}

impl<T> Read for CompioIo<T>
where
    T: futures_io::AsyncRead,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let slice = unsafe {
            let uninit = buf.as_mut();
            std::ptr::write_bytes(uninit.as_mut_ptr(), 0, uninit.len());
            std::slice::from_raw_parts_mut(uninit.as_mut_ptr() as *mut u8, uninit.len())
        };
        match futures_io::AsyncRead::poll_read(self.project().inner, cx, slice) {
            Poll::Ready(Ok(n)) => {
                unsafe { buf.advance(n) };
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> Write for CompioIo<T>
where
    T: futures_io::AsyncWrite,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        futures_io::AsyncWrite::poll_write(self.project().inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_io::AsyncWrite::poll_flush(self.project().inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_io::AsyncWrite::poll_close(self.project().inner, cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        futures_io::AsyncWrite::poll_write_vectored(self.project().inner, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }
}

// ── DefaultResolver ───────────────────────────────────────────────────────

/// Uses `compio_runtime::spawn_blocking` for ordinary lookups and dedicated
/// system workers for endpoint discovery.
pub struct DefaultResolver;

impl Resolve for DefaultResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> {
        let addr = format!("{host}:{port}");
        Box::pin(AssertSend(async move {
            let addrs = compio_runtime::spawn_blocking(move || {
                use std::net::ToSocketAddrs;
                addr.to_socket_addrs().map(|iter| iter.collect::<Vec<_>>())
            })
            .await
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
            let addrs = addrs?;
            addrs.into_iter().next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses found")
            })
        }))
    }

    fn resolve_all(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        let addr = format!("{host}:{port}");
        Box::pin(AssertSend(async move {
            let addrs = compio_runtime::spawn_blocking(move || {
                use std::net::ToSocketAddrs;
                addr.to_socket_addrs().map(|iter| iter.collect::<Vec<_>>())
            })
            .await
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
            let addrs = addrs?;
            if addrs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no addresses found",
                ));
            }
            Ok(addrs)
        }))
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointAnswers {
        discover(query)
    }
}

/// Wrapper that unsafely implements `Send` for a `!Send` future.
///
/// # Safety
///
/// Only safe in compio's thread-per-core model where futures never cross
/// thread boundaries.
struct AssertSend<F>(F);

unsafe impl<F> Send for AssertSend<F> {}

impl<F: Future> Future for AssertSend<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = unsafe { self.map_unchecked_mut(|s| &mut s.0) };
        inner.poll(cx)
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    async fn start_pending_read(stream: &mut CompioTcpStream) {
        std::future::poll_fn(|cx| {
            let mut buf = [0];
            let mut buf = rt::ReadBuf::new(&mut buf);
            assert!(
                Pin::new(&mut *stream)
                    .poll_read(cx, buf.unfilled())
                    .is_pending()
            );
            Poll::Ready(())
        })
        .await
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
            assert!(Write::is_write_vectored(&stream));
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
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let start = std::time::Instant::now();
            <CompioRuntime as RuntimeCompletion>::sleep(Duration::from_millis(10)).await;
            assert!(start.elapsed() >= Duration::from_millis(10));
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

    // ── DefaultResolver resolve_all error ─────────────────────────────

    #[test]
    fn default_resolver_resolve_all_invalid_host_errors() {
        use crate::runtime::Resolve;
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let resolver = DefaultResolver;
            let result = resolver
                .resolve_all("this.host.does.not.exist.invalid", 80)
                .await;
            assert!(result.is_err());
        });
    }

    #[test]
    fn default_resolver_resolve_single() {
        use crate::runtime::Resolve;
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let resolver = DefaultResolver;
            let addr = resolver.resolve("localhost", 80).await.unwrap();
            assert_eq!(addr.port(), 80);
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
    fn compio_io_new_and_inner() {
        let val = 42u32;
        let io = CompioIo::new(val);
        assert_eq!(*io.inner(), 42u32);
    }

    // ── DefaultResolver resolve_all ────────────────────────────────────

    #[test]
    fn default_resolver_resolve_all_multiple() {
        use crate::runtime::Resolve;
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let resolver = DefaultResolver;
            let addrs = resolver.resolve_all("localhost", 80).await.unwrap();
            assert!(!addrs.is_empty());
            for addr in &addrs {
                assert_eq!(addr.port(), 80);
            }
        });
    }

    #[test]
    fn default_resolver_invalid_host_errors() {
        use crate::runtime::Resolve;
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let resolver = DefaultResolver;
            let result = resolver
                .resolve("this.host.does.not.exist.invalid", 80)
                .await;
            assert!(result.is_err());
        });
    }

    // ── CompioSleep new() constructor ──────────────────────────────────

    #[test]
    fn compio_sleep_new_completes() {
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let timer = async_io::Timer::after(Duration::from_millis(5));
            let sleep = CompioSleep::new(timer);
            let start = std::time::Instant::now();
            sleep.await;
            assert!(start.elapsed() >= Duration::from_millis(5));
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
}
