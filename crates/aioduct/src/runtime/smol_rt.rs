use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use super::system_resolver::{discover, finalize_resolved_addrs};
use super::tcp_transport::TcpTransport;
use super::{
    BlockingRuntime, ConnectorLocal, EndpointPlan, EndpointQuery, Resolve, ResolvePlan,
    ResolveRequest, RuntimeCompletion, RuntimePoll, TransportLifetime,
};
use crate::core::time::MonoTime;
use crate::io::{
    PollRead, PollWrite, ReadStatus, empty_read_buf_error, poll_retry_interrupted,
    read_status_from_len, total_io_slice_len, validate_write_len,
};

/// Smol async runtime implementation.
pub struct SmolRuntime;

#[derive(Clone, Default)]
/// Serialized session handle used by the blocking smol client.
pub struct SmolBlockingSession(std::sync::Arc<std::sync::Mutex<()>>);

thread_local! {
    static BLOCKING_DEPTH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// ── New trait impls (v0.2) ──────────────────────────────────────────────────

impl RuntimeCompletion for SmolRuntime {
    type Mode = crate::mode::SendMode;
    type Sleep = SmolSleep;

    fn now() -> MonoTime {
        crate::clock::MonoClock::system().now()
    }

    fn system_time() -> SystemTime {
        SystemTime::now()
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        SmolSleep {
            inner: super::time::SegmentedAsyncIoSleep::after(duration),
        }
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        SmolSleep {
            inner: super::time::SegmentedAsyncIoSleep::until_mono(deadline),
        }
    }

    fn default_resolver() -> Option<Arc<dyn Resolve>> {
        Some(Arc::new(DefaultResolver))
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, crate::error::AioductError> {
        Ok(smol::block_on(future))
    }
}

impl BlockingRuntime for SmolRuntime {
    type Session = SmolBlockingSession;

    fn new_session() -> Result<Self::Session, crate::error::AioductError> {
        Ok(SmolBlockingSession::default())
    }

    fn block_on_session<F: Future>(
        session: &Self::Session,
        future: F,
    ) -> Result<F::Output, crate::error::AioductError> {
        if BLOCKING_DEPTH.with(std::cell::Cell::get) {
            return Err(crate::error::AioductError::BlockingNestedSession);
        }
        BLOCKING_DEPTH.with(|depth| depth.set(true));
        struct DepthGuard;
        impl Drop for DepthGuard {
            fn drop(&mut self) {
                BLOCKING_DEPTH.with(|depth| depth.set(false));
            }
        }
        let _depth_guard = DepthGuard;
        let _guard = session
            .0
            .lock()
            .map_err(|_| crate::error::AioductError::BlockingSessionPoisoned)?;
        Ok(smol::block_on(future))
    }
}

impl RuntimePoll for SmolRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        smol::spawn(future).detach();
    }
}

// ── SocketConfig ──────────────────────────────────────────────────────────

impl super::SocketConfig for SmolIo<smol::net::TcpStream> {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        use socket2::SockRef;
        let sock_ref = SockRef::from(self.inner());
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
        use socket2::SockRef;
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

        let sock_ref = SockRef::from(self.inner());
        let fd = sock_ref.as_raw_fd();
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
        let sock_ref = SockRef::from(self.inner());
        sock_ref.bind_device(Some(interface.as_bytes()))
    }
}

// ── TcpConnector ──────────────────────────────────────────────────────────

/// TCP connector for the Smol runtime.
#[derive(Clone, Copy, Default)]
pub struct TcpConnector;

async fn connect_tcp(
    addr: SocketAddr,
    local: Option<std::net::IpAddr>,
    mut lifetime: TransportLifetime,
) -> io::Result<TcpTransport<SmolIo<smol::net::TcpStream>>> {
    // A bound dial may outlive cancellation in smol's blocking pool. Keep
    // driving it until its closure returns and the result is owned here.
    let result = if let Some(local) = local {
        async {
            use socket2::{Domain, Protocol, SockAddr, Socket, Type};

            let control = lifetime.defer_start();
            let std_stream = smol::unblock(move || {
                let domain = if addr.is_ipv4() {
                    Domain::IPV4
                } else {
                    Domain::IPV6
                };
                let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
                socket.bind(&SockAddr::from(std::net::SocketAddr::new(local, 0)))?;
                control
                    .begin_connect()?
                    .observe_blocking(|| socket.connect(&SockAddr::from(addr)))?;
                socket.set_tcp_nodelay(true)?;
                Ok::<std::net::TcpStream, io::Error>(socket.into())
            })
            .await?;
            std_stream.set_nonblocking(true)?;
            let smol_stream = smol::net::TcpStream::try_from(std_stream)?;
            Ok(SmolIo::new_vectored(smol_stream))
        }
        .await
    } else {
        let dial = async {
            let stream = smol::net::TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(SmolIo::new_vectored(stream))
        };
        crate::timeout::race_deadline(dial, lifetime.close_requested())
            .await
            .unwrap_or_else(|| Err(io::ErrorKind::Interrupted.into()))
    };
    TcpTransport::connected(result, lifetime)
}

impl ConnectorLocal for TcpConnector {
    type Stream = TcpTransport<SmolIo<smol::net::TcpStream>>;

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

impl super::ConnectorSend for TcpConnector {
    type Stream = TcpTransport<SmolIo<smol::net::TcpStream>>;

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

// ── DefaultResolver ───────────────────────────────────────────────────────

/// Uses smol's `net::resolve` for ordinary lookups and dedicated system
/// workers for endpoint discovery.
pub struct DefaultResolver;

impl Resolve for DefaultResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let addr = format!("{}:{}", request.host, request.port);
        let family = request.address_family;
        let timeout = request.timeout;
        ResolvePlan::from_future(async move {
            let addrs: Vec<SocketAddr> = smol::net::resolve(addr).await?;
            Ok(finalize_resolved_addrs(addrs, family)?)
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

// -- SmolSleep --

/// Smol-backed sleep future using bounded segments so far-future and
/// `Duration::MAX` waits never hit OS `kevent`/`epoll`/`IOCP` timeout ceilings.
pub struct SmolSleep {
    inner: super::time::SegmentedAsyncIoSleep,
}

impl Future for SmolSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.inner.poll_sleep(cx)
    }
}

// -- SmolIo: bridges futures-io AsyncRead/AsyncWrite to aioduct::io::{PollRead, PollWrite} --

/// Adapter bridging `futures-io` `AsyncRead`/`AsyncWrite` to
/// [`PollRead`] and [`PollWrite`].
pub struct SmolIo<T> {
    inner: T,
    vectored: bool,
}

impl<T> SmolIo<T> {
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
    /// (such as `smol::net::TcpStream`).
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

impl<T> PollRead for SmolIo<T>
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

impl<T> PollWrite for SmolIo<T>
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

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    // ── New trait tests (v0.2) ──────────────────────────────────────────────

    #[test]
    fn runtime_completion_sleep() {
        use crate::runtime::RuntimeCompletion;
        assert!(<SmolRuntime as RuntimeCompletion>::system_time() > SystemTime::UNIX_EPOCH);
        smol::block_on(async {
            let start = <SmolRuntime as RuntimeCompletion>::now();
            <SmolRuntime as RuntimeCompletion>::sleep(Duration::from_millis(10)).await;
            assert!(
                <SmolRuntime as RuntimeCompletion>::now().saturating_duration_since(start)
                    >= Duration::from_millis(10)
            );

            let deadline = <SmolRuntime as RuntimeCompletion>::now().plus(Duration::from_millis(5));
            <SmolRuntime as RuntimeCompletion>::sleep_until(deadline).await;
            assert!(<SmolRuntime as RuntimeCompletion>::now() >= deadline);

            if let Some(past) =
                <SmolRuntime as RuntimeCompletion>::now().checked_sub(Duration::from_secs(1))
            {
                <SmolRuntime as RuntimeCompletion>::sleep_until(past).await;
            }
        });
    }

    #[test]
    fn runtime_poll_spawn_send() {
        use crate::runtime::RuntimePoll;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        smol::block_on(async {
            let flag = Arc::new(AtomicBool::new(false));
            let flag2 = flag.clone();
            SmolRuntime::spawn_send(async move {
                flag2.store(true, Ordering::SeqCst);
            });
            // smol needs a timer yield to run detached tasks
            async_io::Timer::after(Duration::from_millis(10)).await;
            assert!(flag.load(Ordering::SeqCst));
        });
    }

    #[test]
    fn connector_connect_works() {
        smol::block_on(async {
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let connector = super::TcpConnector;
            let stream = connector
                .connect(addr, crate::runtime::transport::test_lifetime())
                .await
                .unwrap();
            assert!(PollWrite::is_write_vectored(&stream));
        });
    }

    #[test]
    fn connector_send_connect_bound_works() {
        smol::block_on(async {
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let connector = super::TcpConnector;
            let local: std::net::IpAddr = "127.0.0.1".parse().unwrap();
            let stream = crate::runtime::ConnectorSend::connect_bound(
                &connector,
                addr,
                local,
                crate::runtime::transport::test_lifetime(),
            )
            .await;
            assert!(stream.is_ok());
        });
    }

    #[test]
    fn default_resolver_resolves_localhost() {
        use crate::runtime::{Resolve, ResolveRequest};
        smol::block_on(async {
            let resolver = super::DefaultResolver;
            let addrs = resolver
                .resolve(ResolveRequest::new("localhost", 80))
                .drive::<SmolRuntime>()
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
        let result = SmolRuntime::block_on(async { 42 }).unwrap();
        assert_eq!(result, 42);
    }

    #[test]
    fn blocking_session_rejects_nested_calls() {
        use crate::runtime::BlockingRuntime;
        let session = SmolRuntime::new_session().unwrap();
        let nested_session = session.clone();
        let result = SmolRuntime::block_on_session(&session, async move {
            SmolRuntime::block_on_session(&nested_session, async { 42 })
        })
        .unwrap();
        assert!(matches!(
            result,
            Err(crate::error::AioductError::BlockingNestedSession)
        ));
    }

    #[test]
    fn blocking_session_reports_poisoned_lock() {
        use crate::runtime::BlockingRuntime;
        let session = SmolRuntime::new_session().unwrap();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = SmolRuntime::block_on_session(&session, async {
                panic!("poison blocking session");
            });
        }));
        assert!(poisoned.is_err());

        let result = SmolRuntime::block_on_session(&session, async { 42 });
        assert!(matches!(
            result,
            Err(crate::error::AioductError::BlockingSessionPoisoned)
        ));
    }

    #[test]
    fn connector_local_connect_bound_works() {
        smol::block_on(async {
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let connector = super::TcpConnector;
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
    fn connector_local_connect_bound_ipv6() {
        smol::block_on(async {
            let listener = match smol::net::TcpListener::bind("[::1]:0").await {
                Ok(l) => l,
                Err(_) => return, // Skip if IPv6 not available
            };
            let addr = listener.local_addr().unwrap();
            let connector = super::TcpConnector;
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

    #[test]
    fn connector_send_connect_bound_ipv6() {
        smol::block_on(async {
            let listener = match smol::net::TcpListener::bind("[::1]:0").await {
                Ok(l) => l,
                Err(_) => return, // Skip if IPv6 not available
            };
            let addr = listener.local_addr().unwrap();
            let connector = super::TcpConnector;
            let local: std::net::IpAddr = "::1".parse().unwrap();
            let stream = crate::runtime::ConnectorSend::connect_bound(
                &connector,
                addr,
                local,
                crate::runtime::transport::test_lifetime(),
            )
            .await;
            assert!(stream.is_ok());
        });
    }

    // ── DefaultResolver invalid host ──────────────────────────────────

    #[test]
    fn default_resolver_invalid_host_errors() {
        use crate::runtime::{Resolve, ResolveRequest};
        smol::block_on(async {
            let resolver = super::DefaultResolver;
            let result = resolver
                .resolve(ResolveRequest::new("this.host.does.not.exist.invalid", 80))
                .drive::<SmolRuntime>()
                .await;
            assert!(result.is_err());
        });
    }

    // ── SmolIo read/write edge cases ───────────────────────────────────

    #[test]
    fn smol_io_read_eof_empty_buf_and_vectored_default() {
        use std::future::poll_fn;

        smol::block_on(async {
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let stream = smol::net::TcpStream::connect(addr).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            drop(server); // close write end

            let mut io = SmolIo::new(stream);
            assert!(!io.is_write_vectored());

            let err = poll_fn(|cx| io.poll_read(cx, &mut [])).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

            let mut buf = [0u8; 64];
            let status = poll_fn(|cx| io.poll_read(cx, &mut buf)).await.unwrap();
            assert_eq!(status, ReadStatus::Eof);
        });
    }

    #[test]
    fn smol_io_write_and_flush() {
        use std::future::poll_fn;

        smol::block_on(async {
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let stream = smol::net::TcpStream::connect(addr).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();

            let mut io = SmolIo::new(stream);
            assert_eq!(poll_fn(|cx| io.poll_write(cx, &[])).await.unwrap(), 0);

            let data = b"smol io test";
            let n = poll_fn(|cx| io.poll_write(cx, data)).await.unwrap();
            assert_eq!(n, data.len());

            poll_fn(|cx| io.poll_flush(cx)).await.unwrap();

            // Read from the other end
            use futures_io::AsyncRead;
            let mut buf = vec![0u8; data.len()];
            let mut read = 0;
            while read < data.len() {
                let n = poll_fn(|cx| Pin::new(&mut server).poll_read(cx, &mut buf[read..]))
                    .await
                    .unwrap();
                read += n;
            }
            assert_eq!(&buf, data);
        });
    }

    #[test]
    fn smol_io_shutdown_closes_write() {
        use std::future::poll_fn;

        smol::block_on(async {
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let stream = smol::net::TcpStream::connect(addr).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();

            let mut io = SmolIo::new(stream);

            poll_fn(|cx| io.poll_shutdown(cx)).await.unwrap();

            // Reader should see EOF
            use futures_io::AsyncRead;
            let mut buf = [0u8; 1];
            let n = poll_fn(|cx| Pin::new(&mut server).poll_read(cx, &mut buf))
                .await
                .unwrap();
            assert_eq!(n, 0);
        });
    }

    #[test]
    fn smol_io_inner_accessor() {
        smol::block_on(async {
            let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let stream = smol::net::TcpStream::connect(addr).await.unwrap();
            let io = SmolIo::new(stream);
            // inner() returns a reference to the TcpStream
            let peer = io.inner().peer_addr();
            assert!(peer.is_ok());
        });
    }

    // ── SmolSleep new() constructor ────────────────────────────────────

    #[test]
    fn smol_sleep_new_completes() {
        use std::pin::pin;
        use std::task::{Context, Waker};

        use crate::core::time::MonoTime;
        use crate::runtime::RuntimeCompletion;

        smol::block_on(async {
            let start = std::time::Instant::now();
            let sleep = SmolRuntime::sleep(Duration::from_millis(5));
            sleep.await;
            assert!(start.elapsed() >= Duration::from_millis(5));

            // Far-future (`> i32::MAX` s on macOS / 32-bit Linux) and
            // `Duration::MAX` / `MonoTime::MAX` waits must poll Pending
            // cleanly without triggering `async-io` EINVAL reactor spin or panic.
            let mut cx = Context::from_waker(Waker::noop());
            let mut max_rel = pin!(SmolRuntime::sleep(Duration::MAX));
            assert!(max_rel.as_mut().poll(&mut cx).is_pending());

            let hundred_years =
                SmolRuntime::now().saturating_add(Duration::from_secs(3_000_000_000));
            let mut far_abs = pin!(SmolRuntime::sleep_until(hundred_years));
            assert!(far_abs.as_mut().poll(&mut cx).is_pending());

            let mut max_abs = pin!(SmolRuntime::sleep_until(MonoTime::MAX));
            assert!(max_abs.as_mut().poll(&mut cx).is_pending());
        });
    }
}
