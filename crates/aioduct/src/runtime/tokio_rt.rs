use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use pin_project_lite::pin_project;
use tokio::runtime::Handle;

use super::executor::Session;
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

/// Tokio async runtime implementation.
///
/// [`RuntimeCompletion::now`], [`RuntimeCompletion::sleep`], and
/// [`RuntimeCompletion::sleep_until`] delegate to `tokio::time`, so they
/// automatically track `tokio::time::pause()` and `tokio::time::advance()`.
/// Sleeps require an active Tokio runtime with its timer driver enabled, while
/// `TokioRuntime::now()` safely falls back to [`std::time::Instant::now()`]
/// outside a Tokio runtime context. [`RuntimeCompletion::system_time`]
/// delegates to [`std::time::SystemTime::now()`] and does not freeze under
/// `tokio::time::pause()`.
///
/// # Paused Tokio Time Limitation
///
/// `tokio::time::pause()` is only supported for single-runtime tests. Do
/// **not** pause Tokio time when sharing runtime-bound stores or limiters
/// (`HttpCache<TokioRuntime>`, `HstsStore<TokioRuntime>`,
/// `RateLimiter<TokioRuntime>`, `BandwidthLimiter<TokioRuntime>`, or
/// `DnsResolver<TokioRuntime>`) across multiple independent Tokio runtimes:
/// paused `current_thread` runtimes own isolated virtual clocks that cannot be
/// compared or synchronized across runtimes. For cross-runtime sharing, use
/// [`SystemClock`](crate::SystemClock) stores attached via
/// `HttpEngineBuilder::system_*`, or `DnsResolver<SystemClock>` attached via
/// `HttpEngineBuilder::resolver`.
pub struct TokioRuntime;

/// Persistent Tokio runtime used by the blocking client.
#[derive(Clone)]
pub struct TokioBlockingSession(std::sync::Arc<(tokio::runtime::Runtime, std::sync::Mutex<()>)>);

// ── New trait impls (v0.2) ──────────────────────────────────────────────────

impl RuntimeCompletion for TokioRuntime {
    type Mode = crate::mode::SendMode;
    type Sleep = TokioSleep;

    fn now() -> MonoTime {
        crate::clock::system_timeline().at(tokio::time::Instant::now().into_std())
    }

    fn system_time() -> SystemTime {
        SystemTime::now()
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        TokioSleep {
            end: Self::now().checked_add(duration),
            inner: None,
        }
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        TokioSleep {
            end: Some(deadline),
            inner: None,
        }
    }

    fn default_resolver() -> Option<Arc<dyn Resolve>> {
        Some(Arc::new(DefaultResolver))
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, crate::error::AioductError> {
        if Handle::try_current().is_ok() {
            return Err(crate::error::AioductError::BlockingInAsyncRuntime);
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(crate::error::AioductError::from)?;
        Ok(rt.block_on(future))
    }
}

impl BlockingRuntime for TokioRuntime {
    type Session = TokioBlockingSession;

    fn new_session() -> Result<Self::Session, crate::error::AioductError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(crate::error::AioductError::from)?;
        Ok(TokioBlockingSession(std::sync::Arc::new((
            runtime,
            std::sync::Mutex::new(()),
        ))))
    }

    fn block_on_session<F: Future>(
        session: &Self::Session,
        future: F,
    ) -> Result<F::Output, crate::error::AioductError> {
        if Handle::try_current().is_ok() {
            return Err(crate::error::AioductError::BlockingInAsyncRuntime);
        }
        let _guard = session
            .0
            .1
            .lock()
            .map_err(|_| crate::error::AioductError::BlockingSessionPoisoned)?;
        Ok(Session::enter(&session.0.0, || {
            session.0.0.block_on(future)
        }))
    }
}

impl RuntimePoll for TokioRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        tokio::spawn(future);
    }
}

/// Opaque identity of a live Tokio runtime instance.
#[cfg(feature = "dns")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TokioRuntimeId(tokio::runtime::Id);

/// Handle to the currently executing Tokio runtime, allowing crate-internal
/// subsystems (such as the DNS connection pool) to scope per-runtime resources
/// and spawn tasks onto that exact runtime without importing `tokio::runtime`
/// directly.
#[cfg(feature = "dns")]
#[derive(Clone)]
pub(crate) struct TokioRuntimeScope(Handle);

#[cfg(feature = "dns")]
impl TokioRuntimeScope {
    /// Capture a handle to the active Tokio runtime on the current thread, or
    /// return `None` when called outside a Tokio runtime context.
    pub(crate) fn try_current() -> Option<Self> {
        Handle::try_current().ok().map(Self)
    }

    /// Return the unique runtime identifier for this Tokio runtime.
    pub(crate) fn id(&self) -> TokioRuntimeId {
        TokioRuntimeId(self.0.id())
    }

    /// Spawn a `Send` background task onto this Tokio runtime.
    pub(crate) fn spawn<F: Future<Output = ()> + Send + 'static>(&self, future: F) {
        drop(self.0.spawn(future));
    }
}

// ── SocketConfig ──────────────────────────────────────────────────────────

impl super::SocketConfig for TokioIo<tokio::net::TcpStream> {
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

/// TCP connector for the Tokio runtime.
#[derive(Clone, Copy, Default)]
pub struct TcpConnector;

async fn connect_tcp(
    addr: SocketAddr,
    local: Option<std::net::IpAddr>,
    mut lifetime: TransportLifetime,
) -> io::Result<TcpTransport<TokioIo<tokio::net::TcpStream>>> {
    let dial = async {
        let stream = if let Some(local) = local {
            let socket = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            socket.bind(SocketAddr::new(local, 0))?;
            socket.connect(addr).await?
        } else {
            tokio::net::TcpStream::connect(addr).await?
        };
        stream.set_nodelay(true)?;
        Ok(TokioIo::new(stream))
    };
    let result = crate::timeout::race_deadline(dial, lifetime.close_requested())
        .await
        .unwrap_or_else(|| Err(io::ErrorKind::Interrupted.into()));
    TcpTransport::connected(result, lifetime)
}

impl ConnectorLocal for TcpConnector {
    type Stream = TcpTransport<TokioIo<tokio::net::TcpStream>>;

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
    type Stream = TcpTransport<TokioIo<tokio::net::TcpStream>>;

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

/// Uses Tokio's `lookup_host` for ordinary lookups and dedicated system
/// workers for endpoint discovery.
pub struct DefaultResolver;

impl Resolve for DefaultResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        let addr = format!("{}:{}", request.host, request.port);
        let family = request.address_family;
        let timeout = request.timeout;
        ResolvePlan::from_future(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(addr).await?.collect();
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

// -- TokioSleep: bridges RuntimeCompletion::Sleep to bounded-segment tokio::time::Sleep --

fn safe_tokio_deadline(now: Instant, segment: Duration) -> Option<Instant> {
    // Tokio's `TimeSource::deadline_to_tick` rounds up by up to `999_999 ns`
    // while `TimeSource::now` truncates `clock.now()` down by up to `999_999 ns`.
    // Under paused Tokio auto-advance (`clock.advance(Duration::from_millis(when - now_tick))`),
    // `inner.base += duration` can therefore overshoot `target` by up to
    // `1_999_998 ns` (< 2 ms). Requiring at least `2 ms` of headroom above
    // `target` (with `target > now`) guarantees neither `deadline_to_tick` nor
    // paused-clock auto-advance can overflow host `Instant::MAX`.
    const HEADROOM: Duration = Duration::from_millis(2);
    if let Some(target) = now.checked_add(segment)
        && target.checked_add(HEADROOM).is_some()
    {
        return Some(target);
    }
    let mut step = segment;
    while step > HEADROOM {
        step /= 2;
        if let Some(target) = now.checked_add(step)
            && target.checked_add(HEADROOM).is_some()
        {
            return Some(target);
        }
    }
    None
}

pin_project! {
    /// Tokio-backed sleep future using bounded segments so far-future and
    /// `Duration::MAX` waits never panic or hit OS IOCP/epoll/kqueue ceilings.
    pub struct TokioSleep {
        end: Option<MonoTime>,
        #[pin]
        inner: Option<tokio::time::Sleep>,
    }
}

impl Future for TokioSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let Some(end) = *this.end else {
            return Poll::Pending;
        };
        let timeline = crate::clock::system_timeline();
        let mut rearmed = false;
        loop {
            let now_std = tokio::time::Instant::now().into_std();
            let now_mono = timeline.at(now_std);
            if now_mono >= end {
                this.inner.set(None);
                return Poll::Ready(());
            }
            if this.inner.is_none() {
                let segment = end
                    .saturating_duration_since(now_mono)
                    .min(crate::runtime::time::MAX_SLEEP_SEGMENT);
                let Some(target) = safe_tokio_deadline(now_std, segment) else {
                    return Poll::Pending;
                };
                this.inner.set(Some(tokio::time::sleep_until(
                    tokio::time::Instant::from_std(target),
                )));
            }
            if let Some(sleep) = this.inner.as_mut().as_pin_mut() {
                if sleep.poll(cx).is_pending() {
                    return Poll::Pending;
                }
                this.inner.set(None);
                if rearmed {
                    if timeline.at(tokio::time::Instant::now().into_std()) >= end {
                        return Poll::Ready(());
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                rearmed = true;
            }
        }
    }
}

// -- TokioIo: bridges tokio::io::{AsyncRead, AsyncWrite} to aioduct::io::{PollRead, PollWrite} --

/// Adapter bridging Tokio's `AsyncRead`/`AsyncWrite` to
/// [`PollRead`] and [`PollWrite`].
pub struct TokioIo<T> {
    inner: T,
}

impl<T> TokioIo<T> {
    /// Wrap a tokio I/O type.
    pub fn new(inner: T) -> Self {
        Self { inner }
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

impl<T> PollRead for TokioIo<T>
where
    T: tokio::io::AsyncRead + Unpin,
{
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        let cap = buf.len();
        match poll_retry_interrupted(|| {
            let mut tbuf = tokio::io::ReadBuf::new(buf);
            match tokio::io::AsyncRead::poll_read(Pin::new(&mut self.inner), cx, &mut tbuf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(tbuf.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(read_status_from_len(n, cap)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> PollWrite for TokioIo<T>
where
    T: tokio::io::AsyncWrite + Unpin,
{
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match poll_retry_interrupted(|| {
            tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf)
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, buf.len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_retry_interrupted(|| tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx))
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_retry_interrupted(|| {
            tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.inner), cx)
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
            tokio::io::AsyncWrite::poll_write_vectored(Pin::new(&mut self.inner), cx, bufs)
        }) {
            Poll::Ready(Ok(n)) => Poll::Ready(validate_write_len(n, offered)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_write_vectored(&self) -> bool {
        tokio::io::AsyncWrite::is_write_vectored(&self.inner)
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    // ── New trait tests (v0.2) ──────────────────────────────────────────────

    #[tokio::test]
    async fn runtime_completion_sleep() {
        use crate::runtime::RuntimeCompletion;
        assert!(<TokioRuntime as RuntimeCompletion>::system_time() > SystemTime::UNIX_EPOCH);
        let start = <TokioRuntime as RuntimeCompletion>::now();
        <TokioRuntime as RuntimeCompletion>::sleep(Duration::from_millis(10)).await;
        assert!(
            <TokioRuntime as RuntimeCompletion>::now().saturating_duration_since(start)
                >= Duration::from_millis(10)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_completion_now_and_sleep_until_track_paused_tokio_clock() {
        use std::pin::pin;
        use std::task::{Context, Waker};

        use crate::runtime::RuntimeCompletion;

        // Advance first so `checked_sub(1s)` is unconditionally `Some` even on
        // freshly booted hosts with < 1s uptime.
        tokio::time::advance(Duration::from_secs(2)).await;
        let start = <TokioRuntime as RuntimeCompletion>::now();

        // Past deadline completes immediately without advancing virtual time.
        let past = start
            .checked_sub(Duration::from_secs(1))
            .expect("advanced paused clock has 2s of headroom");
        <TokioRuntime as RuntimeCompletion>::sleep_until(past).await;
        assert_eq!(<TokioRuntime as RuntimeCompletion>::now(), start);

        // `sleep_until` auto-advances paused Tokio time to the exact deadline.
        let deadline = start.plus(Duration::from_secs(42));
        <TokioRuntime as RuntimeCompletion>::sleep_until(deadline).await;
        assert_eq!(<TokioRuntime as RuntimeCompletion>::now(), deadline);

        // `sleep` tracks explicit `tokio::time::advance` on the same clock.
        let mut relative = pin!(<TokioRuntime as RuntimeCompletion>::sleep(
            Duration::from_secs(10)
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(relative.as_mut().poll(&mut cx).is_pending());
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(relative.as_mut().poll(&mut cx).is_ready());
        assert_eq!(
            <TokioRuntime as RuntimeCompletion>::now(),
            deadline.plus(Duration::from_secs(10))
        );

        // `MonoTime::MAX` deadlines and `Duration::MAX` must never panic on
        // poll, and `sleep(Duration::MAX)` must not complete early at Tokio's
        // 30-year `safe_delay` cap.
        let mut far = pin!(<TokioRuntime as RuntimeCompletion>::sleep_until(
            MonoTime::MAX
        ));
        assert!(far.as_mut().poll(&mut cx).is_pending());

        // Multi-segment sleep beyond `MAX_SLEEP_SEGMENT` completes at exact target.
        let before_long = <TokioRuntime as RuntimeCompletion>::now();
        let long_dur = crate::runtime::time::MAX_SLEEP_SEGMENT + Duration::from_secs(7);
        <TokioRuntime as RuntimeCompletion>::sleep(long_dur).await;
        assert_eq!(
            <TokioRuntime as RuntimeCompletion>::now(),
            before_long.plus(long_dur)
        );

        let mut max_rel = pin!(<TokioRuntime as RuntimeCompletion>::sleep(Duration::MAX));
        assert!(max_rel.as_mut().poll(&mut cx).is_pending());
        tokio::time::advance(Duration::from_secs(31 * 365 * 86_400)).await;
        assert!(max_rel.as_mut().poll(&mut cx).is_pending());

        // `safe_tokio_deadline` returns `None` cleanly when `now` is within 2ms
        // of host `Instant::MAX` (no panic, no backward-clamp spin).
        let base = std::time::Instant::now();
        let mut lo_secs = 0u64;
        let mut hi_secs = u64::MAX;
        while lo_secs < hi_secs {
            let mid = lo_secs + (hi_secs - lo_secs).div_ceil(2);
            if base.checked_add(Duration::from_secs(mid)).is_some() {
                lo_secs = mid;
            } else {
                hi_secs = mid - 1;
            }
        }
        let mut lo_nanos = 0u32;
        let mut hi_nanos = 999_999_999u32;
        while lo_nanos < hi_nanos {
            let mid = lo_nanos + (hi_nanos - lo_nanos).div_ceil(2);
            if base.checked_add(Duration::new(lo_secs, mid)).is_some() {
                lo_nanos = mid;
            } else {
                hi_nanos = mid - 1;
            }
        }
        let max_instant = base
            .checked_add(Duration::new(lo_secs, lo_nanos))
            .unwrap_or(base);
        assert_eq!(
            super::safe_tokio_deadline(max_instant, Duration::from_secs(1)),
            None
        );
        if let Some(within_headroom) = max_instant.checked_sub(Duration::from_millis(2)) {
            assert_eq!(
                super::safe_tokio_deadline(within_headroom, Duration::from_millis(1)),
                None
            );
        }
    }

    #[test]
    fn runtime_poll_spawn_send() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::runtime::RuntimePoll;

        #[cfg(feature = "dns")]
        assert!(TokioRuntimeScope::try_current().is_none());

        let rt1 = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let flag = Arc::new(AtomicBool::new(false));
        let flag2 = Arc::clone(&flag);
        rt1.block_on(async {
            TokioRuntime::spawn_send(async move {
                flag2.store(true, Ordering::SeqCst);
            });
            tokio::task::yield_now().await;
            assert!(flag.load(Ordering::SeqCst));
        });

        #[cfg(feature = "dns")]
        {
            let rt2 = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            let (s1, id1) = rt1.block_on(async {
                let s1 = TokioRuntimeScope::try_current().expect("inside rt1");
                let s2 = TokioRuntimeScope::try_current().expect("inside rt1");
                assert_eq!(s1.id(), s2.id());
                (s1.clone(), s1.id())
            });

            // Spawn via `s1` while entered on `rt2` to verify `s1.spawn` targets
            // its captured runtime (`rt1`) rather than the ambient `rt2` runtime.
            let (tx, rx) = futures_channel::oneshot::channel();
            let id2 = rt2.block_on(async {
                let s2 = TokioRuntimeScope::try_current().expect("inside rt2");
                s1.spawn(async move {
                    let running_id = TokioRuntimeScope::try_current()
                        .expect("task runs inside owning Tokio runtime")
                        .id();
                    let _ = tx.send(running_id);
                });
                s2.id()
            });

            assert_ne!(id1, id2);
            let spawned_id = rt1.block_on(async { rx.await.unwrap() });
            assert_eq!(spawned_id, id1);
        }
    }

    #[tokio::test]
    async fn connector_connect_works() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connector = super::TcpConnector;
        let stream = connector
            .connect(addr, crate::runtime::transport::test_lifetime())
            .await
            .unwrap();
        assert!(PollWrite::is_write_vectored(&stream));
    }

    // ── ConnectorSend & SocketConfig & Resolver trait tests ────────────────

    #[tokio::test]
    async fn connector_send_connect_works() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connector = TcpConnector;
        let stream = <TcpConnector as crate::runtime::ConnectorSend>::connect(
            &connector,
            addr,
            crate::runtime::transport::test_lifetime(),
        )
        .await
        .unwrap();
        drop(stream);
    }

    #[tokio::test]
    async fn connector_send_connect_bound_works() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connector = TcpConnector;
        let stream = <TcpConnector as crate::runtime::ConnectorSend>::connect_bound(
            &connector,
            addr,
            "127.0.0.1".parse().unwrap(),
            crate::runtime::transport::test_lifetime(),
        )
        .await
        .unwrap();
        drop(stream);
    }

    #[test]
    fn connector_send_connect_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        let connector = TcpConnector;
        let addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let fut = <TcpConnector as crate::runtime::ConnectorSend>::connect(
            &connector,
            addr,
            crate::runtime::transport::test_lifetime(),
        );
        assert_send(&fut);
    }

    #[tokio::test]
    async fn socket_config_set_keepalive_via_trait() {
        use crate::runtime::SocketConfig;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connector = TcpConnector;
        let stream = <TcpConnector as crate::runtime::ConnectorSend>::connect(
            &connector,
            addr,
            crate::runtime::transport::test_lifetime(),
        )
        .await
        .unwrap();
        let result = stream.set_keepalive(
            Duration::from_secs(60),
            Some(Duration::from_secs(10)),
            Some(3),
        );
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn socket_config_set_fast_open_via_trait() {
        use crate::runtime::SocketConfig;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connector = TcpConnector;
        let stream = <TcpConnector as crate::runtime::ConnectorSend>::connect(
            &connector,
            addr,
            crate::runtime::transport::test_lifetime(),
        )
        .await
        .unwrap();
        // On Linux this calls setsockopt(TCP_FASTOPEN_CONNECT) which may return
        // ENOPROTOOPT if the kernel doesn't support TFO. On other platforms the
        // default trait impl returns Ok. Either way, it must not panic.
        let _ = stream.set_fast_open();
    }

    #[tokio::test]
    async fn default_resolver_resolves_localhost() {
        use crate::runtime::{Resolve, ResolveRequest};
        let resolver = DefaultResolver;
        let addrs = resolver
            .resolve(ResolveRequest::new("localhost", 80))
            .drive::<TokioRuntime>()
            .await
            .unwrap();
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|a| a.ip().is_loopback()));
    }

    #[tokio::test]
    async fn default_resolver_invalid_host_errors() {
        use crate::runtime::{Resolve, ResolveRequest};
        let resolver = DefaultResolver;
        let result = resolver
            .resolve(ResolveRequest::new("this.host.does.not.exist.invalid", 80))
            .drive::<TokioRuntime>()
            .await;
        assert!(result.is_err());
    }

    // ── block_on tests ─────────────────────────────────────────────────

    #[test]
    fn block_on_returns_value() {
        use crate::runtime::RuntimeCompletion;
        let result = TokioRuntime::block_on(async { 123 + 456 }).unwrap();
        assert_eq!(result, 579);
    }

    #[test]
    fn block_on_runs_async_io() {
        use crate::runtime::RuntimeCompletion;
        let result = TokioRuntime::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        })
        .unwrap();
        assert!(result > 0);
    }

    #[tokio::test]
    async fn block_on_inside_runtime_returns_error() {
        use crate::runtime::RuntimeCompletion;
        let result = TokioRuntime::block_on(async { 42 });
        assert!(matches!(
            result,
            Err(crate::error::AioductError::BlockingInAsyncRuntime)
        ));
    }

    #[test]
    fn blocking_session_reports_poisoned_lock() {
        use crate::runtime::BlockingRuntime;
        let session = TokioRuntime::new_session().unwrap();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = TokioRuntime::block_on_session(&session, async {
                panic!("poison blocking session");
            });
        }));
        assert!(poisoned.is_err());

        let result = TokioRuntime::block_on_session(&session, async { 42 });
        assert!(matches!(
            result,
            Err(crate::error::AioductError::BlockingSessionPoisoned)
        ));
    }

    // ── TokioIo read/write edge cases ──────────────────────────────────

    #[tokio::test]
    async fn tokio_io_read_eof_and_empty_buf_contract() {
        use std::future::poll_fn;
        let (client, server) = tokio::io::duplex(1024);
        drop(server); // immediately close the write end

        let mut io = TokioIo::new(client);
        let err = poll_fn(|cx| io.poll_read(cx, &mut [])).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let mut buf = [0u8; 64];
        let status = poll_fn(|cx| io.poll_read(cx, &mut buf)).await.unwrap();
        assert_eq!(status, ReadStatus::Eof);
    }

    #[tokio::test]
    async fn tokio_io_write_and_flush() {
        use std::future::poll_fn;
        use tokio::io::AsyncReadExt;

        let (client, mut server) = tokio::io::duplex(1024);
        let mut io = TokioIo::new(client);

        assert_eq!(poll_fn(|cx| io.poll_write(cx, &[])).await.unwrap(), 0);

        let data = b"tokio io test";
        let n = poll_fn(|cx| io.poll_write(cx, data)).await.unwrap();
        assert_eq!(n, data.len());

        poll_fn(|cx| io.poll_flush(cx)).await.unwrap();

        let mut buf = vec![0u8; data.len()];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, data);
    }

    #[tokio::test]
    async fn tokio_io_shutdown_closes_write() {
        use std::future::poll_fn;
        use tokio::io::AsyncReadExt;

        let (client, mut server) = tokio::io::duplex(1024);
        let mut io = TokioIo::new(client);

        poll_fn(|cx| io.poll_shutdown(cx)).await.unwrap();

        // Server should see EOF
        let mut buf = [0u8; 1];
        let n = server.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    }

    // ── ConnectorLocal connect_bound IPv6 path ──────────────────────────────

    #[tokio::test]
    async fn connector_connect_bound_works_local() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connector = TcpConnector;
        let stream = <TcpConnector as crate::runtime::ConnectorLocal>::connect_bound(
            &connector,
            addr,
            "127.0.0.1".parse().unwrap(),
            crate::runtime::transport::test_lifetime(),
        )
        .await
        .unwrap();
        assert!(stream.stream.inner().peer_addr().is_ok());
    }

    // ── TokioSleep ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn tokio_sleep_completes() {
        use crate::runtime::RuntimeCompletion;
        let start = std::time::Instant::now();
        <TokioRuntime as RuntimeCompletion>::sleep(Duration::from_millis(20)).await;
        assert!(start.elapsed() >= Duration::from_millis(20));
    }

    // ── DefaultResolver resolve ────────────────────────────────────────

    #[tokio::test]
    async fn default_resolver_preserves_port() {
        use crate::runtime::{Resolve, ResolveRequest};
        let resolver = DefaultResolver;
        let addrs = resolver
            .resolve(ResolveRequest::new("localhost", 80))
            .drive::<TokioRuntime>()
            .await
            .unwrap();
        assert!(!addrs.is_empty());
        for addr in &addrs {
            assert_eq!(addr.port(), 80);
        }
    }

    // ── ConnectorLocal connect_bound IPv6 path ─────────────────────────────

    #[tokio::test]
    async fn connector_connect_bound_ipv6() {
        // Bind a listener on IPv6 loopback
        let listener = match tokio::net::TcpListener::bind("[::1]:0").await {
            Ok(l) => l,
            Err(_) => return, // Skip if IPv6 not available
        };
        let addr = listener.local_addr().unwrap();
        let connector = TcpConnector;
        let stream = <TcpConnector as crate::runtime::ConnectorLocal>::connect_bound(
            &connector,
            addr,
            "::1".parse().unwrap(),
            crate::runtime::transport::test_lifetime(),
        )
        .await
        .unwrap();
        assert!(stream.stream.inner().peer_addr().is_ok());
        assert!(stream.stream.inner().peer_addr().unwrap().is_ipv6());
    }

    // ── ConnectorSend connect_bound IPv6 path ─────────────────────────

    #[tokio::test]
    async fn connector_send_connect_bound_ipv6() {
        // Bind a listener on IPv6 loopback
        let listener = match tokio::net::TcpListener::bind("[::1]:0").await {
            Ok(l) => l,
            Err(_) => return, // Skip if IPv6 not available
        };
        let addr = listener.local_addr().unwrap();
        let connector = TcpConnector;
        let stream = <TcpConnector as crate::runtime::ConnectorSend>::connect_bound(
            &connector,
            addr,
            "::1".parse().unwrap(),
            crate::runtime::transport::test_lifetime(),
        )
        .await
        .unwrap();
        assert!(stream.stream.inner().peer_addr().is_ok());
        assert!(stream.stream.inner().peer_addr().unwrap().is_ipv6());
    }
}
