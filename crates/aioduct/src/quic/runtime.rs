//! Runtime adapters bridging aioduct's [`RuntimePoll`] and [`RuntimeLocal`] to
//! the thin Poll and Completion I/O shells driving the Sans-IO QUIC core.

#![forbid(unsafe_code)]

#[cfg(all(
    any(feature = "tokio", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
use std::any::TypeId;
use std::fmt;
use std::future::Future;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::io;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::marker::PhantomData;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::net::UdpSocket;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(all(feature = "http3", feature = "rustls"))]
use super::endpoint::LocalUdpSocket;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::udp::{wrap_async_io_udp_socket, wrap_h3_udp_socket};
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::udp_api::H3UdpSocket;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::clock::LazyMonoClock;
use crate::core::time::MonoTime;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::{RuntimeLocal, RuntimePoll};

/// Private bridge quarantining `quinn-proto`'s `std::time::Instant`
/// timestamps strictly to the `quinn-proto` FFI boundary while `crate::quic`
/// operates exclusively on [`MonoTime`].
///
/// Precomputes the remaining host `Instant` span once on anchor and caps
/// translated offsets at half that span (`self.max_delta`), reserving the
/// entire upper half as headroom below host `Instant::MAX` so `quinn-proto`'s
/// unchecked `now + duration` timer arithmetic (`idle`, `3 * PTO`,
/// `pto_base * 2^16`, `keep_alive`, MTUD) never overflows on synthetic
/// multi-century jumps.
#[derive(Clone, Copy, Debug)]
pub(super) struct QuinnInstantBridge {
    base: Instant,
    origin: MonoTime,
    max_delta: Duration,
    ceiling: Instant,
}

impl QuinnInstantBridge {
    /// Anchor a new bridge pairing `origin` with the current host monotonic
    /// [`Instant`].
    #[inline]
    pub(super) fn new(origin: MonoTime) -> Self {
        let base = Instant::now();
        let max_span = max_representable_instant_span(base);
        let max_delta = max_span / 2;
        let ceiling = base.checked_add(max_delta).unwrap_or(base);
        Self {
            base,
            origin,
            max_delta,
            ceiling,
        }
    }

    /// Maximum relative offset from `origin` mapped losslessly before
    /// saturating at `self.ceiling`.
    #[cfg(all(test, feature = "http3", feature = "rustls"))]
    #[inline]
    pub(super) fn max_delta(self) -> Duration {
        self.max_delta
    }

    /// Returns `true` when an idle endpoint has drifted far enough forward
    /// (more than half of `self.max_delta`) that it should re-anchor its
    /// bridge and `quinn_proto::Endpoint` so newly created connections start
    /// with ample lossless lifetime remaining.
    ///
    /// Samples slightly behind `self.origin` (possible when two threads read
    /// `runtime.now()` concurrently before locking `EndpointCore`) deliberately
    /// return `false` so normal multi-threaded scheduling never triggers
    /// spurious `Endpoint` reconstruction or resets `last_stateless_reset`.
    #[inline]
    pub(super) fn should_reanchor(self, now: MonoTime) -> bool {
        now > self.origin
            && now
                .checked_duration_since(self.origin)
                .is_none_or(|delta| delta > self.max_delta / 2)
    }

    /// Map a [`MonoTime`] onto `quinn-proto`'s host [`Instant`] coordinate
    /// system, returning `(instant, saturated)`.
    ///
    /// Preserves exact relative offsets in O(1) while saturating monotonically
    /// at `self.ceiling` (retaining `>= self.max_delta` headroom below host
    /// `Instant::MAX`) on multi-century synthetic jumps.
    #[inline]
    pub(super) fn to_quinn_checked(self, now: MonoTime) -> (Instant, bool) {
        if now <= self.origin {
            return (self.base, false);
        }
        match now.checked_duration_since(self.origin) {
            Some(delta) if delta <= self.max_delta => match self.base.checked_add(delta) {
                Some(instant) => (instant, false),
                None => (self.ceiling, true),
            },
            _ => (self.ceiling, true),
        }
    }

    /// Map a [`MonoTime`] onto `quinn-proto`'s host [`Instant`] coordinate
    /// system, preserving relative offsets and saturating monotonically on
    /// multi-century synthetic jumps.
    #[inline]
    pub(super) fn to_quinn(self, now: MonoTime) -> Instant {
        self.to_quinn_checked(now).0
    }

    /// Map a `quinn-proto` deadline [`Instant`] back onto the caller's
    /// [`MonoTime`] timeline, returning `None` if it lies beyond
    /// [`MonoTime::MAX`].
    #[inline]
    pub(super) fn to_mono_checked(self, instant: Instant) -> Option<MonoTime> {
        self.origin
            .checked_add(instant.saturating_duration_since(self.base))
    }
}

/// Compute the largest [`Duration`] `d <= Duration::MAX` such that
/// `base.checked_add(d)` succeeds on the current platform.
#[inline]
fn max_representable_instant_span(base: Instant) -> Duration {
    if base.checked_add(Duration::MAX).is_some() {
        return Duration::MAX;
    }
    let mut lo = Duration::ZERO;
    let mut hi = Duration::MAX;
    for _ in 0..96 {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        if mid == lo {
            break;
        }
        if base.checked_add(mid).is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Returns `true` when `R` is `TokioRuntime`.
///
/// Centralizes runtime dispatch so QUIC UDP wrapping, blocking binds, and
/// shared-endpoint preconditions never sniff an ambient Tokio handle when
/// running on `SmolRuntime` or a custom [`RuntimePoll`].
#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
#[inline]
pub(super) fn is_tokio_runtime<R: RuntimePoll>() -> bool {
    TypeId::of::<R>() == TypeId::of::<crate::runtime::TokioRuntime>()
}

/// Returns `true` when `R` is `CompioRuntime`.
///
/// Centralizes local runtime dispatch so native `compio_net::UdpSocket`
/// wrapping and blocking binds never sniff an ambient Compio runtime when
/// running on a custom [`RuntimeLocal`] (or test local runtime).
#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
#[inline]
pub(super) fn is_compio_runtime<R: RuntimeLocal>() -> bool {
    TypeId::of::<R>() == TypeId::of::<crate::runtime::CompioRuntime>()
}

/// Run a blocking exclusive UDP socket bind on the appropriate blocking pool
/// for poll runtime `R`.
///
/// Only dispatches onto Tokio's blocking pool when `R` itself is `TokioRuntime`
/// (never sniffing an ambient Tokio handle under `SmolRuntime` or a custom
/// [`RuntimePoll`]). Tokio's blocking pool enters the runtime context for custom
/// factories calling `wrap_h3_udp_socket::<TokioRuntime>`.
#[cfg(all(feature = "http3", feature = "rustls"))]
#[cfg_attr(not(feature = "tokio"), allow(clippy::extra_unused_type_parameters))]
pub(crate) async fn spawn_blocking_bind<R: RuntimePoll, T: Send + 'static>(
    bind: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    #[cfg(feature = "tokio")]
    if is_tokio_runtime::<R>() {
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP/3 exclusive bind on TokioRuntime requires an active Tokio runtime",
            )
        })?;
        return handle.spawn_blocking(bind).await.map_err(io::Error::other);
    }
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    {
        Ok(blocking::unblock(bind).await)
    }
    #[cfg(not(any(feature = "tokio", feature = "smol", feature = "compio")))]
    {
        let (send, receive) = futures_channel::oneshot::channel();
        std::thread::Builder::new().spawn(move || {
            let _ = send.send(bind());
        })?;
        receive.await.map_err(io::Error::other)
    }
}

/// Run a blocking exclusive UDP socket bind on the appropriate blocking pool
/// for local runtime `R`.
///
/// Dispatches onto `compio_runtime::spawn_blocking` when `R` is `CompioRuntime`
/// (guarded with `Runtime::try_with_current` so out-of-runtime calls return
/// `Unsupported` instead of panicking), and `blocking::unblock` otherwise.
#[cfg(all(feature = "http3", feature = "rustls"))]
#[cfg_attr(not(feature = "compio"), allow(clippy::extra_unused_type_parameters))]
#[allow(dead_code)] // Consumed by thread-local HTTP/3 endpoints and local QUIC unit tests.
pub(crate) async fn spawn_blocking_bind_local<R: RuntimeLocal, T: Send + 'static>(
    bind: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    #[cfg(feature = "compio")]
    if is_compio_runtime::<R>() {
        let join = compio_runtime::Runtime::try_with_current(|rt| rt.spawn_blocking(bind))
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "HTTP/3 exclusive bind on CompioRuntime requires an active Compio runtime",
                )
            })?;
        return join
            .await
            .map_err(|_| io::Error::other("HTTP/3 blocking bind task panicked"));
    }
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    {
        Ok(blocking::unblock(bind).await)
    }
    #[cfg(not(any(feature = "tokio", feature = "smol", feature = "compio")))]
    {
        let (send, receive) = futures_channel::oneshot::channel();
        std::thread::Builder::new().spawn(move || {
            let _ = send.send(bind());
        })?;
        receive.await.map_err(io::Error::other)
    }
}

/// Type-erased `Send` unit future crossing the object-safe [`QuicRuntime`] and
/// attached connection-driver task seams.
pub(crate) type BoxUnitFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Type-erased `!Send` unit future crossing the object-safe [`LocalQuicRuntime`]
/// and local attached connection-driver task seams.
#[allow(dead_code)] // Consumed by local QUIC drivers and thread-local HTTP/3 endpoints.
pub(crate) type LocalBoxUnitFuture = Pin<Box<dyn Future<Output = ()>>>;

/// Internal clock-read seam allowing the single [`PollEndpointDriver`](super::endpoint)
/// shell to work with both `Arc<dyn QuicRuntime>` (`Send`) and
/// `Rc<dyn LocalQuicRuntime>` (`!Send`) without duplicating driver loops.
pub(super) trait QuicNow: Unpin {
    fn now(&self) -> MonoTime;
}

impl QuicNow for Arc<dyn QuicRuntime> {
    #[inline]
    fn now(&self) -> MonoTime {
        QuicRuntime::now(self.as_ref())
    }
}

impl QuicNow for Rc<dyn LocalQuicRuntime> {
    #[inline]
    fn now(&self) -> MonoTime {
        LocalQuicRuntime::now(self.as_ref())
    }
}

/// Object-safe `Send` runtime interface consumed by [`QuicEndpoint`](super::QuicEndpoint)
/// and `SendMode` per-connection QUIC I/O shells so `HttpEngineCore` stays
/// non-generic over `R`.
pub(crate) trait QuicRuntime: fmt::Debug + Send + Sync + 'static {
    /// Return the current monotonic time for QUIC timers and loss detection.
    fn now(&self) -> MonoTime;

    /// Create a future completing at or after `deadline`.
    fn sleep_until(&self, deadline: MonoTime) -> BoxUnitFuture;

    /// Spawn a background QUIC driver task onto the executor.
    fn spawn(&self, future: BoxUnitFuture);

    /// Verify that attaching a socket and spawning an endpoint driver in the
    /// current thread context is valid for this runtime.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn ensure_spawn_context(&self) -> io::Result<()> {
        Ok(())
    }

    /// Wrap a standard OS [`UdpSocket`] into a runtime-native [`H3UdpSocket`].
    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Box<dyn H3UdpSocket>>;
}

/// Object-safe `!Send` runtime interface consumed by
/// [`LocalQuicEndpoint`](super::LocalQuicEndpoint) and `LocalMode` QUIC I/O shells.
#[allow(dead_code)] // Consumed by `LocalQuicEndpoint` and thread-local HTTP/3 endpoints.
pub(crate) trait LocalQuicRuntime: fmt::Debug + 'static {
    /// Return the current monotonic time for QUIC timers and loss detection.
    fn now(&self) -> MonoTime;

    /// Create a `!Send` future completing at or after `deadline`.
    fn sleep_until(&self, deadline: MonoTime) -> LocalBoxUnitFuture;

    /// Spawn a `!Send` background QUIC driver task onto the thread-local executor.
    fn spawn_local(&self, future: LocalBoxUnitFuture);

    /// Verify that attaching a socket and spawning an endpoint driver in the
    /// current thread context is valid for this runtime.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn ensure_spawn_context(&self) -> io::Result<()> {
        Ok(())
    }

    /// Wrap a standard OS [`UdpSocket`] into a runtime-native [`LocalUdpSocket`].
    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<LocalUdpSocket>;
}

/// [`QuicRuntime`] implementation delegating to any [`RuntimePoll`] and a
/// shared [`LazyMonoClock`].
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) struct RuntimePollQuic<R: RuntimePoll> {
    clock: LazyMonoClock,
    _runtime: PhantomData<fn() -> R>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimePoll> RuntimePollQuic<R> {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_clock(LazyMonoClock::for_runtime::<R>())
    }

    pub(crate) fn with_clock(clock: LazyMonoClock) -> Self {
        clock.assert_runtime::<R>();
        Self {
            clock,
            _runtime: PhantomData,
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimePoll> fmt::Debug for RuntimePollQuic<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RuntimePollQuic")
            .field(&std::any::type_name::<R>())
            .finish()
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimePoll> QuicRuntime for RuntimePollQuic<R> {
    fn now(&self) -> MonoTime {
        self.clock.now()
    }

    fn sleep_until(&self, deadline: MonoTime) -> BoxUnitFuture {
        Box::pin(self.clock.sleep_until::<R>(deadline))
    }

    fn spawn(&self, future: BoxUnitFuture) {
        R::spawn_send(future);
    }

    fn ensure_spawn_context(&self) -> io::Result<()> {
        #[cfg(feature = "tokio")]
        if is_tokio_runtime::<R>() && tokio::runtime::Handle::try_current().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP/3 endpoint on TokioRuntime requires an active Tokio runtime",
            ));
        }
        Ok(())
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Box<dyn H3UdpSocket>> {
        wrap_h3_udp_socket::<R>(socket)
    }
}

/// [`LocalQuicRuntime`] implementation delegating to any [`RuntimeLocal`] and
/// a shared [`LazyMonoClock`].
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) struct RuntimeLocalQuic<R: RuntimeLocal> {
    clock: LazyMonoClock,
    _runtime: PhantomData<fn() -> R>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimeLocal> RuntimeLocalQuic<R> {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_clock(LazyMonoClock::for_runtime::<R>())
    }

    pub(crate) fn with_clock(clock: LazyMonoClock) -> Self {
        clock.assert_runtime::<R>();
        Self {
            clock,
            _runtime: PhantomData,
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimeLocal> fmt::Debug for RuntimeLocalQuic<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RuntimeLocalQuic")
            .field(&std::any::type_name::<R>())
            .finish()
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimeLocal> LocalQuicRuntime for RuntimeLocalQuic<R> {
    fn now(&self) -> MonoTime {
        self.clock.now()
    }

    fn sleep_until(&self, deadline: MonoTime) -> LocalBoxUnitFuture {
        Box::pin(self.clock.sleep_until::<R>(deadline))
    }

    fn spawn_local(&self, future: LocalBoxUnitFuture) {
        R::spawn_local(future);
    }

    fn ensure_spawn_context(&self) -> io::Result<()> {
        #[cfg(feature = "compio")]
        if is_compio_runtime::<R>() && compio_runtime::Runtime::try_with_current(|_| ()).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP/3 endpoint on CompioRuntime requires an active Compio runtime",
            ));
        }
        Ok(())
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<LocalUdpSocket> {
        #[cfg(feature = "compio")]
        if is_compio_runtime::<R>() {
            return Ok(LocalUdpSocket::Compio(
                super::compio_udp::CompioUdpSocket::from_std(socket)?,
            ));
        }
        Ok(LocalUdpSocket::Poll(Arc::from(wrap_async_io_udp_socket(
            socket,
        )?)))
    }
}
