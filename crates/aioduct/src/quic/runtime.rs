//! Runtime adapter bridging aioduct's [`RuntimePoll`] to the internal
//! `quinn-proto` QUIC endpoint and connection drivers.

#![forbid(unsafe_code)]

#[cfg(feature = "tokio")]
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
use std::time::Instant;

#[cfg(all(feature = "http3", feature = "rustls"))]
use super::udp::wrap_h3_udp_socket;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::udp_api::H3UdpSocket;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::RuntimePoll;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::time::SleepUntil;

/// Returns `true` when `R` is `TokioRuntime`.
///
/// Centralizes runtime dispatch so QUIC UDP wrapping, blocking binds, and
/// shared-endpoint preconditions never sniff an ambient Tokio handle when
/// running on `SmolRuntime` or a custom [`RuntimePoll`].
#[cfg(feature = "tokio")]
#[inline]
pub(super) fn is_tokio_runtime<R: RuntimePoll>() -> bool {
    TypeId::of::<R>() == TypeId::of::<crate::runtime::TokioRuntime>()
}

/// Run a blocking exclusive UDP socket bind on the appropriate blocking pool
/// for runtime `R`.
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

/// Type-erased `Send` unit future crossing the object-safe [`QuicRuntime`] and
/// attached connection-driver task seams.
pub(crate) type BoxUnitFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Object-safe runtime interface consumed by [`QuicEndpoint`](super::QuicEndpoint)
/// and per-connection QUIC drivers so `HttpEngineCore` stays non-generic over `R`.
pub(crate) trait QuicRuntime: fmt::Debug + Send + Sync + 'static {
    /// Return the current monotonic instant for QUIC timers and loss detection.
    fn now(&self) -> Instant;

    /// Create a future completing at or after `deadline`.
    fn sleep_until(&self, deadline: Instant) -> BoxUnitFuture;

    /// Spawn a background QUIC driver task onto the executor.
    fn spawn(&self, future: BoxUnitFuture);

    /// Verify that spawning a shared endpoint driver in the current thread
    /// context is valid for this runtime.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn ensure_spawn_context(&self) -> io::Result<()> {
        Ok(())
    }

    /// Wrap a standard OS [`UdpSocket`] into a runtime-native [`H3UdpSocket`].
    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Box<dyn H3UdpSocket>>;
}

/// Zero-sized [`QuicRuntime`] implementation delegating to any [`RuntimePoll`].
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) struct RuntimePollQuic<R: RuntimePoll>(PhantomData<fn() -> R>);

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimePoll> RuntimePollQuic<R> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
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
    fn now(&self) -> Instant {
        R::now()
    }

    fn sleep_until(&self, deadline: Instant) -> BoxUnitFuture {
        Box::pin(SleepUntil::<R>::new(deadline))
    }

    fn spawn(&self, future: BoxUnitFuture) {
        R::spawn_send(future);
    }

    fn ensure_spawn_context(&self) -> io::Result<()> {
        #[cfg(feature = "tokio")]
        if is_tokio_runtime::<R>() && tokio::runtime::Handle::try_current().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP/3 shared endpoint on TokioRuntime must be built inside a Tokio runtime",
            ));
        }
        Ok(())
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Box<dyn H3UdpSocket>> {
        wrap_h3_udp_socket::<R>(socket)
    }
}
