use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::{Resolve, TransportLifetime};
use crate::core::time::MonoTime;
use crate::mode::{ExecutionMode, SendMode};

/// Scheduling and default DNS resolution for native runtimes.
///
/// Spawning is split into [`RuntimeLocal`] and [`RuntimePoll`] to prevent
/// runtime-inappropriate spawn calls from compiling.
pub trait RuntimeCompletion: 'static {
    /// Execution mode associating this runtime with `Send` or thread-local
    /// resolution carriers.
    ///
    /// Poll-based runtimes (`TokioRuntime`, `SmolRuntime`) set [`SendMode`]
    /// (requiring a `Send` [`Self::Sleep`] future), while thread-local
    /// completion runtimes (`CompioRuntime`) set
    /// [`LocalMode`](crate::mode::LocalMode).
    type Mode: ExecutionMode + crate::mode::sealed::RuntimeSleepMode<Self::Sleep>;

    /// A sleep future returned by the runtime.
    type Sleep: Future<Output = ()>;

    /// Return the current monotonic timestamp on this runtime's clock.
    ///
    /// Implementations must return monotonically nondecreasing [`MonoTime`]
    /// values on the exact same timeline used by [`Self::sleep`] and
    /// [`Self::sleep_until`]. Real OS-backed runtimes can anchor a process-wide
    /// epoch once (for example `MonoTime::ZERO.saturating_add(origin.elapsed())`),
    /// while deterministic or virtual-clock runtimes can advance [`MonoTime`]
    /// directly without touching [`std::time::Instant`]. Callers must derive
    /// deadlines passed to [`Self::sleep_until`] from `Self::now()`.
    fn now() -> MonoTime;

    /// Return the current UTC wall-clock time on this runtime's clock.
    ///
    /// Used for calendar-time protocol semantics such as HTTP-date parsing
    /// (`Date`, `Expires`, `Retry-After` HTTP-dates, `Last-Modified` skew
    /// checks) and cookie `Expires` / `Max-Age` calculations.
    ///
    /// Unlike [`Self::now`], wall-clock time is not guaranteed to be monotonic
    /// and may jump forward or backward. Built-in native runtimes delegate to
    /// [`SystemTime::now`]; deterministic or virtual-clock runtimes can supply
    /// a controlled wall clock independently of or in lockstep with
    /// [`Self::now`].
    fn system_time() -> SystemTime;

    /// Sleep for the given duration on this runtime's clock.
    ///
    /// A `Duration::ZERO` sleep must complete promptly without stalling.
    /// Large or overflowing durations (such as [`Duration::MAX`]) must not
    /// panic; implementations should clamp or park safely instead.
    fn sleep(duration: Duration) -> Self::Sleep;

    /// Sleep until an absolute monotonic `deadline` on this runtime's clock.
    ///
    /// Deadlines at or before `Self::now()` must complete promptly without
    /// stalling. Deadlines near [`MonoTime::MAX`] must not panic;
    /// implementations should clamp or park safely instead.
    ///
    /// Implementations whose underlying timer only accepts a relative duration
    /// can delegate to
    /// `Self::sleep(deadline.saturating_duration_since(Self::now()))`.
    fn sleep_until(deadline: MonoTime) -> Self::Sleep;

    /// Return the resolver used when the builder has no explicit resolver.
    ///
    /// Built-in runtimes use their own DNS adapters. Custom runtimes inherit
    /// the executor-independent system resolver when a native runtime feature
    /// is enabled. Return `None` to require an explicit resolver for hostnames.
    fn default_resolver() -> Option<Arc<dyn Resolve>> {
        #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
        {
            Some(Arc::new(super::SystemResolver))
        }
        #[cfg(not(any(feature = "tokio", feature = "smol", feature = "compio")))]
        {
            None
        }
    }

    /// Run a future to completion on a new runtime instance.
    ///
    /// Creates a single-threaded runtime and blocks the current thread until
    /// the future completes. Used by the blocking client wrapper.
    fn block_on<F: Future>(future: F) -> Result<F::Output, crate::error::AioductError>;
}

/// Runtime support for the blocking client, with a persistent connection-driving session.
pub trait BlockingRuntime: RuntimeCompletion {
    /// Cloneable handle to the runtime session owned by a blocking client.
    type Session: Clone + 'static;

    /// Create a session that remains alive across blocking calls.
    fn new_session() -> Result<Self::Session, crate::error::AioductError>;

    /// Drive one future on the session. Calls for a session must be serialized.
    fn block_on_session<F: Future>(
        session: &Self::Session,
        future: F,
    ) -> Result<F::Output, crate::error::AioductError>;
}

/// Thread-local spawning for completion-based runtimes (compio).
///
/// The spawned future does **not** need to be `Send` — it will never migrate
/// between threads. This is the natural model for io_uring/IOCP and
/// single-threaded environments.
///
/// Poll-based runtimes (tokio, smol) do **not** implement this trait;
/// use [`RuntimePoll::spawn_send`] instead.
pub trait RuntimeLocal: RuntimeCompletion {
    /// Spawn a `!Send` future on the current thread's event loop.
    fn spawn_local<F: Future<Output = ()> + 'static>(future: F);
}

/// Poll-based runtime superset — work-stealing, `Send` futures.
///
/// Runtimes that support migrating tasks between worker threads (tokio, smol)
/// implement this trait in addition to [`RuntimeCompletion`], setting
/// [`RuntimeCompletion::Mode`] to [`SendMode`] and providing a `Send`
/// [`RuntimeCompletion::Sleep`] future.
pub trait RuntimePoll: RuntimeCompletion<Mode = SendMode, Sleep: Send> + Send + Sync {
    /// Spawn a `Send` future that can be stolen by any worker thread.
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F);
}

/// Post-connection socket configuration (keepalive, fast open, device binding).
///
/// Implemented per-runtime on stream adapter types (`TokioIo`, `SmolIo`, etc.).
/// Used by [`HttpEngine`](crate::HttpEngine) to apply socket options after
/// connection establishment.
pub trait SocketConfig {
    /// Configure TCP keepalive on this stream.
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()>;

    /// Enable TCP Fast Open (RFC 7413) on this stream.
    fn set_fast_open(&self) -> io::Result<()> {
        Ok(())
    }

    /// Bind this stream to a network interface (Linux only).
    #[cfg(target_os = "linux")]
    fn bind_device(&self, _interface: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface binding not supported by this connector",
        ))
    }
}

/// Produces raw byte streams from resolved socket addresses.
///
/// No `Send`/`Sync` bounds — compio connectors are legitimately `!Send`
/// because `compio_net::TcpStream` is tied to the thread-local event loop.
/// For poll-based runtimes (tokio, smol), implement [`ConnectorSend`] instead
/// which guarantees `Send` futures.
#[allow(async_fn_in_trait)]
pub trait ConnectorLocal: 'static {
    /// The byte stream type used for HTTP framing and upgraded tunnels.
    type Stream: crate::io::PollRead + crate::io::PollWrite + Unpin + SocketConfig + 'static;

    /// Establish a connection to a pre-resolved socket address. Transfer the supplied
    /// [`TransportLifetime`] to the owner responsible for disposal.
    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream>;

    /// Connect while binding to a specific local IP address.
    async fn connect_bound(
        &self,
        _addr: SocketAddr,
        _local: std::net::IpAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        lifetime.finish(Ok(()));
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "connect_bound not supported by this connector",
        ))
    }
}

/// `Send`-safe connector for poll-based runtimes (tokio, smol).
///
/// Same interface as [`ConnectorLocal`] but with `Send` futures. This is the trait
/// used by [`HttpEngine`](crate::HttpEngine) and the tower connector layer.
/// Completion-based runtimes (compio) implement only [`ConnectorLocal`].
pub trait ConnectorSend: Clone + Send + Sync + 'static {
    /// The byte stream type used for HTTP framing and upgraded tunnels.
    type Stream: crate::io::PollRead + crate::io::PollWrite + Send + Unpin + SocketConfig + 'static;

    /// Establish a connection to a pre-resolved socket address. Transfer the supplied
    /// [`TransportLifetime`] to the owner responsible for disposal.
    fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send;

    /// Connect while binding to a specific local IP address.
    fn connect_bound(
        &self,
        _addr: SocketAddr,
        _local: std::net::IpAddr,
        lifetime: TransportLifetime,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        async move {
            lifetime.finish(Ok(()));
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "connect_bound not supported by this connector",
            ))
        }
    }
}
