//! On the pinned upstream Quinn revision, creating a client endpoint or starting
//! one outbound connection synchronously submits its driver to Runtime::spawn.
//! Capture that submission on the calling thread before delegating to the executor.
//! The pool's receipt owns neither the transport nor the executor task.
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::cell::RefCell;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::future::Future;
use std::io;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::task::{Context, Poll};
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::time::Instant;

use event_listener::Event;

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) type DriverReason = quinn::ConnectionError;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) type DriverConnection = quinn::Connection;

#[cfg(not(all(feature = "http3", feature = "rustls")))]
pub(crate) type DriverReason = super::error::MappedConnectionError;
#[cfg(not(all(feature = "http3", feature = "rustls")))]
#[derive(Clone, Debug, Default)]
pub(crate) struct DriverConnection(
    pub(crate) Arc<std::sync::Mutex<Option<super::error::MappedConnectionError>>>,
);
#[cfg(not(all(feature = "http3", feature = "rustls")))]
impl DriverConnection {
    pub(crate) fn close_reason(&self) -> Option<DriverReason> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

#[derive(Debug)]
pub(crate) enum DriverTermination {
    Finished(Option<DriverReason>),
    Io(Arc<io::Error>),
    EndpointLost(Arc<Self>),
    Stopped,
}

#[derive(Clone, Debug)]
pub(crate) struct Driver(Arc<State>);

#[derive(Debug, Default)]
struct State {
    endpoint: Option<Driver>,
    connection: OnceLock<Weak<DriverConnection>>,
    close_reason: OnceLock<DriverReason>,
    exit: OnceLock<Arc<DriverTermination>>,
    disposed: AtomicBool,
    handles_gone: AtomicBool,
    changed: Event,
}

impl Driver {
    pub(super) fn endpoint() -> Self {
        Self(Arc::default())
    }

    pub(super) fn connection(&self) -> Self {
        Self(Arc::new(State {
            endpoint: Some(self.clone()),
            ..State::default()
        }))
    }

    pub(super) fn established(&self, connection: &Arc<DriverConnection>) {
        let _ = self.0.connection.set(Arc::downgrade(connection));
    }

    /// The H3 driver may finish and drop its handle before QUIC finishes draining.
    pub(super) fn remember_close_reason(&self, reason: Option<DriverReason>) {
        if let Some(reason) = reason {
            let _ = self.0.close_reason.set(reason);
        }
    }

    pub(crate) fn outcome(&self) -> Option<Arc<DriverTermination>> {
        if let Some(exit) = self.0.exit.get() {
            return Some(exit.clone());
        }
        let endpoint = self.0.endpoint.as_ref()?.0.exit.get()?;
        if matches!(**endpoint, DriverTermination::Finished(_)) {
            return None;
        }
        Some(
            self.0
                .exit
                .get_or_init(|| Arc::new(DriverTermination::EndpointLost(endpoint.clone())))
                .clone(),
        )
    }

    pub(crate) async fn terminated(&self) -> Arc<DriverTermination> {
        loop {
            if let Some(exit) = self.outcome() {
                return exit;
            }
            let changed = self.0.changed.listen();
            let endpoint = self.0.endpoint.as_ref().map(|ep| ep.0.changed.listen());
            if let Some(exit) = self.outcome() {
                return exit;
            }
            if let Some(endpoint) = endpoint {
                futures_util::future::select(changed, endpoint).await;
            } else {
                changed.await;
            }
        }
    }

    #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
    pub(crate) async fn disposed(&self) {
        self.wait_for(&self.0.disposed).await;
    }

    #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
    pub(super) async fn handles_disposed(&self) {
        self.wait_for(&self.0.handles_gone).await;
    }

    #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
    async fn wait_for(&self, flag: &AtomicBool) {
        while !flag.load(Ordering::Acquire) {
            let changed = self.0.changed.listen();
            if flag.load(Ordering::Acquire) {
                return;
            }
            changed.await;
        }
    }

    fn record(&self, exit: DriverTermination) {
        // Quinn may still hold a transport lock here. Persist before it wakes
        // ordinary stream waiters, and notify observers after the driver poll.
        let _ = self.0.exit.set(Arc::new(exit));
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn record_for_test(&self, exit: DriverTermination) {
        self.record(exit);
    }

    #[cfg(feature = "__fuzz")]
    pub(super) fn finish_for_fuzz(&self) {
        self.finished();
        self.0.changed.notify(usize::MAX);
    }

    #[cfg(feature = "__fuzz")]
    pub(super) fn mark_disposed_for_fuzz(&self) {
        self.0.disposed.store(true, Ordering::Release);
        self.0.changed.notify(usize::MAX);
    }

    #[cfg(feature = "__fuzz")]
    pub(super) fn notify_changed_for_fuzz(&self) {
        self.0.changed.notify(usize::MAX);
    }

    #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
    fn finished(&self) {
        if self.outcome().is_none() {
            let reason = self
                .0
                .connection
                .get()
                .and_then(Weak::upgrade)
                .and_then(|c| c.close_reason())
                .or_else(|| self.0.close_reason.get().cloned());
            self.record(DriverTermination::Finished(reason));
        }
    }
}

/// Held alongside every local QUIC handle that can outlive a driver, including
/// a detached receive stream or stopped() future. Drop the handle first.
#[derive(Debug)]
pub(super) struct HandleOwner {
    pub(super) driver: Driver,
}

impl Drop for HandleOwner {
    fn drop(&mut self) {
        self.driver.0.handles_gone.store(true, Ordering::Release);
        self.driver.0.changed.notify(usize::MAX);
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct Submission {
    runtime: usize,
    tasks: RefCell<Vec<Task>>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
scoped_tls::scoped_thread_local!(static CONSTRUCTING: Submission);
#[cfg(all(feature = "http3", feature = "rustls"))]
scoped_tls::scoped_thread_local!(static POLLING: Driver);

/// Quinn consumes the original I/O error inside its spawned future. Save that
/// error at the UDP boundary. Endpoint stateless writes are best-effort and
/// must never terminate a connection sharing the same socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SocketOperation {
    Send,
    Writable,
    Receive,
}

/// Returns whether a UDP I/O error during `op` on an endpoint or connection
/// driver should be recorded as a fatal driver I/O termination.
pub(super) fn should_record_io(
    is_endpoint: bool,
    op: SocketOperation,
    kind: io::ErrorKind,
) -> bool {
    // Failed readiness is fatal. Quinn retries a blocked send and ignores
    // ICMP connection resets on receive.
    if matches!(
        (op, kind),
        (SocketOperation::Send, io::ErrorKind::WouldBlock)
            | (SocketOperation::Receive, io::ErrorKind::ConnectionReset)
    ) {
        return false;
    }
    is_endpoint == matches!(op, SocketOperation::Receive)
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl SocketOperation {
    pub(super) fn record(self, error: io::Error) -> io::Error {
        if !POLLING.is_set() {
            return error;
        }
        POLLING.with(|driver| {
            let is_endpoint = driver.0.endpoint.is_none();
            if !should_record_io(is_endpoint, self, error.kind()) {
                return error;
            }
            let error = Arc::new(error);
            driver.record(DriverTermination::Io(error.clone()));
            match error.raw_os_error() {
                Some(errno) => io::Error::from_raw_os_error(errno),
                None => io::Error::new(error.kind(), error),
            }
        })
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct DriverTask {
    future: Option<Task>,
    driver: Driver,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl DriverTask {
    fn dispose(&mut self) {
        // An executor may block inside the future's destructor. Wake work
        // waiting on termination now, and release disposal waiters afterwards.
        self.driver.0.changed.notify(usize::MAX);
        drop(self.future.take());
        self.driver.0.disposed.store(true, Ordering::Release);
        self.driver.0.changed.notify(usize::MAX);
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Future for DriverTask {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        let Some(future) = &mut this.future else {
            return Poll::Ready(());
        };
        let result = POLLING.set(&this.driver, || future.as_mut().poll(cx));
        if result.is_ready() {
            this.driver.finished();
            this.dispose();
        }
        result
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Drop for DriverTask {
    fn drop(&mut self) {
        if self.future.is_some() {
            if self.driver.outcome().is_none() {
                self.driver.record(DriverTermination::Stopped);
            }
            self.dispose();
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Debug)]
pub(super) struct DriverRuntime {
    pub(super) inner: Arc<dyn quinn::Runtime>,
    #[cfg(test)]
    pub(super) server: bool,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl DriverRuntime {
    pub(super) fn construct<T, E: From<io::Error>>(
        &self,
        driver: &Driver,
        create: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        // The pointer identifies this live runtime only during the synchronous
        // call. No persistent map or worker-thread affinity is involved.
        let scope = Submission {
            runtime: std::ptr::from_ref(self).addr(),
            tasks: RefCell::default(),
        };
        let result = CONSTRUCTING.set(&scope, create);
        let mut tasks = scope.tasks.into_inner();
        let value = result?;
        let Some(future) = tasks.pop().filter(|_| tasks.is_empty()) else {
            return Err(
                io::Error::other("unexpected Quinn driver submission during construction").into(),
            );
        };
        self.inner.spawn(Box::pin(DriverTask {
            future: Some(future),
            driver: driver.clone(),
        }));
        Ok(value)
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl quinn::Runtime for DriverRuntime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        self.inner.new_timer(at)
    }

    fn now(&self) -> Instant {
        self.inner.now()
    }

    fn spawn(&self, future: Task) {
        if CONSTRUCTING.is_set()
            && CONSTRUCTING.with(|scope| scope.runtime == std::ptr::from_ref(self).addr())
        {
            CONSTRUCTING.with(|scope| scope.tasks.borrow_mut().push(future));
            return;
        }
        // Test peers can also accept incoming connections on this endpoint.
        // Production endpoints have no server config and submit no such tasks.
        #[cfg(test)]
        if self.server {
            self.inner.spawn(future);
            return;
        }
        drop(future);
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        self.inner.wrap_udp_socket(socket)
    }
}

#[cfg(all(test, feature = "tokio", feature = "http3", feature = "rustls"))]
mod tests;
