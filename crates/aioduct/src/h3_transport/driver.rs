//! On the pinned upstream Quinn revision, creating a client endpoint or starting
//! one outbound connection synchronously submits its driver to Runtime::spawn.
//! Capture that submission on the calling thread before delegating to the executor.
//! The pool's receipt owns neither the transport nor the executor task.
use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Instant;

use event_listener::Event;

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

#[derive(Debug)]
pub(crate) enum DriverExit {
    Finished(Option<quinn::ConnectionError>),
    Io(Arc<io::Error>),
    EndpointLost(Arc<Self>),
    Stopped,
}

impl std::fmt::Display for DriverExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Finished(Some(reason)) => write!(f, "QUIC connection closed: {reason}"),
            Self::Finished(None) => f.write_str("QUIC driver finished"),
            Self::Io(error) => write!(f, "QUIC driver I/O error: {error}"),
            Self::EndpointLost(error) => write!(f, "QUIC endpoint driver stopped: {error}"),
            Self::Stopped => f.write_str("QUIC driver stopped before completion"),
        }
    }
}

impl std::error::Error for DriverExit {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Finished(Some(reason)) => Some(reason),
            Self::Io(error) => Some(error.as_ref()),
            Self::EndpointLost(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Driver(Arc<State>);

#[derive(Debug, Default)]
struct State {
    endpoint: Option<Driver>,
    connection: OnceLock<Weak<quinn::Connection>>,
    close_reason: OnceLock<quinn::ConnectionError>,
    exit: OnceLock<Arc<DriverExit>>,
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

    pub(super) fn established(&self, connection: &Arc<quinn::Connection>) {
        let _ = self.0.connection.set(Arc::downgrade(connection));
    }

    /// The H3 driver may finish and drop its handle before QUIC finishes draining.
    pub(super) fn remember_close(&self, connection: &quinn::Connection) {
        if let Some(reason) = connection.close_reason() {
            let _ = self.0.close_reason.set(reason);
        }
    }

    pub(crate) fn outcome(&self) -> Option<Arc<DriverExit>> {
        if let Some(exit) = self.0.exit.get() {
            return Some(exit.clone());
        }
        let endpoint = self.0.endpoint.as_ref()?.0.exit.get()?;
        if matches!(**endpoint, DriverExit::Finished(_)) {
            return None;
        }
        Some(
            self.0
                .exit
                .get_or_init(|| Arc::new(DriverExit::EndpointLost(endpoint.clone())))
                .clone(),
        )
    }

    pub(crate) async fn terminated(&self) -> Arc<DriverExit> {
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

    pub(crate) async fn disposed(&self) {
        self.wait_for(&self.0.disposed).await;
    }

    pub(super) async fn handles_disposed(&self) {
        self.wait_for(&self.0.handles_gone).await;
    }

    async fn wait_for(&self, flag: &AtomicBool) {
        while !flag.load(Ordering::Acquire) {
            let changed = self.0.changed.listen();
            if flag.load(Ordering::Acquire) {
                return;
            }
            changed.await;
        }
    }

    fn record(&self, exit: DriverExit) {
        // Quinn may still hold a transport lock here. Persist before it wakes
        // ordinary stream waiters, and notify observers after the driver poll.
        let _ = self.0.exit.set(Arc::new(exit));
    }

    fn finished(&self) {
        if self.outcome().is_none() {
            let reason = self
                .0
                .connection
                .get()
                .and_then(Weak::upgrade)
                .and_then(|c| c.close_reason())
                .or_else(|| self.0.close_reason.get().cloned());
            self.record(DriverExit::Finished(reason));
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

struct Submission {
    runtime: usize,
    tasks: RefCell<Vec<Task>>,
}

scoped_tls::scoped_thread_local!(static CONSTRUCTING: Submission);
scoped_tls::scoped_thread_local!(static POLLING: Driver);

/// Quinn consumes the original I/O error inside its spawned future. Save that
/// error at the UDP boundary. Endpoint stateless writes are best-effort and
/// must never terminate a connection sharing the same socket.
#[derive(Clone, Copy)]
pub(super) enum SocketOperation {
    Send,
    Writable,
    Receive,
}

impl SocketOperation {
    pub(super) fn record(self, error: io::Error) -> io::Error {
        // Failed readiness is fatal. Quinn retries a blocked send and ignores
        // ICMP connection resets on receive.
        if matches!(
            (self, error.kind()),
            (Self::Send, io::ErrorKind::WouldBlock)
                | (Self::Receive, io::ErrorKind::ConnectionReset)
        ) || !POLLING.is_set()
        {
            return error;
        }
        POLLING.with(|driver| {
            let is_endpoint = driver.0.endpoint.is_none();
            if is_endpoint != matches!(self, Self::Receive) {
                return error;
            }
            let error = Arc::new(error);
            driver.record(DriverExit::Io(error.clone()));
            match error.raw_os_error() {
                Some(errno) => io::Error::from_raw_os_error(errno),
                None => io::Error::new(error.kind(), error),
            }
        })
    }
}

struct DriverTask {
    future: Option<Task>,
    driver: Driver,
}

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

impl Drop for DriverTask {
    fn drop(&mut self) {
        if self.future.is_some() {
            if self.driver.outcome().is_none() {
                self.driver.record(DriverExit::Stopped);
            }
            self.dispose();
        }
    }
}

#[derive(Debug)]
pub(super) struct DriverRuntime {
    pub(super) inner: Arc<dyn quinn::Runtime>,
    #[cfg(test)]
    pub(super) server: bool,
}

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

#[cfg(all(test, feature = "tokio"))]
mod tests;
