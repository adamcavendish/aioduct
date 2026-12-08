//! Physical H1 transport responsibility, independent of HTTP and channel owners.

use std::{
    cell::RefCell,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
};

use super::{ConnectionObservationOwner, Instant, Interest, LocalConnectionObservationOwner};
use crate::AioductError;

trait Receiver {
    fn closed(&self, error: Option<AioductError>, at: Instant);
    fn detached(&self, at: Instant);
}

impl Receiver for ConnectionObservationOwner {
    fn closed(&self, error: Option<AioductError>, at: Instant) {
        self.closed_at(error, at);
    }

    fn detached(&self, at: Instant) {
        self.detached_at(at);
    }
}

impl Receiver for LocalConnectionObservationOwner {
    fn closed(&self, error: Option<AioductError>, at: Instant) {
        self.closed_at(error, at);
    }

    fn detached(&self, at: Instant) {
        self.detached_at(at);
    }
}

// Only the HTTP/1 driver and its I/O wrapper hold this observation state.
// Normal shutdown can drop the I/O before the driver returns. An upgrade
// can keep it alive after the driver returns. Physical capacity is accounted
// for separately by the scheduler and connector receipt.
struct State<R: Receiver> {
    receiver: Option<R>,
    phase: Phase,
    driver_error: Option<AioductError>,
}

enum Phase {
    Handshaking,
    Established,
    DriverFinished,
}

impl<R: Receiver> State<R> {
    fn new(receiver: R) -> Self {
        Self {
            receiver: Some(receiver),
            phase: Phase::Handshaking,
            driver_error: None,
        }
    }

    fn established(&mut self) {
        self.phase = Phase::Established;
    }

    fn driver_ended(&mut self, error: Option<AioductError>) {
        self.phase = Phase::DriverFinished;
        if self.driver_error.is_none() {
            self.driver_error = error;
        }
    }
}

impl<R: Receiver> Drop for State<R> {
    fn drop(&mut self) {
        let Some(receiver) = self.receiver.take() else {
            return;
        };
        match self.phase {
            Phase::Handshaking => {}
            Phase::Established => receiver.detached(Instant::now()),
            Phase::DriverFinished => receiver.closed(self.driver_error.take(), Instant::now()),
        }
    }
}

#[derive(Clone)]
pub(crate) struct SendTransportObservation(
    Arc<parking_lot::Mutex<State<ConnectionObservationOwner>>>,
);
impl SendTransportObservation {
    pub(crate) fn new(owner: &ConnectionObservationOwner) -> Option<Self> {
        owner
            .interest()
            .contains(Interest::CONNECTION_LIFECYCLE)
            .then(|| Self(Arc::new(parking_lot::Mutex::new(State::new(owner.clone())))))
    }

    pub(crate) fn established(&self) {
        self.0.lock().established();
    }

    pub(crate) fn driver_ended(&self, error: Option<AioductError>) {
        self.0.lock().driver_ended(error);
    }
}

#[derive(Clone)]
pub(crate) struct LocalTransportObservation(Rc<RefCell<State<LocalConnectionObservationOwner>>>);
impl LocalTransportObservation {
    pub(crate) fn new(owner: &LocalConnectionObservationOwner) -> Option<Self> {
        owner
            .interest()
            .contains(Interest::CONNECTION_LIFECYCLE)
            .then(|| Self(Rc::new(RefCell::new(State::new(owner.clone())))))
    }

    pub(crate) fn established(&self) {
        self.0.borrow_mut().established();
    }

    pub(crate) fn driver_ended(&self, error: Option<AioductError>) {
        self.0.borrow_mut().driver_ended(error);
    }
}

/// The observation follows the wrapped I/O through a successful handoff.
/// Fields drop in declaration order so the I/O is released first.
pub(crate) struct ObservedIo<T, R> {
    inner: T,
    _observation: R,
}

impl<T, R> ObservedIo<T, R> {
    pub(crate) fn new(inner: T, observation: R) -> Self {
        Self {
            inner,
            _observation: observation,
        }
    }
}

impl<T: hyper::rt::Read + Unpin, R: Unpin> hyper::rt::Read for ObservedIo<T, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: hyper::rt::Write + Unpin, R: Unpin> hyper::rt::Write for ObservedIo<T, R> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }
}

#[cfg(test)]
mod tests {
    use super::{Instant, ObservedIo, Receiver, State};
    use crate::AioductError;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Clone)]
    struct TestReceiver(Rc<RefCell<Vec<&'static str>>>);

    impl Receiver for TestReceiver {
        fn closed(&self, _error: Option<AioductError>, _at: Instant) {
            self.0.borrow_mut().push("closed");
        }

        fn detached(&self, _at: Instant) {
            self.0.borrow_mut().push("detached");
        }
    }

    #[test]
    fn clean_shutdown_and_upgrade_report_close_after_both_owners_finish() {
        for io_first in [true, false] {
            let events = Rc::new(RefCell::new(Vec::new()));
            let driver = Rc::new(RefCell::new(State::new(TestReceiver(events.clone()))));
            driver.borrow_mut().established();
            let mut io = Some(ObservedIo::new((), driver.clone()));
            if io_first {
                drop(io.take());
            }
            assert!(events.borrow().is_empty());
            driver.borrow_mut().driver_ended(None);
            drop(driver);
            if io.is_some() {
                assert!(events.borrow().is_empty());
            }
            drop(io);
            assert_eq!(*events.borrow(), ["closed"]);
        }
    }

    #[test]
    fn cancellation_only_detaches_an_established_connection() {
        let events = Rc::new(RefCell::new(Vec::new()));
        drop(State::new(TestReceiver(events.clone())));
        assert!(events.borrow().is_empty());
        let mut established = State::new(TestReceiver(events.clone()));
        established.established();
        drop(established);
        assert_eq!(*events.borrow(), ["detached"]);
    }

    #[test]
    fn driver_error_waits_for_the_managed_io_owner() {
        let events = Rc::new(RefCell::new(Vec::new()));
        let driver = Rc::new(RefCell::new(State::new(TestReceiver(events.clone()))));
        driver.borrow_mut().established();
        let io = ObservedIo::new((), driver.clone());
        driver
            .borrow_mut()
            .driver_ended(Some(AioductError::Other("driver failed".into())));
        drop(driver);
        assert!(events.borrow().is_empty());
        drop(io);
        assert_eq!(*events.borrow(), ["closed"]);
    }
}
