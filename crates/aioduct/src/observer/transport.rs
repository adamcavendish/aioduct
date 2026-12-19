//! Physical H1 transport responsibility, independent of HTTP and channel owners.

use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use super::{ConnectionObservationOwner, Instant, Interest};
use crate::AioductError;

// Only the HTTP/1 driver and its I/O wrapper hold this observation state.
// Normal shutdown can drop the I/O before the driver returns. An upgrade
// can keep it alive after the driver returns. Physical capacity is accounted
// for separately by the scheduler and connector receipt.
struct State {
    receiver: Option<ConnectionObservationOwner>,
    phase: Phase,
    driver_error: Option<AioductError>,
}

enum Phase {
    Handshaking,
    Established,
    DriverFinished,
}

impl State {
    fn new(receiver: ConnectionObservationOwner) -> Self {
        Self {
            receiver: Some(receiver),
            phase: Phase::Handshaking,
            driver_error: None,
        }
    }

    fn established(&mut self) {
        self.phase = Phase::Established;
    }

    fn driver_ended(&mut self, error: &mut Option<AioductError>) {
        self.phase = Phase::DriverFinished;
        if self.driver_error.is_none() {
            self.driver_error = error.take();
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        let Some(receiver) = self.receiver.take() else {
            return;
        };
        match self.phase {
            Phase::Handshaking => {}
            Phase::Established => receiver.detached_at(Instant::now()),
            Phase::DriverFinished => receiver.closed_at(self.driver_error.take(), Instant::now()),
        }
    }
}

#[derive(Clone)]
pub(crate) struct TransportObservation(Arc<parking_lot::Mutex<State>>);

impl TransportObservation {
    pub(crate) fn new(owner: &ConnectionObservationOwner) -> Option<Self> {
        owner
            .interest()
            .contains(Interest::CONNECTION_LIFECYCLE)
            .then(|| Self(Arc::new(parking_lot::Mutex::new(State::new(owner.clone())))))
    }

    pub(crate) fn established(&self) {
        self.0.lock().established();
    }

    pub(crate) fn driver_ended(&self, mut error: Option<AioductError>) {
        self.0.lock().driver_ended(&mut error);
        drop(error);
    }
}

/// The observation follows the wrapped I/O through a successful handoff.
/// Fields drop in declaration order so the I/O is released first.
pub(crate) struct ObservedIo<T> {
    inner: T,
    _observation: TransportObservation,
}

impl<T> ObservedIo<T> {
    pub(crate) fn new(inner: T, observation: TransportObservation) -> Self {
        Self {
            inner,
            _observation: observation,
        }
    }
}

impl<T: hyper::rt::Read + Unpin> hyper::rt::Read for ObservedIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: hyper::rt::Write + Unpin> hyper::rt::Write for ObservedIo<T> {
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
    use std::sync::{Arc, Mutex};

    use super::{ConnectionObservationOwner, Interest, ObservedIo, TransportObservation};
    use crate::AioductError;
    use crate::observer::{
        ConnectionObservation, ConnectionObservationEvent, NoopRequestObservation, Observer,
        RequestInfo,
    };

    #[derive(Clone, Default)]
    struct TestConnObserver(Arc<Mutex<Vec<&'static str>>>);

    impl Observer for TestConnObserver {
        type Context = ();
        type Observation = NoopRequestObservation;
        type ConnectionObservation = Self;

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (Interest::EMPTY, NoopRequestObservation)
        }

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::CONNECTION_LIFECYCLE, self.clone())
        }
    }

    impl ConnectionObservation for TestConnObserver {
        fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
            let label = match event {
                ConnectionObservationEvent::Closed { error: None, .. } => "closed",
                ConnectionObservationEvent::Closed { error: Some(_), .. } => "closed-err",
                ConnectionObservationEvent::Detached { .. } => "detached",
                _ => return,
            };
            self.0.lock().unwrap().push(label);
        }
    }

    fn new_transport() -> (TransportObservation, Arc<Mutex<Vec<&'static str>>>) {
        let observer = TestConnObserver::default();
        let events = observer.0.clone();
        let owner = ConnectionObservationOwner::new(&observer).expect("lifecycle observation");
        let transport = TransportObservation::new(&owner).expect("transport observation");
        (transport, events)
    }

    #[test]
    fn clean_shutdown_and_upgrade_report_close_after_both_owners_finish() {
        for io_first in [true, false] {
            let (driver, events) = new_transport();
            driver.established();
            let mut io = Some(ObservedIo::new((), driver.clone()));
            if io_first {
                drop(io.take());
            }
            assert!(events.lock().unwrap().is_empty());
            driver.driver_ended(None);
            drop(driver);
            if io.is_some() {
                assert!(events.lock().unwrap().is_empty());
            }
            drop(io);
            assert_eq!(*events.lock().unwrap(), ["closed"]);
        }
    }

    #[test]
    fn cancellation_only_detaches_an_established_connection() {
        let (unestablished, events) = new_transport();
        drop(unestablished);
        assert!(events.lock().unwrap().is_empty());

        let (established, events) = new_transport();
        established.established();
        drop(established);
        assert_eq!(*events.lock().unwrap(), ["detached"]);
    }

    #[test]
    fn driver_error_waits_for_the_managed_io_owner() {
        let (driver, events) = new_transport();
        driver.established();
        let io = ObservedIo::new((), driver.clone());
        driver.driver_ended(Some(AioductError::Io(crate::error::IoError::new(
            std::io::ErrorKind::ConnectionReset,
            "driver failed",
        ))));
        drop(driver);
        assert!(events.lock().unwrap().is_empty());
        drop(io);
        assert_eq!(*events.lock().unwrap(), ["closed-err"]);
    }
}
