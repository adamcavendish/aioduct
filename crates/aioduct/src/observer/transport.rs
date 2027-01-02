//! Physical H1 transport responsibility, independent of HTTP and channel owners.

#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::sync::Arc;

use super::{ConnectionObservationOwner, Interest};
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
            Phase::Established => receiver.detached(),
            Phase::DriverFinished => receiver.closed(self.driver_error.take()),
        }
    }
}

#[derive(Clone)]
pub struct TransportObservation(Arc<parking_lot::Mutex<State>>);

impl TransportObservation {
    pub fn new(owner: &ConnectionObservationOwner) -> Option<Self> {
        owner
            .interest()
            .contains(Interest::CONNECTION_LIFECYCLE)
            .then(|| Self(Arc::new(parking_lot::Mutex::new(State::new(owner.clone())))))
    }

    pub fn established(&self) {
        self.0.lock().established();
    }

    pub fn driver_ended(&self, mut error: Option<AioductError>) {
        self.0.lock().driver_ended(&mut error);
        drop(error);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{ConnectionObservationOwner, Interest, TransportObservation};
    use crate::AioductError;
    use crate::observer::{
        ConnectionObservation, ConnectionObservationEvent, NoopRequestObservation, Observer,
        RequestInfo, TimingPrecision,
    };

    /// Test helper mirroring `DynIo`'s field drop order (inner I/O before observation).
    struct ObservedIo<T> {
        _inner: T,
        _observation: TransportObservation,
    }

    impl<T> ObservedIo<T> {
        fn new(inner: T, observation: TransportObservation) -> Self {
            Self {
                _inner: inner,
                _observation: observation,
            }
        }
    }

    type RecordedEvents = Arc<Mutex<Vec<(&'static str, TimingPrecision)>>>;

    #[derive(Clone)]
    struct TestConnObserver {
        precision: TimingPrecision,
        events: RecordedEvents,
    }

    impl Observer for TestConnObserver {
        type Context = ();
        type Observation = NoopRequestObservation;
        type ConnectionObservation = Self;

        fn timing_precision(&self) -> TimingPrecision {
            self.precision
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (Interest::EMPTY, NoopRequestObservation)
        }

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::CONNECTION_LIFECYCLE, self.clone())
        }
    }

    impl ConnectionObservation for TestConnObserver {
        fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
            let (label, at) = match *event {
                ConnectionObservationEvent::Closed { error: None, at } => ("closed", at),
                ConnectionObservationEvent::Closed { error: Some(_), at } => ("closed-err", at),
                ConnectionObservationEvent::Detached { at } => ("detached", at),
                _ => return,
            };
            self.events.lock().unwrap().push((label, at.precision()));
        }
    }

    fn new_transport(precision: TimingPrecision) -> (TransportObservation, RecordedEvents) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observer = TestConnObserver {
            precision,
            events: Arc::clone(&events),
        };
        let owner = ConnectionObservationOwner::new(&observer).expect("lifecycle observation");
        let transport = TransportObservation::new(&owner).expect("transport observation");
        (transport, events)
    }

    #[test]
    fn clean_shutdown_and_upgrade_report_close_after_both_owners_finish() {
        for precision in [TimingPrecision::Coarse, TimingPrecision::Precise] {
            for io_first in [true, false] {
                let (driver, events) = new_transport(precision);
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
                assert_eq!(*events.lock().unwrap(), [("closed", precision)]);
            }
        }
    }

    #[test]
    fn cancellation_only_detaches_an_established_connection() {
        for precision in [TimingPrecision::Coarse, TimingPrecision::Precise] {
            let (unestablished, events) = new_transport(precision);
            drop(unestablished);
            assert!(events.lock().unwrap().is_empty());

            let (established, events) = new_transport(precision);
            established.established();
            drop(established);
            assert_eq!(*events.lock().unwrap(), [("detached", precision)]);
        }
    }

    #[test]
    fn driver_error_waits_for_the_managed_io_owner() {
        for precision in [TimingPrecision::Coarse, TimingPrecision::Precise] {
            let (driver, events) = new_transport(precision);
            driver.established();
            let io = ObservedIo::new((), driver.clone());
            driver.driver_ended(Some(AioductError::Io(crate::error::IoError::new(
                std::io::ErrorKind::ConnectionReset,
                "driver failed",
            ))));
            drop(driver);
            assert!(events.lock().unwrap().is_empty());
            drop(io);
            assert_eq!(*events.lock().unwrap(), [("closed-err", precision)]);
        }
    }
}
