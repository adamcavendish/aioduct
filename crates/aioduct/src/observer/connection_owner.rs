//! Private connection callback admission and terminal responsibility.

#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread;

use super::{
    ConnectAttempt, ConnectionAssociation, ConnectionEstablishmentPhase, ConnectionObservation,
    ConnectionObservationEvent, Instant, Interest, Observer, TimingPrecision,
};
use crate::AioductError;

fn admit_establishment(state: &AtomicU8, event: &ConnectionObservationEvent<'_>) -> bool {
    let terminal = match event {
        ConnectionObservationEvent::Established { .. } => 1,
        ConnectionObservationEvent::EstablishmentFailed { .. }
        | ConnectionObservationEvent::EstablishmentCancelled { .. } => 2,
        _ => return true,
    };
    state
        .compare_exchange(0, terminal, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

/// This guard belongs outside the establishment deadline, never to a nested
/// handshake. Its owner remains available when a timeout drops that handshake.
pub(crate) struct EstablishmentScope(ConnectionObservationOwner);

impl EstablishmentScope {
    pub(crate) fn failed(&self, error: &AioductError) {
        self.0.establishment_failed(error);
    }

    pub(crate) fn result<U>(&self, result: &Result<U, AioductError>) {
        if let Err(error) = result {
            self.0.establishment_failed(error);
        }
    }
}

impl Drop for EstablishmentScope {
    fn drop(&mut self) {
        self.0.cancel_establishment();
    }
}

/// Candidate events shared by the TCP and QUIC transport races.
pub trait ConnectAttemptObserver: Sync {
    fn connect_attempts_enabled(&self) -> bool {
        true
    }
    fn connect_attempt_started(&self, attempt: ConnectAttempt);
    fn connect_attempt_succeeded(&self, attempt: ConnectAttempt);
    fn connect_attempt_selected(&self, _attempt: ConnectAttempt) {}
    fn connect_attempt_failed(&self, attempt: ConnectAttempt, error: &AioductError);
    fn connect_attempt_cancelled(&self, attempt: ConnectAttempt);

    #[cfg(feature = "__fuzz")]
    fn connect_attempt_scope(&self, attempt: ConnectAttempt) -> Option<ConnectAttemptScope<'_>>
    where
        Self: Sized,
    {
        ConnectAttemptScope::open(self, attempt)
    }
}

impl ConnectAttemptObserver for ConnectionObservationOwner {
    fn connect_attempts_enabled(&self) -> bool {
        self.interest().contains(Interest::CONNECTION_ESTABLISHMENT)
    }

    fn connect_attempt_started(&self, attempt: ConnectAttempt) {
        if self.interest().contains(Interest::CONNECTION_ESTABLISHMENT) {
            self.emit(&ConnectionObservationEvent::ConnectAttemptStarted {
                attempt,
                at: self.now(),
            });
        }
    }

    fn connect_attempt_succeeded(&self, attempt: ConnectAttempt) {
        if self.interest().contains(Interest::CONNECTION_ESTABLISHMENT) {
            self.emit(&ConnectionObservationEvent::ConnectAttemptSucceeded {
                attempt,
                at: self.now(),
            });
        }
    }

    fn connect_attempt_selected(&self, attempt: ConnectAttempt) {
        if self.connect_attempts_enabled() {
            self.emit(&ConnectionObservationEvent::ConnectAttemptSelected {
                attempt,
                at: self.now(),
            });
        }
    }

    fn connect_attempt_failed(&self, attempt: ConnectAttempt, error: &AioductError) {
        if self.interest().contains(Interest::CONNECTION_ESTABLISHMENT) {
            self.emit(&ConnectionObservationEvent::ConnectAttemptFailed {
                attempt,
                error,
                at: self.now(),
            });
        }
    }

    fn connect_attempt_cancelled(&self, attempt: ConnectAttempt) {
        if self.interest().contains(Interest::CONNECTION_ESTABLISHMENT) {
            self.emit(&ConnectionObservationEvent::ConnectAttemptCancelled {
                attempt,
                at: self.now(),
            });
        }
    }
}

/// A connection-local candidate scope whose drop means that the candidate was
/// cancelled before its underlying connect completed.
pub struct ConnectAttemptScope<'a> {
    observer: &'a dyn ConnectAttemptObserver,
    attempt: ConnectAttempt,
    completed: bool,
}

impl<'a> ConnectAttemptScope<'a> {
    pub(crate) fn open(
        observer: &'a dyn ConnectAttemptObserver,
        attempt: ConnectAttempt,
    ) -> Option<Self> {
        observer.connect_attempts_enabled().then(|| {
            observer.connect_attempt_started(attempt);
            Self {
                observer,
                attempt,
                completed: false,
            }
        })
    }

    pub(crate) fn succeeded(&mut self) {
        if !self.completed {
            self.completed = true;
            self.observer.connect_attempt_succeeded(self.attempt);
        }
    }

    pub(crate) fn failed(&mut self, error: &AioductError) {
        if !self.completed {
            self.completed = true;
            self.observer.connect_attempt_failed(self.attempt, error);
        }
    }
}

impl Drop for ConnectAttemptScope<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.completed = true;
            self.observer.connect_attempt_cancelled(self.attempt);
        }
    }
}

enum Terminal {
    Closed {
        error: Option<AioductError>,
        at: Instant,
    },
    Detached {
        at: Instant,
    },
}

#[derive(Default)]
struct State {
    active: usize,
    ending: bool,
    pending: Option<Terminal>,
    reusable: Option<bool>,
    revision: u64,
}

impl State {
    fn enter(&mut self) -> bool {
        if self.ending {
            return false;
        }
        self.active = self
            .active
            .checked_add(1)
            .unwrap_or_else(|| unreachable!("connection callback admission overflow"));
        true
    }

    fn ready(&mut self) -> Option<Terminal> {
        if self.active == 0 {
            self.pending.take()
        } else {
            None
        }
    }

    fn leave(&mut self) -> Option<Terminal> {
        self.active -= 1;
        self.ready()
    }

    fn end(&mut self, incoming: &mut Option<Terminal>) -> Option<Terminal> {
        if self.ending {
            return None;
        }
        self.ending = true;
        self.pending = incoming.take();
        self.ready()
    }

    fn eligibility(&mut self, reusable: bool) -> Option<u64> {
        if self.ending || self.reusable == Some(reusable) {
            return None;
        }
        // A transport which never became reusable has no loss to report.
        if self.reusable.is_none() && !reusable {
            return None;
        }
        if !self.enter() {
            return None;
        }
        self.reusable = Some(reusable);
        self.revision = self
            .revision
            .checked_add(1)
            .unwrap_or_else(|| unreachable!("connection eligibility revision overflow"));
        Some(self.revision)
    }
}

fn notify(observation: &dyn ConnectionObservation, terminal: Terminal) {
    match terminal {
        Terminal::Closed { error, at } => {
            observation.on_connection(&ConnectionObservationEvent::Closed {
                error: error.as_ref(),
                at,
            })
        }
        Terminal::Detached { at } => {
            observation.on_connection(&ConnectionObservationEvent::Detached { at })
        }
    }
}

struct Inner {
    interest: Interest,
    precision: TimingPrecision,
    observation: Box<dyn ConnectionObservation>,
    // Only multi-producer lifecycle subscribers pay for admission.
    state: Option<parking_lot::Mutex<State>>,
    establishment: AtomicU8,
}

#[derive(Clone)]
pub(crate) struct ConnectionObservationOwner(Arc<Inner>);

/// Type-erased connection-observation factory stored on [`crate::client::HttpEngineInner`].
///
/// Shares the owning `Arc<O>` with [`crate::client::HttpEngine`] via unsizing
/// coercion so custom observers add zero extra allocations and `NoopObserver`
/// skips storage entirely.
pub(crate) trait ConnectionObserverFactory: Send + Sync + 'static {
    fn begin_connection(&self, precision: TimingPrecision) -> Option<ConnectionObservationOwner>;
}

impl<O: Observer> ConnectionObserverFactory for O {
    fn begin_connection(&self, precision: TimingPrecision) -> Option<ConnectionObservationOwner> {
        ConnectionObservationOwner::new_with_precision(self, precision)
    }
}

impl ConnectionObservationOwner {
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn new<O: Observer>(observer: &O) -> Option<Self> {
        Self::new_with_precision(observer, observer.timing_precision())
    }

    pub(crate) fn new_with_precision<O: Observer>(
        observer: &O,
        precision: TimingPrecision,
    ) -> Option<Self> {
        let (interest, observation) = observer.begin_connection();
        if !interest.intersects(Interest::CONNECTION_LIFECYCLE | Interest::CONNECTION_ESTABLISHMENT)
        {
            return None;
        }
        Some(Self(Arc::new(Inner {
            interest,
            precision,
            observation: Box::new(observation),
            establishment: AtomicU8::new(0),
            state: interest
                .contains(Interest::CONNECTION_LIFECYCLE)
                .then(|| parking_lot::Mutex::new(State::default())),
        })))
    }

    pub(crate) fn interest(&self) -> Interest {
        self.0.interest
    }

    #[inline]
    pub(crate) fn precision(&self) -> TimingPrecision {
        self.0.precision
    }

    #[inline]
    pub(crate) fn now(&self) -> Instant {
        self.0.precision.now()
    }

    pub(super) fn emit(&self, event: &ConnectionObservationEvent<'_>) {
        if !admit_establishment(&self.0.establishment, event) {
            return;
        }
        let lease = if let Some(state) = &self.0.state {
            if !state.lock().enter() {
                return;
            }
            Some(Lease(&self.0))
        } else {
            None
        };
        self.0.observation.on_connection(event);
        drop(lease);
    }

    pub(crate) fn establishment_scope(&self) -> Option<EstablishmentScope> {
        self.interest()
            .contains(Interest::CONNECTION_ESTABLISHMENT)
            .then(|| EstablishmentScope(self.clone()))
    }

    pub(crate) fn emit_established(
        &self,
        connection: ConnectionAssociation,
        version: http::Version,
    ) {
        self.emit(&ConnectionObservationEvent::Established {
            connection,
            version,
            at: self.now(),
        });
    }

    pub(crate) fn emit_establishment_phase_started(&self, phase: ConnectionEstablishmentPhase) {
        if self.interest().contains(Interest::CONNECTION_ESTABLISHMENT) {
            self.emit(&ConnectionObservationEvent::PhaseStarted {
                phase,
                at: self.now(),
            });
        }
    }

    pub(crate) fn emit_establishment_phase_completed(&self, phase: ConnectionEstablishmentPhase) {
        if self.interest().contains(Interest::CONNECTION_ESTABLISHMENT) {
            self.emit(&ConnectionObservationEvent::PhaseCompleted {
                phase,
                at: self.now(),
            });
        }
    }

    pub(crate) fn establishment_failed(&self, error: &AioductError) {
        if self.interest().contains(Interest::CONNECTION_ESTABLISHMENT) {
            self.emit(&ConnectionObservationEvent::EstablishmentFailed {
                error,
                at: self.now(),
            });
        }
    }

    fn cancel_establishment(&self) {
        if self.interest().contains(Interest::CONNECTION_ESTABLISHMENT)
            && self.0.establishment.load(Ordering::Relaxed) == 0
        {
            self.emit(&ConnectionObservationEvent::EstablishmentCancelled { at: self.now() });
        }
    }

    pub(crate) fn closed(&self, error: Option<AioductError>) {
        let Some(state) = &self.0.state else {
            return;
        };
        let mut incoming = Some(Terminal::Closed {
            error,
            at: self.now(),
        });
        let ready = state.lock().end(&mut incoming);
        // Both rejected errors and terminal callbacks stay outside the lock.
        if let Some(terminal) = ready {
            notify(&*self.0.observation, terminal);
        }
    }

    pub(super) fn detached(&self) {
        let Some(state) = &self.0.state else {
            return;
        };
        let mut incoming = Some(Terminal::Detached { at: self.now() });
        let ready = state.lock().end(&mut incoming);
        if let Some(terminal) = ready {
            notify(&*self.0.observation, terminal);
        }
    }

    pub(crate) fn reserve_eligibility(&self, reusable: bool) -> Option<EligibilityChange> {
        let revision = self.0.state.as_ref()?.lock().eligibility(reusable)?;
        Some(EligibilityChange {
            receiver: self.clone(),
            reusable,
            revision,
            at: self.now(),
        })
    }
}

struct Lease<'a>(&'a Inner);
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let ready = self.0.state.as_ref().and_then(|state| state.lock().leave());
        if let Some(terminal) = ready {
            if thread::panicking() {
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    notify(&*self.0.observation, terminal);
                }));
            } else {
                notify(&*self.0.observation, terminal);
            }
        }
    }
}

/// Admission happens at the actual pool state commit. Delivery and even
/// abandoning a committed batch happen only after releasing the pool lock.
pub(crate) struct EligibilityChange {
    receiver: ConnectionObservationOwner,
    reusable: bool,
    revision: u64,
    at: Instant,
}

impl EligibilityChange {
    pub(crate) fn dispatch(self) {
        let event = ConnectionObservationEvent::PoolEligibilityChanged {
            reusable: self.reusable,
            revision: self.revision,
            at: self.at,
        };
        self.receiver.0.observation.on_connection(&event);
    }
}

impl Drop for EligibilityChange {
    fn drop(&mut self) {
        drop(Lease(&self.receiver.0));
    }
}

#[cfg(test)]
mod tests;
