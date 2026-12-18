//! Join physical connection observations to HTTP attempts by association.
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use aioduct::{
    AttemptEvent, ConnectAttempt, ConnectionAcquisitionEvent, ConnectionAssociation,
    ConnectionObservation, ConnectionObservationEvent, DialAssociation, EndpointEvent,
    EndpointEventKind, EndpointIdentity, Interest, Observer, RequestInfo, RequestObservation,
    RetryReason, TimingPrecision, TransportKind,
};
use http::StatusCode;

#[derive(Clone, Default)]
pub(super) struct Trace(Arc<Mutex<Events>>);

#[derive(Default)]
struct Events {
    endpoints: Vec<(String, u64, EndpointEventKind)>,
    links: Vec<(u64, DialAssociation)>,
    races: Vec<DialAssociation>,
    started: Vec<ConnectAttempt>,
    selected: Vec<ConnectAttempt>,
    unsuccessful: Vec<ConnectAttempt>,
    established: Vec<(ConnectionAssociation, ConnectAttempt)>,
    claims: Vec<(u64, ConnectionAssociation, Option<EndpointIdentity>, bool)>,
    attempts: Vec<u64>,
    retries: Vec<(u64, u64, Option<StatusCode>)>,
}

pub(super) struct Dial {
    trace: Trace,
    winner: OnceLock<ConnectAttempt>,
}

impl Observer for Trace {
    type Context = ();
    type Observation = Trace;
    type ConnectionObservation = Dial;

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Trace) {
        (
            Interest::ATTEMPT | Interest::CONNECTION_ACQUISITION,
            self.clone(),
        )
    }

    fn timing_precision(&self) -> TimingPrecision {
        TimingPrecision::Precise
    }

    fn endpoint_interest(&self) -> Interest {
        Interest::ENDPOINT_DISCOVERY
    }

    fn on_endpoint_event(&self, event: &EndpointEvent<'_>) {
        assert_eq!(event.at.precision(), TimingPrecision::Precise);
        self.0.lock().unwrap().endpoints.push((
            event.origin.to_owned(),
            event.sequence,
            event.kind,
        ));
    }

    fn begin_connection(&self) -> (Interest, Dial) {
        (
            Interest::CONNECTION_ESTABLISHMENT,
            Dial {
                trace: self.clone(),
                winner: OnceLock::new(),
            },
        )
    }
}

impl ConnectionObservation for Dial {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        let mut events = self.trace.0.lock().unwrap();
        match *event {
            ConnectionObservationEvent::DialLinked { dial, .. } => events.races.push(dial),
            ConnectionObservationEvent::ConnectAttemptStarted { attempt, .. } => {
                events.started.push(attempt);
            }
            ConnectionObservationEvent::ConnectAttemptSelected { attempt, .. } => {
                self.winner.set(attempt).unwrap();
                events.selected.push(attempt);
            }
            ConnectionObservationEvent::ConnectAttemptFailed { attempt, .. }
            | ConnectionObservationEvent::ConnectAttemptCancelled { attempt, .. } => {
                events.unsuccessful.push(attempt);
            }
            ConnectionObservationEvent::Established { connection, .. } => {
                events
                    .established
                    .push((connection, *self.winner.get().unwrap()));
            }
            _ => {}
        }
    }
}

impl RequestObservation for Trace {
    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        if let ConnectionAcquisitionEvent::DialLinked { attempt, dial, .. } = *event {
            self.0.lock().unwrap().links.push((attempt, dial));
        }
        if let ConnectionAcquisitionEvent::ConnectionAcquired {
            attempt,
            connection,
            endpoint,
            reused,
            ..
        } = *event
        {
            self.0
                .lock()
                .unwrap()
                .claims
                .push((attempt, connection, endpoint, reused));
        }
    }

    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        match *event {
            AttemptEvent::Started { attempt, .. } => self.0.lock().unwrap().attempts.push(attempt),
            AttemptEvent::RetryScheduled {
                attempt,
                next_attempt,
                reason,
                ..
            } => {
                let status = match reason {
                    RetryReason::ResponseStatus(status) => Some(status),
                    RetryReason::Error { .. } => None,
                    other => panic!("unexpected retry reason {other:?}"),
                };
                self.0
                    .lock()
                    .unwrap()
                    .retries
                    .push((attempt, next_attempt, status));
            }
            _ => {}
        }
    }
}

impl Events {
    fn check_links(&self, attempts: [u64; 2]) {
        let [first, second] = self.races[..] else {
            panic!("expected two independent races");
        };
        assert_ne!(first, second);
        assert_eq!(self.links, [(attempts[0], first), (attempts[1], second)]);
    }
}

impl Trace {
    pub(super) fn endpoints(&self, origin: &str) -> Vec<EndpointEventKind> {
        let mut changes = self.0.lock().unwrap().endpoints.clone();
        changes.sort_by_key(|(_, sequence, _)| *sequence);
        changes
            .into_iter()
            .enumerate()
            .map(|(i, (actual, sequence, kind))| {
                assert_eq!(actual, origin);
                assert_eq!(sequence, i as u64 + 1);
                kind
            })
            .collect()
    }

    pub(super) fn check_retry(
        &self,
        a: SocketAddr,
        b: SocketAddr,
        warm: bool,
        status: Option<StatusCode>,
        kind: TransportKind,
    ) {
        let events = self.0.lock().unwrap();
        assert_eq!(
            events.attempts,
            if warm { vec![1, 1, 2] } else { vec![1, 2] }
        );
        events.check_links([1, 2]);
        assert_eq!(events.retries, [(1, 2, status)]);
        assert_eq!(events.started, events.selected);
        let [(first, primary), (second, backup)] = events.established[..] else {
            panic!("expected two established connections");
        };
        assert_ne!(first, second);
        assert_eq!((primary.kind, backup.kind), (kind, kind));
        assert_eq!((primary.remote_addr, backup.remote_addr), (a, b));
        let original = EndpointIdentity {
            address: a,
            generation: primary.generation.unwrap(),
        };
        let next = EndpointIdentity {
            address: b,
            generation: backup.generation.unwrap(),
        };
        assert_ne!(original, next);
        let mut expected = vec![(1, first, Some(original), false)];
        if warm {
            expected.push((1, first, Some(original), true));
        }
        expected.push((2, second, Some(next), false));
        assert_eq!(events.claims, expected);
    }

    pub(super) fn check_warm_handoff(&self, warm: SocketAddr, cold: SocketAddr) {
        let events = self.0.lock().unwrap();
        let [(connection, winner)] = events.established[..] else {
            panic!("the cold candidate must not establish a connection");
        };
        assert_eq!(events.attempts, [1, 1]);
        events.check_links([1, 1]);
        assert!(events.retries.is_empty());
        assert_eq!(events.selected, [winner]);
        assert_eq!(winner.remote_addr, warm);
        assert_eq!(events.started.len(), 2);
        // A bound non-listening port can refuse immediately or stall until
        // the warm handoff cancels the dial, depending on the host OS.
        assert_eq!(events.unsuccessful, [events.started[1]]);
        assert_eq!(events.unsuccessful[0].remote_addr, cold);
        assert!(events.unsuccessful[0].generation.is_some());
        let endpoint = Some(EndpointIdentity {
            address: warm,
            generation: winner.generation.unwrap(),
        });
        assert_eq!(
            events.claims,
            [
                (1, connection, endpoint, false),
                (1, connection, endpoint, true)
            ]
        );
    }

    #[cfg(feature = "rustls")]
    pub(super) fn check_setup_failover(&self, a: SocketAddr, b: SocketAddr) {
        let events = self.0.lock().unwrap();
        assert_eq!(events.attempts, [1]);
        events.check_links([1, 1]);
        assert!(events.retries.is_empty());
        assert_eq!(events.started, events.selected);
        assert_eq!(events.selected.len(), 2);
        assert_eq!(events.selected[0].remote_addr, a);
        let [(connection, winner)] = events.established[..] else {
            panic!("only the second TCP winner completed TLS");
        };
        assert_eq!(winner, events.selected[1]);
        assert_eq!(winner.remote_addr, b);
        let endpoint = EndpointIdentity {
            address: b,
            generation: winner.generation.unwrap(),
        };
        assert_eq!(events.claims, [(1, connection, Some(endpoint), false)]);
    }

    pub(super) fn check_independent_dial(&self, addr: SocketAddr) {
        let events = self.0.lock().unwrap();
        let [(connection, dial)] = events.established[..] else {
            panic!("expected one dial without a request observation");
        };
        assert!(events.links.is_empty());
        assert!(events.races.is_empty());
        assert_eq!(events.attempts, [1]);
        assert_eq!(dial.remote_addr, addr);
        let endpoint = EndpointIdentity {
            address: addr,
            generation: dial.generation.unwrap(),
        };
        assert_eq!(events.claims, [(1, connection, Some(endpoint), true)]);
    }

    pub(super) fn check_unmanaged(&self, addr: SocketAddr) {
        let events = self.0.lock().unwrap();
        let [(connection, dial)] = events.established[..] else {
            panic!("expected a single ordinary connection");
        };
        assert!(events.links.is_empty());
        assert!(events.races.is_empty());
        assert_eq!(dial.remote_addr, addr);
        assert_eq!(dial.generation, None);
        assert_eq!(
            events.claims,
            [(1, connection, None, false), (1, connection, None, true)]
        );
    }
}
