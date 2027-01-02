use std::io;
use std::sync::{Arc, Mutex};

use aioduct::__fuzz::client_connection_lifecycle::{
    FuzzH2RecoveryArgs, FuzzReplayReason, FuzzSendEngine, classify_error_on_conn,
    is_stale_connection_error, make_h1_send, make_h2_send, observe_acquired, observe_pool_lookup,
    observe_retry, prepare_and_strip_target, recover_closed_sender, start_observed_attempt_twice,
    test_claim_h2_recovery,
};
use aioduct::__fuzz::observer::{AttemptObserver, RequestObservationHandle};
use aioduct::error::{AioductError, HttpProtocolError, IoError, PeerOrigin};
use aioduct::observer::{
    AttemptEvent, ConnectionAcquisitionEvent, ConnectionAcquisitionPhase,
    ConnectionAcquisitionResource, ConnectionAssociation, EndpointIdentity, Interest,
    NoopConnectionObservation, Observer, PhaseSkipReason, PoolLookupResult, RequestInfo,
    RequestObservation, RetryReason,
};
use aioduct::runtime::MonoTime;
use http::{Method, StatusCode, Uri, Version};

use crate::virtual_clock::{ClockGuard, FuzzSendRuntime, fuzz_now};

const MAX_OPS: usize = 64;

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzLifecycleErrorKind {
    ConnectionReset,
    BrokenPipe,
    ConnectionAborted,
    IoTimedOut,
    Timeout,
    H2Goaway,
    H2Refused,
    Status404,
}

impl FuzzLifecycleErrorKind {
    fn to_error(self) -> AioductError {
        match self {
            Self::ConnectionReset => {
                AioductError::Io(IoError::new(io::ErrorKind::ConnectionReset, "reset"))
            }
            Self::BrokenPipe => AioductError::Io(IoError::new(io::ErrorKind::BrokenPipe, "pipe")),
            Self::ConnectionAborted => {
                AioductError::Io(IoError::new(io::ErrorKind::ConnectionAborted, "aborted"))
            }
            Self::IoTimedOut => {
                AioductError::Io(IoError::new(io::ErrorKind::TimedOut, "timed out"))
            }
            Self::Timeout => AioductError::Timeout,
            Self::H2Goaway => AioductError::HttpProtocol(HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Remote,
                reason_code: HttpProtocolError::H2_NO_ERROR,
                last_stream_id: 0,
                message: "goaway".to_owned(),
            }),
            Self::H2Refused => AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
                origin: PeerOrigin::Remote,
                reason_code: HttpProtocolError::H2_REFUSED_STREAM,
                message: "refused stream".to_owned(),
            }),
            Self::Status404 => AioductError::Status(StatusCode::NOT_FOUND),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzLifecycleOp {
    ObservePoolLookup {
        can_use_pool: bool,
        hit: bool,
    },
    ObserveAcquired {
        is_h2: bool,
        reused: bool,
    },
    ObserveTransportRetry {
        error: FuzzLifecycleErrorKind,
        reason: Option<FuzzReplayReason>,
    },
    StartObservedAttemptTwice,
    ClaimH2Recovery {
        has_head: bool,
        is_post: bool,
        body_kind: u8,
        reason: FuzzReplayReason,
        request_expired: bool,
        error: FuzzLifecycleErrorKind,
        exhaust_budget: bool,
    },
    ClassifyError {
        is_h2: bool,
        error: FuzzLifecycleErrorKind,
    },
    PrepareTarget {
        is_h2: bool,
        method_kind: u8,
        explicit_host: bool,
    },
    ShareMultiplexH2 {
        reuse: bool,
        no_reuse: bool,
    },
    RecoverClosedSender {
        is_h2: bool,
        already_submitted: bool,
        explicit_host: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum RecordedEvent {
    AttemptStarted(u64),
    AttemptFailed(u64),
    RetryScheduled {
        attempt: u64,
        next_attempt: u64,
        stale_conn: bool,
    },
    PoolLookupStarted,
    PoolLookupCompleted,
    PoolLookupSkipped(PhaseSkipReason),
    PoolLookupResult(PoolLookupResult),
    ConnectionAcquired {
        resource: ConnectionAcquisitionResource,
        association: ConnectionAssociation,
        version: Version,
        endpoint: Option<EndpointIdentity>,
        reused: bool,
    },
}

#[derive(Clone, Default)]
struct RecordingObserver {
    interest: Interest,
    events: Arc<Mutex<Vec<RecordedEvent>>>,
}

struct RecordingRequestObs(Arc<Mutex<Vec<RecordedEvent>>>);

impl RequestObservation for RecordingRequestObs {
    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        let mut events = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match event {
            AttemptEvent::Started { attempt, .. } => {
                events.push(RecordedEvent::AttemptStarted(*attempt));
            }
            AttemptEvent::Failed { attempt, .. } => {
                events.push(RecordedEvent::AttemptFailed(*attempt));
            }
            AttemptEvent::RetryScheduled {
                attempt,
                next_attempt,
                reason,
                ..
            } => {
                events.push(RecordedEvent::RetryScheduled {
                    attempt: *attempt,
                    next_attempt: *next_attempt,
                    stale_conn: matches!(reason, RetryReason::StaleConnection),
                });
            }
            _ => {}
        }
    }

    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        let mut events = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match event {
            ConnectionAcquisitionEvent::PhaseStarted {
                phase: ConnectionAcquisitionPhase::PoolLookup,
                ..
            } => events.push(RecordedEvent::PoolLookupStarted),
            ConnectionAcquisitionEvent::PhaseCompleted {
                phase: ConnectionAcquisitionPhase::PoolLookup,
                ..
            } => events.push(RecordedEvent::PoolLookupCompleted),
            ConnectionAcquisitionEvent::PhaseSkipped {
                phase: ConnectionAcquisitionPhase::PoolLookup,
                reason,
                ..
            } => events.push(RecordedEvent::PoolLookupSkipped(*reason)),
            ConnectionAcquisitionEvent::PoolLookup { result, .. } => {
                events.push(RecordedEvent::PoolLookupResult(*result));
            }
            ConnectionAcquisitionEvent::ConnectionAcquired {
                resource,
                connection,
                version,
                endpoint,
                reused,
                ..
            } => events.push(RecordedEvent::ConnectionAcquired {
                resource: *resource,
                association: *connection,
                version: *version,
                endpoint: *endpoint,
                reused: *reused,
            }),
            _ => {}
        }
    }
}

impl Observer for RecordingObserver {
    type Context = ();
    type Observation = RecordingRequestObs;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(
        &self,
        _request: RequestInfo<'_>,
        _context: Option<()>,
    ) -> (Interest, Self::Observation) {
        (self.interest, RecordingRequestObs(Arc::clone(&self.events)))
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

fn make_attempt_observer(
    observer: &RecordingObserver,
    uri: &Uri,
) -> Option<(RequestObservationHandle, AttemptObserver)> {
    let handle = RequestObservationHandle::new(
        observer,
        RequestInfo {
            method: &Method::GET,
            initial_uri: uri,
        },
        None,
    )?;
    let attempt = handle.attempt_observer()?;
    Some((handle, attempt))
}

fn drain_events(observer: &RecordingObserver) -> Vec<RecordedEvent> {
    std::mem::take(&mut *observer.events.lock().unwrap_or_else(|e| e.into_inner()))
}

pub(crate) fn run_lifecycle_helpers_sequence(interest_bits: u8, ops: &[FuzzLifecycleOp]) {
    let clock = ClockGuard::enter();
    let Ok(uri) = "http://example.com/resource".parse::<Uri>() else {
        return;
    };
    let host = "example.com:80";
    let mut interest = Interest::EMPTY;
    if interest_bits & 1 != 0 {
        interest |= Interest::CONNECTION_ACQUISITION;
    }
    if interest_bits & 2 != 0 {
        interest |= Interest::ATTEMPT;
    }
    let recorder = RecordingObserver {
        interest,
        events: Arc::new(Mutex::new(Vec::new())),
    };
    let obs_pair = make_attempt_observer(&recorder, &uri);
    let attempt_obs = obs_pair.as_ref().map(|(_, attempt)| attempt);
    let mut last_failed_attempt = 0u64;

    for op in ops.iter().take(MAX_OPS) {
        let _ = drain_events(&recorder);
        match *op {
            FuzzLifecycleOp::ObservePoolLookup { can_use_pool, hit } => {
                observe_pool_lookup(can_use_pool, hit, attempt_obs);
                let events = drain_events(&recorder);
                if !interest.contains(Interest::CONNECTION_ACQUISITION) {
                    assert!(events.is_empty());
                } else if !can_use_pool {
                    assert_eq!(
                        events,
                        vec![RecordedEvent::PoolLookupSkipped(
                            PhaseSkipReason::BypassedByConfiguration
                        )]
                    );
                } else {
                    assert_eq!(
                        events,
                        vec![
                            RecordedEvent::PoolLookupStarted,
                            RecordedEvent::PoolLookupCompleted,
                            RecordedEvent::PoolLookupResult(if hit {
                                PoolLookupResult::Hit
                            } else {
                                PoolLookupResult::Miss
                            }),
                        ]
                    );
                }
            }
            FuzzLifecycleOp::ObserveAcquired { is_h2, reused } => {
                if is_h2 {
                    if let Some((conn, mut driver, _)) =
                        make_h2_send(fuzz_now, MonoTime::ZERO, false)
                    {
                        let assoc = conn.association();
                        let endpoint = conn.endpoint();
                        observe_acquired(&conn, reused, attempt_obs);
                        let events = drain_events(&recorder);
                        if !interest.contains(Interest::CONNECTION_ACQUISITION) {
                            assert!(events.is_empty());
                        } else {
                            assert_eq!(
                                events,
                                vec![RecordedEvent::ConnectionAcquired {
                                    resource: ConnectionAcquisitionResource::Stream,
                                    association: assoc,
                                    version: Version::HTTP_2,
                                    endpoint,
                                    reused,
                                }]
                            );
                        }
                        drop(conn);
                        driver.close();
                    }
                } else if let Some((conn, mut driver, _, _)) =
                    make_h1_send(MonoTime::ZERO, false, &[])
                {
                    let assoc = conn.association();
                    let endpoint = conn.endpoint();
                    observe_acquired(&conn, reused, attempt_obs);
                    let events = drain_events(&recorder);
                    if !interest.contains(Interest::CONNECTION_ACQUISITION) {
                        assert!(events.is_empty());
                    } else {
                        assert_eq!(
                            events,
                            vec![RecordedEvent::ConnectionAcquired {
                                resource: ConnectionAcquisitionResource::Connection,
                                association: assoc,
                                version: Version::HTTP_11,
                                endpoint,
                                reused,
                            }]
                        );
                    }
                    drop(conn);
                    driver.close();
                }
            }
            FuzzLifecycleOp::ObserveTransportRetry { error, reason } => {
                let err = error.to_error();
                let current_attempt = obs_pair
                    .as_ref()
                    .and_then(|(handle, _)| handle.attempt_counter())
                    .map_or(0, |counter| counter.current());
                observe_retry(&err, reason, attempt_obs);
                let events = drain_events(&recorder);
                match (interest.contains(Interest::ATTEMPT), reason) {
                    (false, _) | (_, None) => assert!(events.is_empty()),
                    (true, Some(r)) => {
                        let expect_failed =
                            current_attempt > 0 && current_attempt > last_failed_attempt;
                        if expect_failed {
                            last_failed_attempt = current_attempt;
                        }
                        let expect_stale = r == FuzzReplayReason::AmbiguousTransportFailure;
                        if expect_failed {
                            assert_eq!(events.len(), 2);
                            assert_eq!(events[0], RecordedEvent::AttemptFailed(current_attempt));
                            assert!(matches!(
                                events[1],
                                RecordedEvent::RetryScheduled {
                                    attempt,
                                    next_attempt,
                                    stale_conn,
                                } if attempt == current_attempt
                                    && next_attempt == attempt.saturating_add(1)
                                    && stale_conn == expect_stale
                            ));
                        } else {
                            assert_eq!(events.len(), 1);
                            assert!(matches!(
                                events[0],
                                RecordedEvent::RetryScheduled {
                                    attempt,
                                    next_attempt,
                                    stale_conn,
                                } if attempt == current_attempt
                                    && next_attempt == attempt.saturating_add(1)
                                    && stale_conn == expect_stale
                            ));
                        }
                    }
                }
            }
            FuzzLifecycleOp::StartObservedAttemptTwice => {
                if let Some((handle, attempt)) = &obs_pair
                    && let Some((before, after)) =
                        start_observed_attempt_twice(handle, attempt, &uri)
                {
                    assert_eq!(after, before.saturating_add(1));
                    let events = drain_events(&recorder);
                    if interest.contains(Interest::ATTEMPT) {
                        assert_eq!(events, vec![RecordedEvent::AttemptStarted(after)]);
                    } else {
                        assert!(events.is_empty());
                    }
                }
            }
            FuzzLifecycleOp::ClaimH2Recovery {
                has_head,
                is_post,
                body_kind,
                reason,
                request_expired,
                error,
                exhaust_budget,
            } => {
                let err = error.to_error();
                let Some(out) = test_claim_h2_recovery::<FuzzSendRuntime>(FuzzH2RecoveryArgs {
                    has_head,
                    is_post,
                    body_kind,
                    reason,
                    request_expired,
                    error: err.clone(),
                    exhaust_budget,
                }) else {
                    continue;
                };
                if !has_head {
                    assert_eq!(out.new_err, Some(err));
                    continue;
                }
                if out.new_err.is_some() {
                    continue;
                }
                if out.claimed_ok {
                    assert!(out.retried);
                    assert!(!request_expired);
                    assert!(out.deadline_ok);
                    if reason == FuzzReplayReason::ProvenUnprocessed {
                        assert!(out.first_byte_cleared);
                        assert_eq!(out.stale_reuse_retries, 0);
                        assert!(!out.got_stale);
                    } else if reason == FuzzReplayReason::AmbiguousTransportFailure {
                        assert_eq!(out.stale_reuse_retries, 1);
                        assert!(out.got_stale);
                    } else {
                        assert_eq!(out.stale_reuse_retries, 0);
                        assert!(!out.got_stale);
                    }
                } else {
                    assert!(!out.retried);
                    assert_eq!(out.stale_reuse_retries, 0);
                    let claim_err = out.claim_err;
                    assert!(
                        claim_err.as_ref() == Some(&err)
                            || (request_expired && claim_err == Some(AioductError::Timeout))
                    );
                }
            }
            FuzzLifecycleOp::ClassifyError { is_h2, error } => {
                let err = error.to_error();
                let expect_stale = matches!(
                    error,
                    FuzzLifecycleErrorKind::ConnectionReset
                        | FuzzLifecycleErrorKind::BrokenPipe
                        | FuzzLifecycleErrorKind::ConnectionAborted
                );
                assert_eq!(is_stale_connection_error(&err), expect_stale);
                if is_h2 {
                    if let Some((mut conn, mut driver, _)) =
                        make_h2_send(fuzz_now, MonoTime::ZERO, true)
                    {
                        let is_goaway = matches!(error, FuzzLifecycleErrorKind::H2Goaway);
                        let is_refusal = matches!(error, FuzzLifecycleErrorKind::H2Refused);
                        let out = classify_error_on_conn(&mut conn, &err, is_refusal, is_goaway);
                        assert_eq!(out.is_h2_goaway, is_goaway);
                        assert!(!out.proven_unprocessed);
                        assert_eq!(out.has_stale_reason, expect_stale || is_goaway);
                        assert_eq!(out.should_evict, out.has_stale_reason);
                        if is_refusal {
                            assert!(out.proven_refusal_ok);
                        }
                        assert_eq!(out.remote_goaway_set, is_goaway);
                        drop(conn);
                        driver.close();
                    }
                } else if let Some((mut conn, mut driver, _, _)) =
                    make_h1_send(MonoTime::ZERO, false, &[])
                {
                    let out = classify_error_on_conn(&mut conn, &err, false, false);
                    assert!(!out.is_h2_goaway);
                    assert!(!out.proven_unprocessed);
                    assert!(!out.should_evict);
                    assert_eq!(out.has_stale_reason, expect_stale);
                    drop(conn);
                    driver.close();
                }
            }
            FuzzLifecycleOp::PrepareTarget {
                is_h2,
                method_kind,
                explicit_host,
            } => {
                let (method, req_uri) = match method_kind % 3 {
                    0 => (Method::GET, uri.clone()),
                    1 => (
                        Method::CONNECT,
                        Uri::builder()
                            .path_and_query("/")
                            .build()
                            .unwrap_or_else(|_| uri.clone()),
                    ),
                    _ => (
                        Method::OPTIONS,
                        Uri::builder()
                            .path_and_query("*")
                            .build()
                            .unwrap_or_else(|_| uri.clone()),
                    ),
                };
                if is_h2 {
                    if let Some((conn, mut driver, _)) =
                        make_h2_send(fuzz_now, MonoTime::ZERO, false)
                    {
                        if let Some((synthesized, _)) =
                            prepare_and_strip_target(&conn, method, req_uri, &uri, explicit_host)
                        {
                            assert!(!synthesized);
                        }
                        drop(conn);
                        driver.close();
                    }
                } else if let Some((conn, mut driver, _, _)) =
                    make_h1_send(MonoTime::ZERO, false, &[])
                {
                    if let Some((synthesized, host_after)) =
                        prepare_and_strip_target(&conn, method, req_uri, &uri, explicit_host)
                    {
                        if explicit_host {
                            assert!(!synthesized);
                            assert_eq!(host_after.as_deref(), Some("custom.example"));
                        } else {
                            assert!(synthesized);
                            assert!(host_after.is_none());
                        }
                    }
                    drop(conn);
                    driver.close();
                }
            }
            FuzzLifecycleOp::ShareMultiplexH2 { reuse, no_reuse } => {
                let engine = FuzzSendEngine::<FuzzSendRuntime>::new(no_reuse);
                if let Some((conn, mut driver, _)) = make_h2_send(fuzz_now, engine.pool_now(), true)
                {
                    let is_clone = engine.share_multiplex_and_checkin(host, conn, reuse);
                    assert_eq!(is_clone, reuse);
                    let _ = engine.checkout_and_drop(host);
                    engine.assert_pool_empty("share_multiplex H2 teardown");
                    driver.close();
                }
            }
            FuzzLifecycleOp::RecoverClosedSender {
                is_h2,
                already_submitted,
                explicit_host,
            } => {
                if is_h2 {
                    if let Some((mut conn, mut driver, _)) =
                        make_h2_send(fuzz_now, MonoTime::ZERO, false)
                    {
                        driver.close();
                        if let Some((submitted, served, host_hdr)) = recover_closed_sender(
                            &mut conn,
                            uri.clone(),
                            already_submitted,
                            explicit_host,
                        ) {
                            assert_eq!(submitted, already_submitted);
                            assert_eq!(served, 0);
                            if explicit_host {
                                assert_eq!(host_hdr.as_deref(), Some("explicit.example"));
                            }
                        }
                    }
                } else if let Some((mut conn, mut driver, _, _)) =
                    make_h1_send(MonoTime::ZERO, false, &[])
                {
                    driver.close();
                    if let Some((submitted, served, host_hdr)) = recover_closed_sender(
                        &mut conn,
                        uri.clone(),
                        already_submitted,
                        explicit_host,
                    ) {
                        assert_eq!(submitted, already_submitted);
                        assert_eq!(served, 0);
                        if explicit_host {
                            assert_eq!(host_hdr.as_deref(), Some("explicit.example"));
                        } else {
                            assert!(host_hdr.is_none());
                        }
                    }
                }
            }
        }
    }

    drop(obs_pair);
    clock.drain_tasks();
    assert_eq!(clock.pending_timers(), 0);
}
