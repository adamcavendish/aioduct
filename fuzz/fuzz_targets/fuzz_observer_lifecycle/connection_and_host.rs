use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use aioduct::__fuzz::observer::{
    ConnectAttemptObserver, ConnectionObservationOwner, EligibilityChange, EstablishmentScope,
    HostRequestObservation, TransportObservation, allocate_connection_association,
    channel_handoff_info, connection_owner_detached,
};
use aioduct::observer::{
    ChannelDetachReason, ChannelHandoffMode, ChannelIoEvent, ChannelIoOperation,
    ConnectionAcquisitionPhase, EndpointIdentity, Interest, RequestInfo,
};
use aioduct::sse::{SseEvent, SseMessage};
use http::uri::Authority;

use crate::types_and_recorders::*;

// ── Track B: observer/connection_owner.rs + observer/transport.rs ───────────

/// Exercises `ConnectionObservationOwner`, `EstablishmentScope`,
/// `ConnectAttemptScope`, `EligibilityChange`, and `TransportObservation`.
pub(crate) fn run_connection_owner_sequence(raw_interest: u32, ops: &[FuzzConnectionOp]) {
    let interest = interest_from_bits(raw_interest);
    let req_record = Arc::new(Mutex::new(RequestRecord::new()));
    let conn_record = Arc::new(Mutex::new(ConnectionRecord::default()));
    let provider = RecordingObserver {
        precision: precision_from_bits(raw_interest),
        req_interest: Interest::EMPTY,
        conn_interest: interest,
        req_record,
        conn_record: conn_record.clone(),
    };

    let owner = ConnectionObservationOwner::new(&provider);
    if !interest.intersects(Interest::CONNECTION_LIFECYCLE | Interest::CONNECTION_ESTABLISHMENT) {
        assert!(owner.is_none());
        conn_record.lock().assert_interest_respect(interest);
        return;
    }

    let Some(owner) = owner else {
        return;
    };

    let mut scopes: Vec<EstablishmentScope> = Vec::new();
    let mut pending_eligibility: Vec<EligibilityChange> = Vec::new();
    let mut lifecycle_ended = false;
    let mut had_scope = false;
    let mut scope_dropped_without_lifecycle_end = false;

    for op in ops.iter().take(48) {
        match op {
            FuzzConnectionOp::NewEstablishmentScope => {
                if let Some(scope) = owner.establishment_scope() {
                    had_scope = true;
                    scopes.push(scope);
                }
            }
            FuzzConnectionOp::ScopeFailed { error_kind } => {
                if let Some(scope) = scopes.last() {
                    let err = make_error(*error_kind);
                    scope.failed(&err);
                }
            }
            FuzzConnectionOp::ScopeResult { is_err, error_kind } => {
                if let Some(scope) = scopes.last() {
                    if *is_err {
                        scope.result::<()>(&Err(make_error(*error_kind)));
                    } else {
                        scope.result::<()>(&Ok(()));
                    }
                }
            }
            FuzzConnectionOp::DropEstablishmentScope => {
                if let Some(scope) = scopes.pop() {
                    if !lifecycle_ended {
                        scope_dropped_without_lifecycle_end = true;
                    }
                    drop(scope);
                }
            }
            FuzzConnectionOp::OwnerEstablishmentFailed { error_kind } => {
                let err = make_error(*error_kind);
                owner.establishment_failed(&err);
            }
            FuzzConnectionOp::EmitEstablished { version_kind } => {
                owner.emit_established(
                    allocate_connection_association(),
                    make_version(*version_kind),
                );
            }
            FuzzConnectionOp::EmitPhaseStarted { phase } => {
                owner.emit_establishment_phase_started(make_establishment_phase(*phase));
            }
            FuzzConnectionOp::EmitPhaseCompleted { phase } => {
                owner.emit_establishment_phase_completed(make_establishment_phase(*phase));
            }
            FuzzConnectionOp::ConnectAttemptScopeRun {
                seq,
                quic,
                ipv6,
                octets,
                port,
                generation,
                outcome,
                select,
            } => {
                let attempt = make_connect_attempt(*seq, *quic, *ipv6, *octets, *port, *generation);
                if let Some(mut scope) = owner.connect_attempt_scope(attempt) {
                    let err = make_error(*outcome);
                    match outcome % 6 {
                        0 => scope.succeeded(),
                        1 => {
                            scope.succeeded();
                            scope.succeeded();
                        }
                        2 => scope.failed(&err),
                        3 => {
                            scope.failed(&err);
                            scope.failed(&err);
                        }
                        4 => {
                            scope.succeeded();
                            scope.failed(&err);
                        }
                        _ => {}
                    }
                    drop(scope);
                }
                if *select {
                    owner.connect_attempt_selected(attempt);
                }
            }
            FuzzConnectionOp::ReserveEligibility { reusable } => {
                if let Some(change) = owner.reserve_eligibility(*reusable) {
                    pending_eligibility.push(change);
                }
            }
            FuzzConnectionOp::DispatchEligibility { index } => {
                if !pending_eligibility.is_empty() {
                    let idx = (*index as usize) % pending_eligibility.len();
                    let change = pending_eligibility.swap_remove(idx);
                    change.dispatch();
                }
            }
            FuzzConnectionOp::DropEligibility { index } => {
                if !pending_eligibility.is_empty() {
                    let idx = (*index as usize) % pending_eligibility.len();
                    let change = pending_eligibility.swap_remove(idx);
                    drop(change);
                }
            }
            FuzzConnectionOp::Closed {
                with_error,
                error_kind,
            } => {
                let err = with_error.then(|| make_error(*error_kind));
                owner.closed(err);
                if interest.contains(Interest::CONNECTION_LIFECYCLE) {
                    lifecycle_ended = true;
                }
            }
            FuzzConnectionOp::Detached => {
                connection_owner_detached(&owner);
                if interest.contains(Interest::CONNECTION_LIFECYCLE) {
                    lifecycle_ended = true;
                }
            }
            FuzzConnectionOp::TransportLifecycle {
                established,
                driver_error,
                drop_io_first,
                extra_driver_ended,
            } => {
                let t_rec = Arc::new(Mutex::new(ConnectionRecord::default()));
                let t_provider = RecordingObserver {
                    precision: precision_from_bits(raw_interest),
                    req_interest: Interest::EMPTY,
                    conn_interest: interest,
                    req_record: Arc::new(Mutex::new(RequestRecord::new())),
                    conn_record: t_rec.clone(),
                };
                if let Some(t_owner) = ConnectionObservationOwner::new(&t_provider)
                    && let Some(driver) = TransportObservation::new(&t_owner)
                {
                    let io = driver.clone();
                    if *established {
                        driver.established();
                    }
                    if let Some(kind) = driver_error {
                        driver.driver_ended(Some(make_error(*kind)));
                        if *extra_driver_ended {
                            driver.driver_ended(None);
                        }
                    } else if *extra_driver_ended {
                        driver.driver_ended(None);
                    }
                    if *drop_io_first {
                        drop(io);
                        drop(driver);
                    } else {
                        drop(driver);
                        drop(io);
                    }
                    let tr = t_rec.lock();
                    tr.assert_interest_respect(interest);
                    assert!(tr.lifecycle_terminals() <= 1);
                    if interest.contains(Interest::CONNECTION_LIFECYCLE) {
                        if driver_error.is_some() || *extra_driver_ended {
                            assert_eq!(tr.closed, 1);
                            assert_eq!(tr.detached, 0);
                        } else if *established {
                            assert_eq!(tr.detached, 1);
                            assert_eq!(tr.closed, 0);
                        } else {
                            assert_eq!(tr.lifecycle_terminals(), 0);
                        }
                    }
                }
            }
        }

        let rec = conn_record.lock();
        assert!(
            rec.establishment_terminals() <= 1,
            "duplicate establishment terminal: established={}, failed={}, cancelled={}",
            rec.established,
            rec.establishment_failed,
            rec.establishment_cancelled
        );
        assert!(
            rec.lifecycle_terminals() <= 1,
            "duplicate lifecycle terminal: closed={}, detached={}",
            rec.closed,
            rec.detached
        );
        if interest.contains(Interest::CONNECTION_LIFECYCLE)
            && lifecycle_ended
            && !pending_eligibility.is_empty()
        {
            assert_eq!(
                rec.lifecycle_terminals(),
                0,
                "terminal emitted while eligibility leases still active"
            );
        }
    }

    if !lifecycle_ended && !scopes.is_empty() {
        scope_dropped_without_lifecycle_end = true;
    }
    drop(scopes);
    drop(pending_eligibility);

    let rec = conn_record.lock();
    rec.assert_interest_respect(interest);
    assert!(rec.establishment_terminals() <= 1);
    assert!(rec.lifecycle_terminals() <= 1);
    assert_eq!(rec.events_after_lifecycle_terminal, 0);

    if interest.contains(Interest::CONNECTION_ESTABLISHMENT)
        && had_scope
        && scope_dropped_without_lifecycle_end
    {
        assert_eq!(
            rec.establishment_terminals(),
            1,
            "dropped EstablishmentScope without lifecycle end must emit exactly one terminal"
        );
    }

    assert_eq!(
        rec.connect_started,
        rec.connect_succeeded + rec.connect_failed + rec.connect_cancelled,
        "every started ConnectAttemptScope must finish once"
    );

    if interest.contains(Interest::CONNECTION_LIFECYCLE) && lifecycle_ended {
        assert_eq!(
            rec.lifecycle_terminals(),
            1,
            "ended lifecycle must emit exactly one terminal after leases release"
        );
    }

    let mut sorted = rec.eligibility_changes.clone();
    sorted.sort_by_key(|(_, rev)| *rev);
    let mut prev_rev = 0u64;
    for (reusable, rev) in &sorted {
        // Dropped `EligibilityChange` leases leave gaps in delivered revisions,
        // while delivered revisions remain strictly increasing and alternate
        // `true` (odd) / `false` (even).
        assert!(*rev > prev_rev, "non-monotonic eligibility revision");
        assert_eq!(*reusable, *rev % 2 == 1);
        prev_rev = *rev;
    }
}

// ── Track C: observer/host.rs + value helpers ───────────────────────────────

/// Exercises `HostRequestObservation` across arbitrary operation sequences
/// including cloning and dropping handles in arbitrary orders.
pub(crate) fn run_host_observation_sequence(
    raw_interest: u32,
    method_kind: u8,
    uri_raw: &str,
    context: Option<u64>,
    ops: &[FuzzHostOp],
) {
    let raw = interest_from_bits(raw_interest);
    let effective = effective_interest(raw);
    let req_record = Arc::new(Mutex::new(RequestRecord::new()));
    let conn_record = Arc::new(Mutex::new(ConnectionRecord::default()));
    let provider = RecordingObserver {
        precision: precision_from_bits(raw_interest),
        req_interest: raw,
        conn_interest: Interest::EMPTY,
        req_record: req_record.clone(),
        conn_record,
    };

    let method = make_method(method_kind);
    let uri = make_uri(uri_raw);
    let initial = HostRequestObservation::begin(&provider, &method, &uri, context);
    if effective.is_empty() {
        assert!(initial.is_none());
        req_record.lock().assert_interest_respect(effective);
        return;
    }

    let Some(first) = initial else {
        assert!(effective.is_empty());
        return;
    };

    let mut handles = vec![first];
    let mut expected_attempts = 0u64;
    let mut attempts_before_finish = 0u64;
    let mut expected_messages = 0u64;
    let mut headers_seen = false;

    for op in ops.iter().take(48) {
        if handles.is_empty() {
            break;
        }
        let target_idx = handles.len() - 1;
        match op {
            FuzzHostOp::AttemptStarted => {
                let finished_already = !req_record.lock().finishes.is_empty();
                handles[target_idx].attempt_started();
                expected_attempts = expected_attempts.saturating_add(1);
                if !finished_already {
                    attempts_before_finish = attempts_before_finish.saturating_add(1);
                }
            }
            FuzzHostOp::ObserveHeaders { status } => {
                handles[target_idx].observe_headers(make_status(*status));
                headers_seen = true;
            }
            FuzzHostOp::ExecutionFailed { error_kind } => {
                let err = make_error(*error_kind);
                handles[target_idx].execution_failed(&err);
            }
            FuzzHostOp::BodyEnded => {
                if headers_seen {
                    handles[target_idx].body_ended();
                }
            }
            FuzzHostOp::BodyFailed { error_kind } => {
                if headers_seen {
                    let err = make_error(*error_kind);
                    handles[target_idx].body_failed(&err);
                }
            }
            FuzzHostOp::BodyAbandoned => {
                if headers_seen {
                    handles[target_idx].body_abandoned();
                }
            }
            FuzzHostOp::SseStarted => {
                handles[target_idx].sse_started();
            }
            FuzzHostOp::SseError { error_kind } => {
                let err = make_error(*error_kind);
                handles[target_idx].sse_error(&err);
            }
            FuzzHostOp::SseFailed { error_kind } => {
                let err = make_error(*error_kind);
                handles[target_idx].sse_failed(&err);
            }
            FuzzHostOp::SseEventDelivered {
                is_message,
                event_name,
                data,
            } => {
                let event = if *is_message {
                    expected_messages = expected_messages.saturating_add(1);
                    SseEvent::Message(SseMessage {
                        event: event_name.clone(),
                        data: data.clone(),
                        last_event_id: Arc::from(""),
                    })
                } else {
                    SseEvent::Retry(1000)
                };
                handles[target_idx].sse_event_delivered(&event);
            }
            FuzzHostOp::SseBuffered { bytes } => {
                handles[target_idx].sse_buffered(*bytes);
            }
            FuzzHostOp::SseEnded => {
                handles[target_idx].sse_ended();
            }
            FuzzHostOp::SseAbandoned => {
                handles[target_idx].sse_abandoned();
            }
            FuzzHostOp::CloneHandle => {
                if handles.len() < 8 {
                    let cloned = handles[target_idx].clone();
                    handles.push(cloned);
                }
            }
            FuzzHostOp::DropClone { index } => {
                let idx = (*index as usize) % handles.len();
                let dropped = handles.swap_remove(idx);
                drop(dropped);
            }
        }
    }

    drop(handles);

    let rec = req_record.lock();
    rec.assert_interest_respect(effective);
    assert!(rec.headers <= 1);
    assert!(rec.headers_all_transport_unknown_version);
    assert!(rec.finishes.len() <= 1);
    if effective.contains(Interest::REQUEST_FINISH) {
        assert_eq!(rec.finishes.len(), 1);
        assert_eq!(rec.finishes[0].2, attempts_before_finish);
    }
    assert!(rec.response_body_events.len() <= 1);
    assert!(rec.sse_started <= 1);
    assert!(rec.sse_ended + rec.sse_abandoned <= 1);
    assert!(!rec.sse_error_out_of_order);
    if effective.contains(Interest::SSE_STATISTICS) {
        assert!(!rec.sse_saw_none_stats);
        if let Some(stats) = rec.sse_last_stats {
            assert!(stats.messages_delivered <= expected_messages);
        }
    } else {
        assert!(!rec.sse_saw_some_stats);
    }
}

/// Inputs for Track C value/formatting/canonicalization checks.
#[derive(Clone, Debug)]
pub(crate) struct FuzzValueHelperInput {
    pub raw_uri: String,
    pub raw_authority: String,
    pub ipv6: bool,
    pub octets: [u8; 16],
    pub port: u16,
    pub raw_interest_a: u32,
    pub raw_interest_b: u32,
    pub method_kind: u8,
    pub status_code: u16,
    pub generation: u64,
}

/// Exercises host/endpoint observation value types, `Interest` bitwise algebra,
/// and formatting/hashing/canonicalization paths under arbitrary inputs.
pub(crate) fn check_observer_value_helpers(input: &FuzzValueHelperInput) {
    let FuzzValueHelperInput {
        raw_uri,
        raw_authority,
        ipv6,
        octets,
        port,
        raw_interest_a,
        raw_interest_b,
        method_kind,
        status_code,
        generation,
    } = input;
    let ipv6 = *ipv6;
    let octets = *octets;
    let port = *port;
    let raw_interest_a = *raw_interest_a;
    let raw_interest_b = *raw_interest_b;
    let method_kind = *method_kind;
    let status_code = *status_code;
    let generation = *generation;
    let a = interest_from_bits(raw_interest_a);
    let b = interest_from_bits(raw_interest_b);
    let union = a.union(b);
    assert_eq!(union, a | b);
    assert!(union.contains(a));
    assert!(union.contains(b));
    assert_eq!(a.is_empty(), a.bits() == 0);
    assert_eq!(a.intersects(b), (a.bits() & b.bits()) != 0);
    let mut assigned = a;
    assigned |= b;
    assert_eq!(assigned, union);
    let _ = format!("{a:?} {union:?}");

    let method = make_method(method_kind);
    let uri = make_uri(raw_uri);
    let req_info = RequestInfo {
        method: &method,
        initial_uri: &uri,
    };
    let _ = format!("{req_info:?}");

    if let Ok(authority) = raw_authority.parse::<Authority>() {
        let _ = format!("{authority:?} {authority}");
        if let Some(host) = Some(authority.host()) {
            let _ = (host, authority.port_u16());
        }
    }

    let endpoint = make_endpoint(ipv6, octets, port, generation);
    let mut hasher_a = DefaultHasher::new();
    endpoint.hash(&mut hasher_a);
    let endpoint_copy = EndpointIdentity {
        address: endpoint.address,
        generation: endpoint.generation,
    };
    let mut hasher_b = DefaultHasher::new();
    endpoint_copy.hash(&mut hasher_b);
    assert_eq!(endpoint, endpoint_copy);
    assert_eq!(hasher_a.finish(), hasher_b.finish());
    let _ = format!("{endpoint:?}");

    let attempt = make_connect_attempt(
        raw_interest_a,
        raw_interest_b & 1 != 0,
        ipv6,
        octets,
        port,
        (raw_interest_b & 2 != 0).then_some(generation),
    );
    let _ = format!("{attempt:?}");

    let assoc_a = allocate_connection_association();
    let assoc_b = allocate_connection_association();
    assert_ne!(assoc_a, assoc_b);
    let mut h_assoc = DefaultHasher::new();
    assoc_a.hash(&mut h_assoc);
    let _ = format!("{assoc_a:?}");

    let status = make_status(status_code);
    let handoff = channel_handoff_info(
        match method_kind % 6 {
            0 => ChannelHandoffMode::Http1Upgrade,
            1 => ChannelHandoffMode::Http1Connect,
            2 => ChannelHandoffMode::Http2Connect,
            3 => ChannelHandoffMode::Http2ExtendedConnect,
            4 => ChannelHandoffMode::Http3Connect,
            _ => ChannelHandoffMode::Http3ExtendedConnect,
        },
        if raw_authority.is_empty() {
            None
        } else {
            Some(raw_authority)
        },
        status,
    );
    let _ = format!("{handoff:?}");

    let io_ev = ChannelIoEvent::Detached {
        reason: if ipv6 {
            ChannelDetachReason::IntoInner
        } else {
            ChannelDetachReason::Dropped
        },
        read_eof: raw_interest_a & 1 != 0,
        write_shutdown: raw_interest_a & 2 != 0,
        read_bytes_so_far: Some(generation),
        write_bytes_so_far: None,
    };
    let _ = format!("{io_ev:?}");
    let _ = (ChannelIoOperation::Read, ChannelIoOperation::Write);
    let _ = (
        ChannelIoOperation::Flush,
        ChannelIoOperation::Shutdown,
        ConnectionAcquisitionPhase::PoolLookup,
    );
}
