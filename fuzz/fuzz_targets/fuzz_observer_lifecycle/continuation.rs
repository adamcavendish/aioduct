use std::sync::Arc;
use std::time::Duration;

use aioduct::__fuzz::observer::{
    AcquisitionPhases, AttemptObserver, ConnectionObservationOwner, RequestAttemptCounter,
    RequestObservationHandle, allocate_connection_association,
};
use aioduct::mode::{LocalMode, SendMode};
use aioduct::observer::{ConnectionAcquisitionResource, DialAssociation, Interest, RequestInfo};
use aioduct::response::{Response, ResponseBody};

use crate::types_and_recorders::*;

pub(crate) fn run_continuation_sequence(
    raw_interest: u32,
    method_kind: u8,
    uri_raw: &str,
    context: Option<u64>,
    local_mode: bool,
    ops: &[FuzzContinuationOp],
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
    let mut handle = RequestObservationHandle::new(
        &provider,
        RequestInfo {
            method: &method,
            initial_uri: &uri,
        },
        context,
    );

    if effective.is_empty() {
        assert!(handle.is_none());
        req_record.lock().assert_interest_respect(effective);
        return;
    }

    let Some(h) = handle.as_ref() else {
        assert!(effective.is_empty(), "non-empty interest must yield handle");
        return;
    };
    let counter: Option<RequestAttemptCounter> = h.attempt_counter();
    let attempt_obs: Option<AttemptObserver> = h.attempt_observer();
    let response_obs: AttemptObserver = h.response_observer();

    let mut expected_attempts = 0u64;
    let mut prev_attempt = 0u64;
    let mut has_response = false;
    let mut expected_headers = 0u64;
    let mut expected_data_bytes: Option<u64> = None;
    let mut attached_send: Option<Response<ResponseBody<SendMode>>> = None;
    let mut attached_local: Option<Response<ResponseBody<LocalMode>>> = None;
    let mut expected_dial_links: Vec<(u64, DialAssociation)> = Vec::new();
    let mut expected_conn_dial_links: Vec<DialAssociation> = Vec::new();

    for op in ops.iter().take(48) {
        match op {
            FuzzContinuationOp::StartAttempt => {
                let n = start_attempt(&counter, &mut prev_attempt, &mut expected_attempts);
                if let Some(obs) = &attempt_obs {
                    obs.started(n, &method, &uri);
                }
            }
            FuzzContinuationOp::RateLimit { admit } => {
                if let Some(obs) = &attempt_obs
                    && let Some(rl) = obs.rate_limit()
                {
                    if *admit {
                        rl.admitted();
                    } else {
                        drop(rl);
                    }
                }
            }
            FuzzContinuationOp::Backoff { delay_ms, complete } => {
                if let Some(obs) = &attempt_obs
                    && let Some(b) = obs.backoff(Duration::from_millis(u64::from(*delay_ms)))
                {
                    if *complete {
                        b.complete();
                    } else {
                        drop(b);
                    }
                }
            }
            FuzzContinuationOp::Cleanup { outcome, bytes } => {
                if let Some(obs) = &attempt_obs
                    && let Some(cleanup) = obs.cleanup(prev_attempt)
                {
                    let err = make_error(*outcome);
                    match outcome % 5 {
                        0 => cleanup.drained(&Ok(*bytes)),
                        1 => cleanup.drained(&Err(err)),
                        2 => cleanup.finish(make_cleanup_state(*outcome, &err), Some(*bytes)),
                        3 => cleanup.finish(make_cleanup_state(*outcome, &err), None),
                        _ => drop(cleanup),
                    }
                }
            }
            FuzzContinuationOp::ResponseDisposition {
                disposition,
                status,
                version,
                source,
            } => {
                if let Some(obs) = &attempt_obs {
                    obs.response_disposition(
                        prev_attempt,
                        make_response_info(*status, *version, true, *source),
                        make_disposition(*disposition),
                    );
                }
            }
            FuzzContinuationOp::AttemptFailed {
                error_kind,
                attempt_override,
            } => {
                if let Some(obs) = &attempt_obs {
                    let err = make_error(*error_kind);
                    let attempt_num = attempt_override.unwrap_or(prev_attempt);
                    obs.failed(attempt_num, &err);
                }
            }
            FuzzContinuationOp::TransportRetry {
                error_kind,
                reason_kind,
                status,
            } => {
                if let Some(obs) = &attempt_obs {
                    let err = make_error(*error_kind);
                    obs.transport_retry(&err, make_retry_reason(*reason_kind, *status, &err));
                }
            }
            FuzzContinuationOp::RetryScheduled {
                reason_kind,
                status,
                error_kind,
            } => {
                if let Some(obs) = &attempt_obs {
                    let err = make_error(*error_kind);
                    obs.retry_scheduled(
                        prev_attempt,
                        prev_attempt.saturating_add(1),
                        make_retry_reason(*reason_kind, *status, &err),
                    );
                }
            }
            FuzzContinuationOp::AcqPhaseScope {
                phase,
                outcome,
                double_finish,
            } => {
                if let Some(obs) = &attempt_obs
                    && let Some(mut scope) = obs.acquisition_scope(make_acquisition_phase(*phase))
                {
                    let err = make_error(*outcome);
                    match outcome % 5 {
                        0 => scope.complete(),
                        1 => scope.failed(&err),
                        2 => scope.result::<()>(&Ok(())),
                        3 => scope.result::<()>(&Err(err.clone())),
                        _ => {}
                    }
                    if *double_finish {
                        scope.complete();
                        scope.failed(&err);
                    }
                    drop(scope);
                }
            }
            FuzzContinuationOp::AcqPhasesRun {
                phases,
                drop_active,
            } => {
                let mut acq = AcquisitionPhases::new(attempt_obs.as_ref());
                let count = phases.len().min(6);
                for (idx, (phase_kind, outcome)) in phases.iter().take(count).enumerate() {
                    acq.start(make_acquisition_phase(*phase_kind));
                    if *drop_active && idx + 1 == count {
                        break;
                    }
                    let err = make_error(*outcome);
                    match outcome % 3 {
                        0 => acq.complete(),
                        1 => acq.finish(None),
                        _ => acq.finish(Some(&err)),
                    }
                }
                drop(acq);
            }
            FuzzContinuationOp::AcqLateScopeComplete { phase, complete } => {
                if let Some(obs) = &attempt_obs {
                    let phase = make_acquisition_phase(*phase);
                    let start_attempt_num = obs.current_attempt();
                    if let Some(mut scope) = obs.acquisition_scope(phase) {
                        let _ = start_attempt(&counter, &mut prev_attempt, &mut expected_attempts);
                        let before = req_record.lock().acq_phase_events.len();
                        if *complete {
                            scope.complete();
                        }
                        drop(scope);
                        let rec = req_record.lock();
                        if rec.acq_phase_events.len() > before {
                            let (recorded_attempt, recorded_phase, _) =
                                rec.acq_phase_events[rec.acq_phase_events.len() - 1];
                            assert_eq!(recorded_attempt, start_attempt_num);
                            assert_eq!(recorded_phase, phase);
                        }
                    }
                }
            }
            FuzzContinuationOp::AcqSkip { phase, reason } => {
                if let Some(obs) = &attempt_obs {
                    obs.acquisition_skipped(
                        make_acquisition_phase(*phase),
                        make_skip_reason(*reason),
                    );
                }
            }
            FuzzContinuationOp::AcqPoolLookup { result } => {
                if let Some(obs) = &attempt_obs {
                    obs.pool_lookup(make_pool_lookup_result(*result));
                }
            }
            FuzzContinuationOp::AcqAcquired {
                stream,
                reused,
                version,
                endpoint,
            } => {
                if let Some(obs) = &attempt_obs {
                    let resource = if *stream {
                        ConnectionAcquisitionResource::Stream
                    } else {
                        ConnectionAcquisitionResource::Connection
                    };
                    let ep = endpoint.map(|(ipv6, octets, port, generation)| {
                        make_endpoint(ipv6, octets, port, generation)
                    });
                    obs.acquisition_acquired(
                        resource,
                        allocate_connection_association(),
                        make_version(*version),
                        ep,
                        *reused,
                    );
                }
            }
            FuzzContinuationOp::LinkDial { conn_interest_bits } => {
                if let Some(obs) = &attempt_obs {
                    let link_conn_interest = interest_from_bits(*conn_interest_bits);
                    let link_conn_rec = Arc::new(Mutex::new(ConnectionRecord::default()));
                    let link_provider = RecordingObserver {
                        precision: precision_from_bits(*conn_interest_bits),
                        req_interest: Interest::EMPTY,
                        conn_interest: link_conn_interest,
                        req_record: Arc::new(Mutex::new(RequestRecord::new())),
                        conn_record: link_conn_rec.clone(),
                    };
                    if let Some(conn_owner) = ConnectionObservationOwner::new(&link_provider) {
                        let req_before = req_record.lock().acq_dial_links.len();
                        let attempt_num = obs.current_attempt();
                        obs.link_dial(&conn_owner);
                        let req_links = req_record.lock().acq_dial_links.clone();
                        let conn_links = link_conn_rec.lock().dial_links.clone();
                        let should_link = effective.contains(Interest::CONNECTION_ACQUISITION)
                            && link_conn_interest.contains(Interest::CONNECTION_ESTABLISHMENT);
                        if should_link {
                            assert_eq!(req_links.len(), req_before + 1);
                            assert_eq!(conn_links.len(), 1);
                            let (r_attempt, r_dial) = req_links[req_before];
                            assert_eq!(r_attempt, attempt_num);
                            assert_eq!(r_dial, conn_links[0]);
                            expected_dial_links.push((r_attempt, r_dial));
                            expected_conn_dial_links.push(conn_links[0]);
                        } else {
                            assert_eq!(req_links.len(), req_before);
                            assert!(conn_links.is_empty());
                        }
                    }
                }
            }
            FuzzContinuationOp::RequestBodyEnded { bytes } => {
                if let Some(obs) = &attempt_obs
                    && obs.request_body_enabled()
                {
                    obs.request_body_ended(prev_attempt, *bytes);
                }
            }
            FuzzContinuationOp::RequestBodyFailed { error_kind } => {
                if let Some(obs) = &attempt_obs
                    && obs.request_body_enabled()
                {
                    let err = make_error(*error_kind);
                    obs.request_body_failed(prev_attempt, &err);
                }
            }
            FuzzContinuationOp::ObserveHeaders {
                status,
                version,
                has_version,
                source,
            } => {
                let info = make_response_info(*status, *version, *has_version, *source);
                if let Some(h) = &handle {
                    h.observe_headers(info);
                } else {
                    response_obs.observe_headers(info);
                }
                has_response = true;
                expected_headers += 1;
            }
            FuzzContinuationOp::AttachResponseBody {
                awaiting_handoff,
                chunk_sizes,
                error_at_end,
                poll_count,
                call_handoff,
            } => {
                // Production always calls `observe_headers` before
                // `count_original_data` / `attach_to_response`.
                if has_response
                    && let Some(h) = handle.as_mut()
                    && attached_send.is_none()
                    && attached_local.is_none()
                {
                    let not_finished_yet = req_record.lock().finishes.is_empty();
                    if local_mode {
                        let (resp, bytes) = attach_and_poll::<LocalMode>(
                            h,
                            *awaiting_handoff,
                            chunk_sizes,
                            *error_at_end,
                            *poll_count,
                            *call_handoff,
                        );
                        if not_finished_yet && effective.contains(Interest::RESPONSE_BODY_BYTES) {
                            expected_data_bytes = Some(bytes);
                        }
                        attached_local = Some(resp);
                    } else {
                        let (resp, bytes) = attach_and_poll::<SendMode>(
                            h,
                            *awaiting_handoff,
                            chunk_sizes,
                            *error_at_end,
                            *poll_count,
                            *call_handoff,
                        );
                        if not_finished_yet && effective.contains(Interest::RESPONSE_BODY_BYTES) {
                            expected_data_bytes = Some(bytes);
                        }
                        attached_send = Some(resp);
                    }
                }
            }
            FuzzContinuationOp::FinishEnded => {
                // Production only calls `finish_ended` after `observe_headers`.
                if has_response && let Some(h) = handle.as_mut() {
                    h.finish_ended();
                }
            }
            FuzzContinuationOp::FinishFailed { error_kind } => {
                if let Some(h) = handle.as_mut() {
                    let err = make_error(*error_kind);
                    h.finish_failed(&err);
                }
            }
            FuzzContinuationOp::DropHandle => {
                drop(handle.take());
            }
        }
    }

    drop(attached_send);
    drop(attached_local);
    drop(attempt_obs);
    drop(response_obs);
    drop(handle);

    let rec = req_record.lock();
    rec.assert_interest_respect(effective);

    if effective.contains(Interest::REQUEST_START) {
        assert_eq!(rec.starts, 1);
    }
    if effective.contains(Interest::RESPONSE_HEADERS) {
        assert_eq!(rec.headers, expected_headers);
    }
    assert!(
        rec.finishes.len() <= 1,
        "RequestFinish emitted {} times",
        rec.finishes.len()
    );
    if effective.contains(Interest::REQUEST_FINISH) {
        assert_eq!(
            rec.finishes.len(),
            1,
            "RequestFinish must be emitted exactly once when requested"
        );
        let (_, _, attempt_count, original_data_bytes) = rec.finishes[0];
        // `StartAttempt` ops executed after an earlier `RequestFinish` (e.g.
        // after `finish_failed`, `finish_ended`, or body completion) cannot
        // retroactively update the already-emitted summary.
        assert!(attempt_count <= expected_attempts);
        if effective.contains(Interest::RESPONSE_BODY_BYTES) && expected_data_bytes.is_some() {
            assert_eq!(original_data_bytes, expected_data_bytes);
        }
    }

    assert!(
        rec.acq_phases_open.is_empty(),
        "open acquisition phases left behind: {:?}",
        rec.acq_phases_open
    );
    assert_eq!(
        rec.attempt_rate_limit_started, rec.attempt_rate_limit_ended,
        "unbalanced rate limit events"
    );
    assert_eq!(
        rec.attempt_backoff_started, rec.attempt_backoff_ended,
        "unbalanced backoff events"
    );
    assert_eq!(
        rec.attempt_cleanup_started, rec.attempt_cleanup_ended,
        "unbalanced cleanup events"
    );
    for pair in rec.attempt_failed_seen.windows(2) {
        assert!(pair[0] > 0);
        assert!(
            pair[1] > pair[0],
            "AttemptEvent::Failed must deduplicate per attempt: {:?}",
            rec.attempt_failed_seen
        );
    }
    if let Some(&first) = rec.attempt_failed_seen.first() {
        assert!(first > 0, "AttemptEvent::Failed must ignore attempt 0");
    }
    assert!(
        rec.response_body_events.len() <= 1,
        "ResponseBodyEvent emitted {} times",
        rec.response_body_events.len()
    );
    assert_eq!(rec.acq_dial_links, expected_dial_links);
    assert_eq!(rec.acq_dial_links.len(), expected_conn_dial_links.len());
}
