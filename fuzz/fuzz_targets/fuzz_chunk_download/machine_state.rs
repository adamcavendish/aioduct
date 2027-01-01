use std::collections::BTreeMap;
use std::time::Duration;

use aioduct::__fuzz::chunk_download::{
    BodyStreamOutcome, ChunkDownloadCoordinator, CoordinatorAction, CoordinatorEvent,
    DecodeCapabilities, DownloadCompletion, DownloadConfig, ExpectedChunkRange, FrameDisposition,
    MonoTime, PartAction, PartFinish, PartId, PartStreamMachine, PolicySnapshot, RequestId,
    RetryBudgetEffect,
};
use aioduct::error::{AioductError, ChunkDownloadError};
use aioduct::retry::{RetryBudget, RetryConfig};
use http::{StatusCode, Uri};

use crate::machine_oracle::*;
use crate::runtime::*;
use crate::types::*;

pub(crate) struct FuzzSyncBudget {
    pub(crate) tokens: u32,
    pub(crate) max_tokens: u32,
    pub(crate) active_reservations: usize,
}

impl FuzzSyncBudget {
    pub(crate) fn new(tokens: u32) -> Self {
        Self {
            tokens,
            max_tokens: tokens.max(1),
            active_reservations: 0,
        }
    }

    pub(crate) fn withdraw(&mut self) -> bool {
        if self.tokens > 0 {
            self.tokens -= 1;
            self.active_reservations += 1;
            true
        } else {
            false
        }
    }

    pub(crate) fn consume_on_timer(&mut self) {
        assert!(
            self.active_reservations > 0,
            "timer fired consuming non-existent retry budget reservation"
        );
        self.active_reservations -= 1;
    }

    pub(crate) fn refund(&mut self) {
        assert!(
            self.active_reservations > 0,
            "refund emitted without an active retry budget reservation"
        );
        self.active_reservations -= 1;
        self.tokens = self.tokens.saturating_add(1).min(self.max_tokens);
    }

    pub(crate) fn deposit(&mut self) {
        self.tokens = self.tokens.saturating_add(1).min(self.max_tokens);
    }
}

struct FuzzWorkerSlot {
    part_id: PartId,
    range: ExpectedChunkRange,
    machine: PartStreamMachine,
    initial_resp: Option<FuzzScriptedResponse>,
    active_resp: Option<FuzzScriptedResponse>,
    part_buf: Vec<u8>,
    reserved_budget: bool,
}

pub(crate) fn run_machine_state_fuzz(scenario: FuzzMachineScenario) {
    check_part_stream_chunk_invariance(
        &scenario.chunk_invariance_payload,
        &scenario.chunk_invariance_splits,
        scenario.max_bytes,
    );
    run_ground_truth_machine_fuzz(&scenario);

    let budget_cfg = scenario
        .budget_tokens
        .map(|t| RetryBudget::new(t.min(8), 1));
    let retry = if scenario.max_retries > 0 || budget_cfg.is_some() {
        let mut cfg = RetryConfig::default()
            .max_retries(scenario.max_retries.min(3))
            .initial_backoff(Duration::from_millis(5))
            .max_backoff(Duration::from_millis(20));
        if let Some(b) = budget_cfg {
            cfg = cfg.budget(b);
        }
        Some(cfg)
    } else {
        None
    };

    let config = DownloadConfig {
        probe: scenario.probe.into(),
        sizing: scenario.sizing.into(),
        concurrency: scenario.concurrency.map(|c| c.min(6)),
        max_bytes: scenario.max_bytes,
        validator: scenario.validator_policy.into(),
        retry,
        no_decompression: scenario.no_decompression,
    };
    let effective_conc = config.effective_concurrency();
    let policy = PolicySnapshot {
        decode: DecodeCapabilities {
            gzip: scenario.gzip_supported,
            deflate: false,
            brotli: false,
            zstd: false,
            max_decoded_size: scenario.client_max_decoded_size,
        },
        default_retry: None,
    };

    let mut sync_budget = scenario
        .budget_tokens
        .map(|t| FuzzSyncBudget::new(t.min(8)));
    let mut coord_reserved = false;

    let mut coord =
        ChunkDownloadCoordinator::new(config, PRIMARY_URL.to_owned(), scenario.delivery.into());
    coord.handle_event(CoordinatorEvent::Start);

    let mut now_mono = MonoTime::ZERO;
    let mut get_cursor = 0usize;
    let mut held_resp: Option<(RequestId, FuzzScriptedResponse)> = None;
    let mut held_replacement: Option<FuzzScriptedResponse> = None;
    let mut workers: Vec<FuzzWorkerSlot> = Vec::new();
    let mut seed = scenario.order_seed;
    let mut sink_frames = 0usize;

    let mut full_buf: Vec<u8> = Vec::new();
    let mut single_part_buf: Vec<u8> = Vec::new();
    let mut completed_parts: BTreeMap<u64, (ExpectedChunkRange, Vec<u8>)> = BTreeMap::new();
    let mut ranged_total_size: Option<u64> = None;
    let mut decompressed_len: Option<u64> = None;

    let next_get_resp = |cursor: &mut usize| -> Option<FuzzScriptedResponse> {
        if *cursor >= MAX_FUZZ_REQUESTS || scenario.get_responses.is_empty() {
            return None;
        }
        let idx = (*cursor).min(scenario.get_responses.len() - 1);
        *cursor += 1;
        Some(scenario.get_responses[idx].clone())
    };

    let make_uri = |alt: bool| -> Uri {
        let s = if alt { ALT_URL } else { PRIMARY_URL };
        s.parse().unwrap_or_else(|_| Uri::from_static("/"))
    };

    let mut finished = false;
    for step in 0..256 {
        if scenario.cancel_at_step == Some(step) {
            // Cancel coordinator + all workers and verify exact Refund accounting.
            coord.handle_event(CoordinatorEvent::Cancel);
            while let Some(action) = coord.poll_action() {
                if let CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund) = action {
                    assert!(coord_reserved, "coordinator emitted unexpected Refund");
                    coord_reserved = false;
                    if let Some(ref mut b) = sync_budget {
                        b.refund();
                    }
                } else {
                    assert!(
                        matches!(
                            action,
                            CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund)
                        ),
                        "coordinator emitted non-Refund action after Cancel: {action:?}"
                    );
                }
            }
            assert!(
                !coord.has_active_budget_reservation(),
                "coordinator leaked active budget reservation after Cancel"
            );
            for mut w in workers.drain(..) {
                w.machine.cancel();
                while let Some(act) = w.machine.poll_action() {
                    if let PartAction::RetryBudget(RetryBudgetEffect::Refund) = act {
                        assert!(w.reserved_budget, "worker emitted unexpected Refund");
                        w.reserved_budget = false;
                        if let Some(ref mut b) = sync_budget {
                            b.refund();
                        }
                    } else {
                        assert!(
                            matches!(act, PartAction::RetryBudget(RetryBudgetEffect::Refund)),
                            "worker emitted non-Refund action after cancel: {act:?}"
                        );
                    }
                }
                assert!(!w.machine.has_active_budget_reservation());
            }
            if let Some(ref b) = sync_budget {
                assert_eq!(
                    b.active_reservations, 0,
                    "unrefunded retry budget reservation after Cancel"
                );
            }
            return;
        }

        if let Some(action) = coord.poll_action() {
            match action {
                CoordinatorAction::SendHead { req_id } => {
                    if let Some(err) = fault_to_error(scenario.head_response.send_fault) {
                        coord.handle_event(CoordinatorEvent::RequestFailed {
                            req_id,
                            error: err,
                            policy: Some(policy.clone()),
                        });
                    } else {
                        let status = StatusCode::from_u16(scenario.head_response.status)
                            .unwrap_or(StatusCode::OK);
                        coord.handle_event(CoordinatorEvent::HeadResponse {
                            req_id,
                            status,
                            headers: &scenario.head_response.headers,
                            url: make_uri(scenario.head_response.use_alt_url),
                            now_wall: FUZZ_WALL_TIME,
                            policy: policy.clone(),
                        });
                    }
                }
                CoordinatorAction::SendGet {
                    req_id,
                    opts,
                    initial_attempt,
                } => {
                    // RFC 9110 §13.1.5 invariant: never send If-Range without Range.
                    assert!(
                        opts.if_range.is_none() || opts.range.is_some(),
                        "coordinator emitted If-Range without Range"
                    );
                    let Some(resp) = next_get_resp(&mut get_cursor) else {
                        coord.handle_event(CoordinatorEvent::RequestFailed {
                            req_id,
                            error: AioductError::BodyStream {
                                message: "scripted GET budget exhausted".into(),
                            },
                            policy: Some(policy.clone()),
                        });
                        continue;
                    };
                    if let Some(err) = fault_to_error(resp.send_fault) {
                        coord.handle_event(CoordinatorEvent::RequestFailed {
                            req_id,
                            error: err,
                            policy: Some(policy.clone()),
                        });
                    } else {
                        let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
                        let url = make_uri(resp.use_alt_url);
                        coord.handle_event(CoordinatorEvent::GetResponse {
                            req_id,
                            status,
                            headers: &resp.headers,
                            url,
                            attempt_after_send: initial_attempt,
                            now_wall: FUZZ_WALL_TIME,
                            now_mono,
                            policy: Some(policy.clone()),
                        });
                        held_resp = Some((req_id, resp));
                    }
                }
                CoordinatorAction::DropResponse { req_id } => {
                    if held_resp.as_ref().is_some_and(|(id, _)| *id == req_id) {
                        held_resp = None;
                    }
                }
                CoordinatorAction::ResetFullOutput => {
                    assert!(
                        workers.is_empty(),
                        "ResetFullOutput emitted while ranged workers still active"
                    );
                    full_buf.clear();
                    single_part_buf.clear();
                    completed_parts.clear();
                    ranged_total_size = None;
                    decompressed_len = None;
                }
                CoordinatorAction::PrepareEmptySink
                | CoordinatorAction::PrepareSinglePart206 { .. }
                | CoordinatorAction::PrepareFullOutput { .. } => {
                    assert!(
                        workers.is_empty(),
                        "Prepare* emitted while ranged workers still active"
                    );
                    let result = if scenario.inject_prepare_error {
                        Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                            "injected prepare failure".into(),
                        )))
                    } else {
                        Ok(())
                    };
                    coord.handle_event(CoordinatorEvent::Prepared { result });
                }
                CoordinatorAction::PrepareRanged { total_size, .. } => {
                    assert!(
                        workers.is_empty(),
                        "PrepareRanged emitted while ranged workers still active"
                    );
                    ranged_total_size = Some(total_size);
                    let result = if scenario.inject_prepare_error {
                        Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                            "injected prepare failure".into(),
                        )))
                    } else {
                        Ok(())
                    };
                    coord.handle_event(CoordinatorEvent::Prepared { result });
                }
                CoordinatorAction::StreamSinglePart206 {
                    req_id,
                    total_size,
                    probe_url,
                } => {
                    let resp = held_resp
                        .take()
                        .filter(|(id, _)| *id == req_id)
                        .map(|(_, r)| r);
                    single_part_buf.clear();
                    let mut m = PartStreamMachine::exact_body(total_size, probe_url);
                    let outcome = drive_single_body_sync(
                        &mut m,
                        resp.as_ref(),
                        Some(total_size),
                        &mut single_part_buf,
                        scenario.inject_sink_error_frame_idx,
                        &mut sink_frames,
                    );
                    coord.handle_event(CoordinatorEvent::BodyStreamFinished {
                        req_id,
                        outcome,
                        now_mono,
                    });
                }
                CoordinatorAction::StreamFullBody {
                    req_id,
                    url,
                    max_bytes,
                    client_max_decoded_size,
                } => {
                    let resp = held_resp
                        .take()
                        .filter(|(id, _)| *id == req_id)
                        .map(|(_, r)| r);
                    full_buf.clear();
                    let mut m = PartStreamMachine::full_body(
                        max_bytes,
                        client_max_decoded_size,
                        PRIMARY_URL.to_owned(),
                        url,
                    );
                    let outcome = drive_single_body_sync(
                        &mut m,
                        resp.as_ref(),
                        max_bytes,
                        &mut full_buf,
                        scenario.inject_sink_error_frame_idx,
                        &mut sink_frames,
                    );
                    coord.handle_event(CoordinatorEvent::BodyStreamFinished {
                        req_id,
                        outcome,
                        now_mono,
                    });
                }
                CoordinatorAction::SpawnPart { part_id, spec } => {
                    let range = spec.range;
                    let initial_resp = if spec.initial_part0.is_some() {
                        held_resp.take().map(|(_, r)| r)
                    } else {
                        None
                    };
                    workers.push(FuzzWorkerSlot {
                        part_id,
                        range,
                        machine: PartStreamMachine::ranged(*spec),
                        initial_resp,
                        active_resp: None,
                        part_buf: Vec::new(),
                        reserved_budget: false,
                    });
                    assert!(
                        workers.len() <= effective_conc,
                        "concurrency cap violated: {} > {}",
                        workers.len(),
                        effective_conc
                    );
                }
                CoordinatorAction::CancelWorkers => {
                    held_resp = None;
                    completed_parts.clear();
                    // Drain workers and refund any worker-local reservations, also
                    // delivering trailing PartFailed, PartCompleted, and
                    // PartFallbackCompressed during DrainingWorkers to verify none
                    // clobber the active drain phase.
                    for mut w in workers.drain(..) {
                        w.machine.cancel();
                        while let Some(act) = w.machine.poll_action() {
                            if let PartAction::RetryBudget(RetryBudgetEffect::Refund) = act {
                                assert!(w.reserved_budget);
                                w.reserved_budget = false;
                                if let Some(ref mut b) = sync_budget {
                                    b.refund();
                                }
                            } else {
                                assert!(
                                    matches!(
                                        act,
                                        PartAction::RetryBudget(RetryBudgetEffect::Refund)
                                    ),
                                    "worker emitted non-Refund after cancel: {act:?}"
                                );
                            }
                        }
                        coord.handle_event(CoordinatorEvent::PartFailed {
                            part_id: w.part_id,
                            error: AioductError::Timeout,
                        });
                        assert!(
                            coord.poll_action().is_none(),
                            "trailing PartFailed during drain must not emit actions"
                        );
                        coord.handle_event(CoordinatorEvent::PartCompleted {
                            part_id: w.part_id,
                            encodings: Vec::new(),
                        });
                        assert!(
                            coord.poll_action().is_none(),
                            "trailing PartCompleted during drain must not emit actions"
                        );
                        coord.handle_event(CoordinatorEvent::PartFallbackCompressed {
                            part_id: w.part_id,
                            encodings: vec!["gzip".to_owned()],
                        });
                        assert!(
                            coord.poll_action().is_none(),
                            "trailing PartFallbackCompressed during drain must not emit actions"
                        );
                    }
                    coord.handle_event(CoordinatorEvent::WorkersDrained);
                }
                CoordinatorAction::InspectHeldReplacement { req_id, attempt } => {
                    assert!(
                        workers.is_empty(),
                        "InspectHeldReplacement emitted before workers drained"
                    );
                    let Some(resp) = held_replacement.take() else {
                        assert!(
                            held_replacement.is_some(),
                            "InspectHeldReplacement emitted without a held replacement response"
                        );
                        return;
                    };
                    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
                    let url = make_uri(resp.use_alt_url);
                    coord.handle_event(CoordinatorEvent::GetResponse {
                        req_id,
                        status,
                        headers: &resp.headers,
                        url,
                        attempt_after_send: attempt,
                        now_wall: FUZZ_WALL_TIME,
                        now_mono,
                        policy: None,
                    });
                    held_resp = Some((req_id, resp));
                }
                CoordinatorAction::RetryBudget(effect) => match effect {
                    RetryBudgetEffect::Withdraw => {
                        let granted = sync_budget.as_mut().is_none_or(FuzzSyncBudget::withdraw);
                        if granted && sync_budget.is_some() {
                            coord_reserved = true;
                        }
                        coord.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
                            granted,
                            now_mono,
                        });
                    }
                    RetryBudgetEffect::Refund => {
                        assert!(coord_reserved);
                        coord_reserved = false;
                        if let Some(ref mut b) = sync_budget {
                            b.refund();
                        }
                    }
                    RetryBudgetEffect::Deposit => {
                        if let Some(ref mut b) = sync_budget {
                            b.deposit();
                        }
                    }
                },
                CoordinatorAction::ScheduleTimer { timer_id, deadline } => {
                    assert_eq!(coord.next_timeout(), Some(deadline));
                    // Out-of-phase events during WaitingFullBackoff must preserve
                    // timer deadline and active retry-budget reservation.
                    coord.handle_event(CoordinatorEvent::PartCompleted {
                        part_id: PartId::from_raw(0),
                        encodings: Vec::new(),
                    });
                    coord.handle_event(CoordinatorEvent::PartFallbackCompressed {
                        part_id: PartId::from_raw(0),
                        encodings: vec!["gzip".to_owned()],
                    });
                    coord.handle_event(CoordinatorEvent::WorkersDrained);
                    coord.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
                        granted: false,
                        now_mono,
                    });
                    coord.handle_event(CoordinatorEvent::DecompressFinished { result: Ok(0) });
                    assert!(
                        coord.poll_action().is_none(),
                        "out-of-phase events during WaitingFullBackoff emitted actions"
                    );
                    assert_eq!(coord.next_timeout(), Some(deadline));
                    assert_eq!(coord.has_active_budget_reservation(), coord_reserved);

                    if scenario.early_timer_wake && deadline > now_mono {
                        coord.handle_event(CoordinatorEvent::TimerFired { timer_id, now_mono });
                        assert!(
                            coord.poll_action().is_none(),
                            "early TimerFired must be ignored"
                        );
                    }
                    now_mono = now_mono.max(deadline);
                    if coord_reserved {
                        coord_reserved = false;
                        if let Some(ref mut b) = sync_budget {
                            b.consume_on_timer();
                        }
                    }
                    coord.handle_event(CoordinatorEvent::TimerFired { timer_id, now_mono });
                }
                CoordinatorAction::Decompress { max_bytes, .. } => {
                    let result = if scenario.inject_decompress_error {
                        Err(AioductError::DecodedSizeExceeded {
                            limit_bytes: max_bytes.unwrap_or(64),
                        })
                    } else {
                        let raw_len = if !completed_parts.is_empty() {
                            completed_parts
                                .values()
                                .map(|(_, b)| b.len() as u64)
                                .sum::<u64>()
                        } else {
                            single_part_buf.len() as u64
                        };
                        let decoded = raw_len.min(max_bytes.unwrap_or(u64::MAX));
                        decompressed_len = Some(decoded);
                        Ok(decoded)
                    };
                    coord.handle_event(CoordinatorEvent::DecompressFinished { result });
                }
                CoordinatorAction::Finish(res) => {
                    assert!(
                        coord.poll_action().is_none(),
                        "coordinator emitted actions after Finish"
                    );
                    assert!(
                        !matches!(&res, Err(AioductError::Internal { .. })),
                        "coordinator returned unexpected Internal error: {res:?}"
                    );
                    if let Ok(completion) = res {
                        match completion {
                            DownloadCompletion::Empty => {
                                assert!(full_buf.is_empty());
                                assert!(single_part_buf.is_empty());
                                assert!(completed_parts.is_empty());
                            }
                            DownloadCompletion::Full { total_size } => {
                                assert_eq!(total_size, full_buf.len() as u64);
                                if let Some(limit) = scenario.max_bytes {
                                    assert!(total_size <= limit);
                                }
                            }
                            DownloadCompletion::Assembled { total_size } => {
                                if let Some(limit) = scenario.max_bytes {
                                    assert!(total_size <= limit);
                                }
                                if let Some(dec_len) = decompressed_len {
                                    assert_eq!(total_size, dec_len);
                                } else if ranged_total_size.is_some() {
                                    let mut cursor = 0u64;
                                    for (range, buf) in completed_parts.values() {
                                        assert_eq!(range.start(), cursor);
                                        assert_eq!(buf.len() as u64, range.len());
                                        cursor = cursor.saturating_add(range.len());
                                    }
                                    assert_eq!(cursor, total_size);
                                } else {
                                    assert_eq!(total_size, single_part_buf.len() as u64);
                                }
                            }
                        }
                    }
                    finished = true;
                    break;
                }
            }
            continue;
        }

        // Advance one worker selected deterministically from `order_seed`.
        assert!(
            !workers.is_empty(),
            "coordinator stalled with no pending actions and no active workers"
        );
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let idx = (seed as usize) % workers.len();
        let action = workers[idx].machine.poll_action();
        assert!(
            action.is_some(),
            "worker {} stalled with no pending actions",
            workers[idx].part_id.index()
        );
        match action {
            Some(PartAction::ResetSubrange { part_written }) => {
                assert!(
                    part_written as usize <= workers[idx].part_buf.len(),
                    "ResetSubrange exceeded part_buf length"
                );
                workers[idx].part_buf.truncate(part_written as usize);
            }
            Some(PartAction::ReadInitialBody) => {
                let resp = workers[idx].initial_resp.take();
                let range = workers[idx].range;
                let w = &mut workers[idx];
                pump_worker_frames_sync(
                    &mut w.machine,
                    range,
                    &mut w.part_buf,
                    resp.as_ref(),
                    now_mono,
                    scenario.inject_sink_error_frame_idx,
                    &mut sink_frames,
                );
            }
            Some(PartAction::SendGet {
                opts,
                initial_attempt,
            }) => {
                assert!(
                    opts.if_range.is_none() || opts.range.is_some(),
                    "worker emitted If-Range without Range"
                );
                let Some(resp) = next_get_resp(&mut get_cursor) else {
                    workers[idx]
                        .machine
                        .on_send_error(AioductError::BodyStream {
                            message: "scripted worker GET budget exhausted".into(),
                        });
                    continue;
                };
                if let Some(err) = fault_to_error(resp.send_fault) {
                    workers[idx].machine.on_send_error(err);
                } else {
                    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
                    let url = make_uri(resp.use_alt_url);
                    workers[idx].machine.on_response_headers(
                        status,
                        &resp.headers,
                        url,
                        initial_attempt,
                        FUZZ_WALL_TIME,
                    );
                    workers[idx].active_resp = Some(resp);
                }
            }
            Some(PartAction::ReadBody) => {
                let resp = workers[idx].active_resp.take();
                let range = workers[idx].range;
                let w = &mut workers[idx];
                pump_worker_frames_sync(
                    &mut w.machine,
                    range,
                    &mut w.part_buf,
                    resp.as_ref(),
                    now_mono,
                    scenario.inject_sink_error_frame_idx,
                    &mut sink_frames,
                );
            }
            Some(PartAction::DropBody) => {
                workers[idx].active_resp = None;
            }
            Some(PartAction::RetryBudget(effect)) => match effect {
                RetryBudgetEffect::Withdraw => {
                    let granted = sync_budget.as_mut().is_none_or(FuzzSyncBudget::withdraw);
                    if granted && sync_budget.is_some() {
                        workers[idx].reserved_budget = true;
                    }
                    workers[idx]
                        .machine
                        .on_retry_budget_withdrawn(granted, now_mono);
                }
                RetryBudgetEffect::Refund => {
                    assert!(workers[idx].reserved_budget);
                    workers[idx].reserved_budget = false;
                    if let Some(ref mut b) = sync_budget {
                        b.refund();
                    }
                }
                RetryBudgetEffect::Deposit => {
                    if let Some(ref mut b) = sync_budget {
                        b.deposit();
                    }
                }
            },
            Some(PartAction::ScheduleTimer { id, deadline }) => {
                assert_eq!(workers[idx].machine.next_timeout(), Some(deadline));
                // Out-of-phase events during WaitingBackoff must preserve phase & budget.
                workers[idx].machine.on_body_eof(now_mono);
                workers[idx].machine.on_frame_aborted(now_mono);
                workers[idx]
                    .machine
                    .on_retry_budget_withdrawn(false, now_mono);
                workers[idx]
                    .machine
                    .on_sink_error(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                        "out-of-phase sink err".into(),
                    )));
                assert!(
                    workers[idx].machine.poll_action().is_none(),
                    "out-of-phase worker events during WaitingBackoff emitted actions"
                );
                assert_eq!(workers[idx].machine.next_timeout(), Some(deadline));
                assert_eq!(
                    workers[idx].machine.has_active_budget_reservation(),
                    workers[idx].reserved_budget
                );

                if scenario.early_timer_wake && deadline > now_mono {
                    workers[idx].machine.on_timer_fired(id, now_mono);
                    assert!(workers[idx].machine.poll_action().is_none());
                }
                now_mono = now_mono.max(deadline);
                if workers[idx].reserved_budget {
                    workers[idx].reserved_budget = false;
                    if let Some(ref mut b) = sync_budget {
                        b.consume_on_timer();
                    }
                }
                workers[idx].machine.on_timer_fired(id, now_mono);
            }
            Some(PartAction::Finish(finish)) => {
                let mut slot = workers.swap_remove(idx);
                assert!(
                    slot.machine.poll_action().is_none(),
                    "worker emitted trailing action after Finish"
                );
                assert!(!slot.machine.has_active_budget_reservation());
                match finish {
                    PartFinish::Completed { encodings } => {
                        assert_eq!(slot.part_buf.len() as u64, slot.range.len());
                        completed_parts.insert(slot.range.start(), (slot.range, slot.part_buf));
                        coord.handle_event(CoordinatorEvent::PartCompleted {
                            part_id: slot.part_id,
                            encodings,
                        });
                    }
                    PartFinish::FullReplacement { attempt } => {
                        if held_replacement.is_none() {
                            held_replacement = slot.active_resp.take();
                        }
                        coord.handle_event(CoordinatorEvent::PartFullReplacement {
                            part_id: slot.part_id,
                            attempt,
                        });
                    }
                    PartFinish::FallbackCompressed { encodings } => {
                        coord.handle_event(CoordinatorEvent::PartFallbackCompressed {
                            part_id: slot.part_id,
                            encodings,
                        });
                    }
                    PartFinish::Error(error) => {
                        assert!(
                            !matches!(error, AioductError::Internal { .. }),
                            "worker returned unexpected Internal error: {error:?}"
                        );
                        coord.handle_event(CoordinatorEvent::PartFailed {
                            part_id: slot.part_id,
                            error,
                        });
                    }
                    other @ (PartFinish::SingleBodyCompleted { .. } | PartFinish::BodyError(_)) => {
                        assert!(
                            matches!(other, PartFinish::Completed { .. }),
                            "unexpected single-body finish on ranged worker: {other:?}"
                        );
                    }
                }
            }
            None => {}
        }
    }

    if finished {
        assert!(workers.is_empty(), "finished with active ranged workers");
        assert!(!coord.has_active_budget_reservation());
        if let Some(ref b) = sync_budget {
            assert_eq!(b.active_reservations, 0);
        }
    } else {
        // Bounded step budget exhausted: ensure cancel cleanly refunds everything.
        coord.handle_event(CoordinatorEvent::Cancel);
        while let Some(action) = coord.poll_action() {
            if let CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund) = action {
                assert!(coord_reserved);
                coord_reserved = false;
                if let Some(ref mut b) = sync_budget {
                    b.refund();
                }
            }
        }
        assert!(!coord_reserved);
        for mut w in workers.drain(..) {
            w.machine.cancel();
            while let Some(act) = w.machine.poll_action() {
                if let PartAction::RetryBudget(RetryBudgetEffect::Refund) = act {
                    assert!(w.reserved_budget);
                    w.reserved_budget = false;
                    if let Some(ref mut b) = sync_budget {
                        b.refund();
                    }
                }
            }
            assert!(!w.reserved_budget);
        }
        if let Some(ref b) = sync_budget {
            assert_eq!(b.active_reservations, 0);
        }
    }
}

fn drive_single_body_sync(
    machine: &mut PartStreamMachine,
    resp: Option<&FuzzScriptedResponse>,
    max_len: Option<u64>,
    out_buf: &mut Vec<u8>,
    inject_sink_idx: Option<usize>,
    sink_frames: &mut usize,
) -> BodyStreamOutcome {
    let mut terminated = false;
    if let Some(r) = resp {
        for frame in &r.body_frames {
            match machine.on_frame(frame.len()) {
                FrameDisposition::Write {
                    part_offset,
                    object_offset,
                } => {
                    assert_eq!(part_offset, object_offset);
                    assert_eq!(part_offset as usize, out_buf.len());
                    if let Some(limit) = max_len {
                        assert!(
                            part_offset
                                .checked_add(frame.len() as u64)
                                .is_some_and(|e| e <= limit),
                            "single-body write exceeded limit"
                        );
                    }
                    let idx = *sink_frames;
                    *sink_frames += 1;
                    if inject_sink_idx == Some(idx) {
                        machine.on_sink_error(AioductError::ChunkDownload(
                            ChunkDownloadError::Sink("injected sink error".into()),
                        ));
                        terminated = true;
                        break;
                    }
                    out_buf.extend_from_slice(frame);
                }
                FrameDisposition::IgnoreEmpty => {
                    assert!(frame.is_empty());
                }
                FrameDisposition::AbortBody => {
                    terminated = true;
                    break;
                }
            }
        }
        if !terminated && let Some(err) = fault_to_error(r.trailing_body_fault) {
            machine.on_body_error(err, MonoTime::ZERO);
            terminated = true;
        }
    }
    if !terminated {
        machine.on_body_eof(MonoTime::ZERO);
    }
    let action = machine.poll_action();
    assert!(
        machine.poll_action().is_none(),
        "single-body machine emitted trailing action after Finish"
    );
    assert!(
        matches!(
            action,
            Some(PartAction::Finish(
                PartFinish::SingleBodyCompleted { .. }
                    | PartFinish::BodyError(_)
                    | PartFinish::Error(_)
            ))
        ),
        "unexpected single-body terminal action: {action:?}"
    );
    match action {
        Some(PartAction::Finish(PartFinish::SingleBodyCompleted { written })) => {
            assert_eq!(written as usize, out_buf.len());
            BodyStreamOutcome::Completed { written }
        }
        Some(PartAction::Finish(PartFinish::BodyError(err))) => BodyStreamOutcome::BodyError(err),
        Some(PartAction::Finish(PartFinish::Error(err))) => BodyStreamOutcome::SinkError(err),
        _ => BodyStreamOutcome::Completed { written: 0 },
    }
}

fn pump_worker_frames_sync(
    machine: &mut PartStreamMachine,
    range: ExpectedChunkRange,
    part_buf: &mut Vec<u8>,
    resp: Option<&FuzzScriptedResponse>,
    now_mono: MonoTime,
    inject_sink_idx: Option<usize>,
    sink_frames: &mut usize,
) {
    let mut terminated = false;
    if let Some(r) = resp {
        for frame in &r.body_frames {
            match machine.on_frame(frame.len()) {
                FrameDisposition::Write {
                    part_offset,
                    object_offset,
                } => {
                    assert_eq!(part_offset as usize, part_buf.len());
                    assert_eq!(object_offset, range.start() + part_offset);
                    assert!(
                        part_offset
                            .checked_add(frame.len() as u64)
                            .is_some_and(|e| e <= range.len()),
                        "worker frame exceeded part length"
                    );
                    assert!(
                        object_offset
                            .checked_add(frame.len() as u64)
                            .is_some_and(|e| e <= range.total()),
                        "worker frame exceeded representation total length"
                    );
                    let idx = *sink_frames;
                    *sink_frames += 1;
                    if inject_sink_idx == Some(idx) {
                        machine.on_sink_error(AioductError::ChunkDownload(
                            ChunkDownloadError::Sink("injected worker sink error".into()),
                        ));
                        terminated = true;
                        break;
                    }
                    part_buf.extend_from_slice(frame);
                }
                FrameDisposition::IgnoreEmpty => {
                    assert!(frame.is_empty());
                }
                FrameDisposition::AbortBody => {
                    machine.on_frame_aborted(now_mono);
                    terminated = true;
                    break;
                }
            }
        }
        if !terminated && let Some(err) = fault_to_error(r.trailing_body_fault) {
            machine.on_body_error(err, now_mono);
            terminated = true;
        }
    }
    if !terminated {
        machine.on_body_eof(now_mono);
    }
}
