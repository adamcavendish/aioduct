use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use aioduct::__fuzz::chunk_download::{
    BodyStreamOutcome, ChunkDownloadCoordinator, CoordinatorAction, CoordinatorEvent,
    DecodeCapabilities, DeliveryMode, DownloadCompletion, DownloadConfig, EncodedPartPolicy,
    ExpectedChunkRange, FrameDisposition, GetOptions, MonoTime, OmittedEncodingPolicy, PartAction,
    PartFinish, PartId, PartSizing, PartStreamMachine, PolicySnapshot, RangedPartSpec,
    RangedPhaseConfig, RequestId, RetryBudgetEffect, SelectedValidator,
};
use aioduct::chunk_download::Validator;
use aioduct::error::{AioductError, ChunkDownloadError};
use aioduct::retry::{RetryBudget, RetryConfig};
use http::header::{ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG};
use http::{HeaderMap, HeaderValue, StatusCode, Uri};

use crate::machine_state::FuzzSyncBudget;
use crate::types::*;

pub(crate) fn slice_payload_by_splits<'a>(payload: &'a [u8], splits: &[u8]) -> Vec<&'a [u8]> {
    let mut slices = Vec::new();
    let mut cursor = 0usize;
    for &s in splits {
        if cursor >= payload.len() {
            break;
        }
        let step = usize::from(s % 16);
        let end = cursor.saturating_add(step).min(payload.len());
        slices.push(&payload[cursor..end]);
        cursor = end;
    }
    if cursor < payload.len() {
        slices.push(&payload[cursor..]);
    }
    slices
}

pub(crate) fn check_part_stream_chunk_invariance(
    payload: &[u8],
    splits: &[u8],
    max_bytes: Option<u64>,
) {
    let url: Uri = PRIMARY_URL
        .parse()
        .unwrap_or_else(|_| Uri::from_static("/"));
    let custom_slices = slice_payload_by_splits(payload, splits);
    let one_byte_slices: Vec<&[u8]> = payload.chunks(1).collect();

    // 1. Full-body frame-split invariance.
    let run_full = |chunks: &[&[u8]]| -> Result<Vec<u8>, AioductError> {
        let mut m =
            PartStreamMachine::full_body(max_bytes, None, PRIMARY_URL.to_owned(), url.clone());
        let mut out = Vec::new();
        let mut aborted = false;
        for chunk in chunks {
            match m.on_frame(chunk.len()) {
                FrameDisposition::Write {
                    part_offset,
                    object_offset,
                } => {
                    assert_eq!(part_offset, object_offset);
                    assert_eq!(part_offset as usize, out.len());
                    out.extend_from_slice(chunk);
                }
                FrameDisposition::IgnoreEmpty => {
                    assert!(chunk.is_empty());
                }
                FrameDisposition::AbortBody => {
                    aborted = true;
                    break;
                }
            }
        }
        if !aborted {
            m.on_body_eof(MonoTime::ZERO);
        }
        let action = m.poll_action();
        assert!(
            m.poll_action().is_none(),
            "full_body emitted trailing action after Finish"
        );
        assert!(
            matches!(
                action,
                Some(PartAction::Finish(
                    PartFinish::SingleBodyCompleted { .. } | PartFinish::BodyError(_)
                ))
            ),
            "unexpected full_body terminal action: {action:?}"
        );
        match action {
            Some(PartAction::Finish(PartFinish::SingleBodyCompleted { written })) => {
                assert_eq!(written as usize, out.len());
                Ok(out)
            }
            Some(PartAction::Finish(PartFinish::BodyError(err))) => Err(err),
            _ => Ok(out),
        }
    };

    let whole = run_full(&[payload]);
    let custom = run_full(&custom_slices);
    let bytewise = run_full(&one_byte_slices);
    assert_eq!(
        whole, custom,
        "PartStreamMachine::full_body must be chunk-split invariant"
    );
    assert_eq!(
        whole, bytewise,
        "PartStreamMachine::full_body must be bytewise invariant"
    );

    // 2. Exact-length frame-split invariance: exact, truncated, and oversized.
    let run_exact_len = |expected_len: u64, chunks: &[&[u8]]| -> Result<Vec<u8>, AioductError> {
        let mut m = PartStreamMachine::exact_body(expected_len, url.clone());
        let mut out = Vec::new();
        let mut aborted = false;
        for chunk in chunks {
            match m.on_frame(chunk.len()) {
                FrameDisposition::Write {
                    part_offset,
                    object_offset,
                } => {
                    assert_eq!(part_offset, object_offset);
                    assert_eq!(part_offset as usize, out.len());
                    assert!(
                        part_offset
                            .checked_add(chunk.len() as u64)
                            .is_some_and(|e| e <= expected_len)
                    );
                    out.extend_from_slice(chunk);
                }
                FrameDisposition::IgnoreEmpty => {
                    assert!(chunk.is_empty());
                }
                FrameDisposition::AbortBody => {
                    aborted = true;
                    break;
                }
            }
        }
        if !aborted {
            m.on_body_eof(MonoTime::ZERO);
        }
        let action = m.poll_action();
        assert!(
            m.poll_action().is_none(),
            "exact_body emitted trailing action after Finish"
        );
        assert!(
            matches!(
                action,
                Some(PartAction::Finish(
                    PartFinish::SingleBodyCompleted { .. } | PartFinish::BodyError(_)
                ))
            ),
            "unexpected exact_body terminal action: {action:?}"
        );
        match action {
            Some(PartAction::Finish(PartFinish::SingleBodyCompleted { written })) => {
                assert_eq!(written as usize, out.len());
                Ok(out)
            }
            Some(PartAction::Finish(PartFinish::BodyError(err))) => Err(err),
            _ => Ok(out),
        }
    };

    let exact_len = payload.len() as u64;
    assert_eq!(run_exact_len(exact_len, &[payload]), Ok(payload.to_vec()));
    assert_eq!(
        run_exact_len(exact_len, &custom_slices),
        Ok(payload.to_vec())
    );
    assert_eq!(
        run_exact_len(exact_len, &one_byte_slices),
        Ok(payload.to_vec())
    );

    // Truncated exact_body: expected_len = payload.len() + 1.
    let trunc_whole = run_exact_len(exact_len + 1, &[payload]);
    let trunc_custom = run_exact_len(exact_len + 1, &custom_slices);
    let trunc_bytewise = run_exact_len(exact_len + 1, &one_byte_slices);
    assert!(matches!(
        &trunc_whole,
        Err(err) if matches!(
            err.chunk_download(),
            Some(ChunkDownloadError::BodyLengthMismatch { expected, actual: Some(actual) })
                if *expected == exact_len + 1 && *actual == exact_len
        )
    ));
    assert_eq!(trunc_whole, trunc_custom);
    assert_eq!(trunc_whole, trunc_bytewise);

    // Oversized exact_body: expected_len = payload.len() - 1.
    if exact_len > 0 {
        let over_whole = run_exact_len(exact_len - 1, &[payload]);
        let over_custom = run_exact_len(exact_len - 1, &custom_slices);
        let over_bytewise = run_exact_len(exact_len - 1, &one_byte_slices);
        assert!(matches!(
            &over_whole,
            Err(err) if matches!(
                err.chunk_download(),
                Some(ChunkDownloadError::BodyLengthMismatch { expected, actual: None })
                    if *expected == exact_len - 1
            )
        ));
        assert_eq!(over_whole, over_custom);
        assert_eq!(over_whole, over_bytewise);
    }

    // 3. Ranged PartStreamMachine frame-split invariance including short-prefix
    //    continuation and mid-body retry with ResetSubrange rollback.
    if payload.len() >= 2 {
        let total = payload.len() as u64;
        let mid = (payload.len() / 2).max(1);
        let part1 = &payload[..mid];
        let part2 = &payload[mid..];
        let part1_custom = slice_payload_by_splits(part1, splits);
        let part2_custom = slice_payload_by_splits(part2, splits);
        let part1_bytes: Vec<&[u8]> = part1.chunks(1).collect();
        let part2_bytes: Vec<&[u8]> = part2.chunks(1).collect();

        let shared = Arc::new(RangedPhaseConfig {
            url: PRIMARY_URL.to_owned(),
            probe_url: url.clone(),
            validator: SelectedValidator::StrongEtag(HeaderValue::from_static("\"inv-v1\"")),
            probe_encodings: None,
            omitted_encoding: OmittedEncodingPolicy::RequireExplicit,
            encoded_part: EncodedPartPolicy::StreamRaw,
            no_decompression: false,
            max_bytes: None,
            retry_override: Some(
                RetryConfig::default()
                    .max_retries(2)
                    .initial_backoff(Duration::from_millis(5))
                    .budget(RetryBudget::new(4, 1)),
            ),
            policy: PolicySnapshot::default(),
        });

        let run_ranged = |sub1: &[&[u8]], sub2: &[&[u8]]| -> Vec<u8> {
            let Ok(range) = ExpectedChunkRange::new(0, total - 1, total) else {
                return payload.to_vec();
            };
            let mut m = PartStreamMachine::ranged(RangedPartSpec {
                shared: Arc::clone(&shared),
                range,
                initial_part0: None,
            });
            let mut buf = Vec::new();
            let mut now = MonoTime::ZERO;
            let mut req_idx = 0usize;
            let mut failed_sub2_once = false;

            loop {
                let action = m.poll_action();
                assert!(
                    action.is_some(),
                    "ranged invariance machine stalled without action"
                );
                match action {
                    Some(PartAction::SendGet {
                        opts,
                        initial_attempt,
                    }) => {
                        assert!(opts.range.is_some());
                        assert!(opts.if_range.is_some());
                        let (start, end, len) = if req_idx == 0 {
                            (0usize, mid - 1, mid)
                        } else {
                            (mid, payload.len() - 1, payload.len() - mid)
                        };
                        let mut headers = HeaderMap::new();
                        if let Ok(hv) =
                            HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                        {
                            headers.insert(CONTENT_RANGE, hv);
                        }
                        if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
                            headers.insert(CONTENT_LENGTH, hv);
                        }
                        headers.insert(ETAG, HeaderValue::from_static("\"inv-v1\""));
                        m.on_response_headers(
                            StatusCode::PARTIAL_CONTENT,
                            &headers,
                            url.clone(),
                            initial_attempt,
                            FUZZ_WALL_TIME,
                        );
                        req_idx += 1;
                    }
                    Some(PartAction::ResetSubrange { part_written }) => {
                        assert!(part_written as usize <= buf.len());
                        buf.truncate(part_written as usize);
                    }
                    Some(PartAction::ReadBody) => {
                        if req_idx == 1 {
                            for chunk in sub1 {
                                match m.on_frame(chunk.len()) {
                                    FrameDisposition::Write {
                                        part_offset,
                                        object_offset,
                                    } => {
                                        assert_eq!(part_offset, object_offset);
                                        assert_eq!(part_offset as usize, buf.len());
                                        buf.extend_from_slice(chunk);
                                    }
                                    FrameDisposition::IgnoreEmpty => assert!(chunk.is_empty()),
                                    disp @ FrameDisposition::AbortBody => {
                                        assert_ne!(disp, FrameDisposition::AbortBody);
                                    }
                                }
                            }
                            m.on_body_eof(now);
                        } else if !failed_sub2_once {
                            // Inject transient mid-body error after writing first non-empty frame
                            // to verify ResetSubrange rollback + retry invariance.
                            failed_sub2_once = true;
                            if let Some(first) = sub2.iter().find(|c| !c.is_empty()) {
                                match m.on_frame(first.len()) {
                                    FrameDisposition::Write {
                                        part_offset,
                                        object_offset,
                                    } => {
                                        assert_eq!(part_offset, object_offset);
                                        assert_eq!(part_offset as usize, buf.len());
                                        buf.extend_from_slice(first);
                                    }
                                    FrameDisposition::IgnoreEmpty => {}
                                    disp @ FrameDisposition::AbortBody => {
                                        assert_ne!(disp, FrameDisposition::AbortBody);
                                    }
                                }
                            }
                            m.on_body_error(AioductError::Timeout, now);
                        } else {
                            for chunk in sub2 {
                                match m.on_frame(chunk.len()) {
                                    FrameDisposition::Write {
                                        part_offset,
                                        object_offset,
                                    } => {
                                        assert_eq!(part_offset, object_offset);
                                        assert_eq!(part_offset as usize, buf.len());
                                        buf.extend_from_slice(chunk);
                                    }
                                    FrameDisposition::IgnoreEmpty => assert!(chunk.is_empty()),
                                    disp @ FrameDisposition::AbortBody => {
                                        assert_ne!(disp, FrameDisposition::AbortBody);
                                    }
                                }
                            }
                            m.on_body_eof(now);
                        }
                    }
                    Some(PartAction::RetryBudget(RetryBudgetEffect::Withdraw)) => {
                        m.on_retry_budget_withdrawn(true, now);
                    }
                    Some(PartAction::RetryBudget(RetryBudgetEffect::Deposit)) => {}
                    Some(PartAction::ScheduleTimer { id, deadline }) => {
                        now = now.max(deadline);
                        m.on_timer_fired(id, now);
                    }
                    Some(PartAction::Finish(PartFinish::Completed { .. })) => {
                        assert!(
                            m.poll_action().is_none(),
                            "ranged machine emitted trailing action after Completed"
                        );
                        return buf;
                    }
                    other => {
                        assert!(
                            matches!(
                                other,
                                Some(PartAction::Finish(PartFinish::Completed { .. }))
                            ),
                            "unexpected ranged invariance action: {other:?}"
                        );
                        return buf;
                    }
                }
            }
        };

        assert_eq!(run_ranged(&[part1], &[part2]), payload);
        assert_eq!(run_ranged(&part1_custom, &part2_custom), payload);
        assert_eq!(run_ranged(&part1_bytes, &part2_bytes), payload);
    }
}

/// Deterministic ground-truth payload mode verifying byte-for-byte reassembled
/// equality across `SingleBuffer`, `Chunks`, and `Sink` delivery modes.
pub(crate) fn run_ground_truth_machine_fuzz(scenario: &FuzzMachineScenario) {
    let payload = &scenario.chunk_invariance_payload;
    let replacement_payload: Vec<u8> = payload.iter().rev().copied().collect();
    let url: Uri = PRIMARY_URL
        .parse()
        .unwrap_or_else(|_| Uri::from_static("/"));
    let total = payload.len() as u64;
    let prefix_cap = ((scenario.order_seed % 5) + 1).max(1);
    let gt_mode = scenario.order_seed % 4;

    let sanitized_sizing = match scenario.sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 6)),
        FuzzPartSizing::ChunkBytes(b) => PartSizing::ChunkBytes(b.clamp(1, 32)),
    };
    let sanitized_conc = scenario.concurrency.map(|c| c.clamp(1, 4));
    let retry_cfg = RetryConfig::default()
        .max_retries(2)
        .initial_backoff(Duration::from_millis(2))
        .max_backoff(Duration::from_millis(8))
        .budget(RetryBudget::new(4, 1));

    for delivery in [
        DeliveryMode::SingleBuffer,
        DeliveryMode::Chunks,
        DeliveryMode::Sink,
    ] {
        let config = DownloadConfig {
            probe: scenario.probe.into(),
            sizing: sanitized_sizing,
            concurrency: sanitized_conc,
            max_bytes: scenario.max_bytes,
            validator: Validator::Strong,
            retry: Some(retry_cfg.clone()),
            no_decompression: false,
        };
        let policy = PolicySnapshot {
            decode: DecodeCapabilities {
                gzip: true,
                deflate: false,
                brotli: false,
                zstd: false,
                max_decoded_size: None,
            },
            default_retry: None,
        };

        let mut sync_budget = FuzzSyncBudget::new(4);
        let mut coord_reserved = false;
        let mut coord = ChunkDownloadCoordinator::new(config, PRIMARY_URL.to_owned(), delivery);
        coord.handle_event(CoordinatorEvent::Start);

        let mut now_mono = MonoTime::ZERO;
        let mut seed = scenario.order_seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut get_count = 0usize;
        let mut transient_injected = false;
        let mut replacement_triggered = false;

        let mut held_resp: Option<(RequestId, Vec<u8>, bool)> = None;
        let mut held_replacement: Option<(StatusCode, HeaderMap, Vec<u8>)> = None;

        struct GtWorker {
            part_id: PartId,
            range: ExpectedChunkRange,
            machine: PartStreamMachine,
            initial_body: Option<Vec<u8>>,
            active_body: Option<(Vec<u8>, bool)>,
            active_repl: Option<(StatusCode, HeaderMap, Vec<u8>)>,
            part_buf: Vec<u8>,
            reserved_budget: bool,
        }
        let mut workers: Vec<GtWorker> = Vec::new();
        let mut single_buf = Vec::new();
        let mut chunks_map: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut sink_buf: Vec<u8> = Vec::new();

        let write_delivery = |deliv: DeliveryMode,
                              single: &mut Vec<u8>,
                              sink: &mut Vec<u8>,
                              offset: u64,
                              data: &[u8]| {
            match deliv {
                DeliveryMode::SingleBuffer | DeliveryMode::Chunks => {
                    assert_eq!(offset as usize, single.len());
                    single.extend_from_slice(data);
                }
                DeliveryMode::Sink => {
                    let start = offset as usize;
                    let end = start + data.len();
                    if sink.len() < end {
                        sink.resize(end, 0);
                    }
                    sink[start..end].copy_from_slice(data);
                }
            }
        };

        let parse_req_range = |opts: &GetOptions| -> Option<(usize, usize)> {
            let hv = opts.range.as_ref()?.to_str().ok()?;
            let spec = hv.strip_prefix("bytes=")?;
            let (s, e) = spec.split_once('-')?;
            let start: usize = s.parse().ok()?;
            let end: usize = e.parse().ok()?;
            Some((start, end))
        };

        let mut outcome: Option<Result<DownloadCompletion, AioductError>> = None;
        for _ in 0..512 {
            if let Some(action) = coord.poll_action() {
                match action {
                    CoordinatorAction::SendHead { req_id } => {
                        let mut headers = HeaderMap::new();
                        headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                        if let Ok(hv) = HeaderValue::from_str(&total.to_string()) {
                            headers.insert(CONTENT_LENGTH, hv);
                        }
                        headers.insert(ETAG, HeaderValue::from_static("\"gt-v1\""));
                        coord.handle_event(CoordinatorEvent::HeadResponse {
                            req_id,
                            status: StatusCode::OK,
                            headers: &headers,
                            url: url.clone(),
                            now_wall: FUZZ_WALL_TIME,
                            policy: policy.clone(),
                        });
                    }
                    CoordinatorAction::SendGet {
                        req_id,
                        opts,
                        initial_attempt,
                    } => {
                        assert!(opts.if_range.is_none() || opts.range.is_some());
                        get_count += 1;
                        if let Some((start, req_end)) = parse_req_range(&opts) {
                            if payload.is_empty() || start >= payload.len() {
                                let mut headers = HeaderMap::new();
                                if let Ok(hv) = HeaderValue::from_str(&format!("bytes */{total}")) {
                                    headers.insert(CONTENT_RANGE, hv);
                                }
                                coord.handle_event(CoordinatorEvent::GetResponse {
                                    req_id,
                                    status: StatusCode::RANGE_NOT_SATISFIABLE,
                                    headers: &headers,
                                    url: url.clone(),
                                    attempt_after_send: initial_attempt,
                                    now_wall: FUZZ_WALL_TIME,
                                    now_mono,
                                    policy: Some(policy.clone()),
                                });
                                held_resp = Some((req_id, Vec::new(), false));
                            } else {
                                let max_end =
                                    start.saturating_add(prefix_cap as usize - 1).min(req_end);
                                let end = max_end.min(payload.len() - 1);
                                let slice = payload[start..=end].to_vec();
                                let mut headers = HeaderMap::new();
                                if let Ok(hv) =
                                    HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                                {
                                    headers.insert(CONTENT_RANGE, hv);
                                }
                                if let Ok(hv) = HeaderValue::from_str(&slice.len().to_string()) {
                                    headers.insert(CONTENT_LENGTH, hv);
                                }
                                headers.insert(ETAG, HeaderValue::from_static("\"gt-v1\""));
                                coord.handle_event(CoordinatorEvent::GetResponse {
                                    req_id,
                                    status: StatusCode::PARTIAL_CONTENT,
                                    headers: &headers,
                                    url: url.clone(),
                                    attempt_after_send: initial_attempt,
                                    now_wall: FUZZ_WALL_TIME,
                                    now_mono,
                                    policy: Some(policy.clone()),
                                });
                                held_resp = Some((req_id, slice, false));
                            }
                        } else {
                            let body = if replacement_triggered {
                                replacement_payload.clone()
                            } else {
                                payload.clone()
                            };
                            let mut headers = HeaderMap::new();
                            if let Ok(hv) = HeaderValue::from_str(&body.len().to_string()) {
                                headers.insert(CONTENT_LENGTH, hv);
                            }
                            let inject_fail = gt_mode == 3 && !transient_injected;
                            if inject_fail {
                                transient_injected = true;
                            }
                            coord.handle_event(CoordinatorEvent::GetResponse {
                                req_id,
                                status: StatusCode::OK,
                                headers: &headers,
                                url: url.clone(),
                                attempt_after_send: initial_attempt,
                                now_wall: FUZZ_WALL_TIME,
                                now_mono,
                                policy: Some(policy.clone()),
                            });
                            held_resp = Some((req_id, body, inject_fail));
                        }
                    }
                    CoordinatorAction::DropResponse { req_id } => {
                        if held_resp.as_ref().is_some_and(|(id, _, _)| *id == req_id) {
                            held_resp = None;
                        }
                    }
                    CoordinatorAction::ResetFullOutput => {
                        assert!(workers.is_empty());
                        single_buf.clear();
                        chunks_map.clear();
                        sink_buf.clear();
                    }
                    CoordinatorAction::PrepareEmptySink
                    | CoordinatorAction::PrepareSinglePart206 { .. }
                    | CoordinatorAction::PrepareFullOutput { .. }
                    | CoordinatorAction::PrepareRanged { .. } => {
                        assert!(workers.is_empty());
                        coord.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
                    }
                    CoordinatorAction::StreamSinglePart206 {
                        req_id,
                        total_size,
                        probe_url,
                    } => {
                        let (_, body, fail) = held_resp
                            .take()
                            .filter(|(id, _, _)| *id == req_id)
                            .unwrap_or((req_id, Vec::new(), false));
                        let mut m = PartStreamMachine::exact_body(total_size, probe_url);
                        let slices =
                            slice_payload_by_splits(&body, &scenario.chunk_invariance_splits);
                        for s in slices {
                            match m.on_frame(s.len()) {
                                FrameDisposition::Write { object_offset, .. } => {
                                    write_delivery(
                                        delivery,
                                        &mut single_buf,
                                        &mut sink_buf,
                                        object_offset,
                                        s,
                                    );
                                }
                                FrameDisposition::IgnoreEmpty => {}
                                disp @ FrameDisposition::AbortBody => {
                                    assert_ne!(disp, FrameDisposition::AbortBody);
                                }
                            }
                        }
                        if fail {
                            m.on_body_error(AioductError::Timeout, now_mono);
                        } else {
                            m.on_body_eof(now_mono);
                        }
                        let act = m.poll_action();
                        assert!(m.poll_action().is_none());
                        let body_outcome = match act {
                            Some(PartAction::Finish(PartFinish::SingleBodyCompleted {
                                written,
                            })) => BodyStreamOutcome::Completed { written },
                            Some(PartAction::Finish(PartFinish::BodyError(err))) => {
                                BodyStreamOutcome::BodyError(err)
                            }
                            other => {
                                assert!(
                                    matches!(
                                        other,
                                        Some(PartAction::Finish(
                                            PartFinish::SingleBodyCompleted { .. }
                                        ))
                                    ),
                                    "unexpected gt single-part finish: {other:?}"
                                );
                                BodyStreamOutcome::Completed { written: 0 }
                            }
                        };
                        coord.handle_event(CoordinatorEvent::BodyStreamFinished {
                            req_id,
                            outcome: body_outcome,
                            now_mono,
                        });
                    }
                    CoordinatorAction::StreamFullBody {
                        req_id,
                        url: resp_url,
                        max_bytes,
                        client_max_decoded_size,
                    } => {
                        let (_, body, fail) = held_resp
                            .take()
                            .filter(|(id, _, _)| *id == req_id)
                            .unwrap_or((req_id, Vec::new(), false));
                        let mut m = PartStreamMachine::full_body(
                            max_bytes,
                            client_max_decoded_size,
                            PRIMARY_URL.to_owned(),
                            resp_url,
                        );
                        let slices =
                            slice_payload_by_splits(&body, &scenario.chunk_invariance_splits);
                        let mut aborted = false;
                        for s in slices {
                            match m.on_frame(s.len()) {
                                FrameDisposition::Write { object_offset, .. } => {
                                    write_delivery(
                                        delivery,
                                        &mut single_buf,
                                        &mut sink_buf,
                                        object_offset,
                                        s,
                                    );
                                }
                                FrameDisposition::IgnoreEmpty => {}
                                FrameDisposition::AbortBody => {
                                    aborted = true;
                                    break;
                                }
                            }
                        }
                        if !aborted {
                            if fail {
                                m.on_body_error(AioductError::Timeout, now_mono);
                            } else {
                                m.on_body_eof(now_mono);
                            }
                        }
                        let act = m.poll_action();
                        assert!(m.poll_action().is_none());
                        let body_outcome = match act {
                            Some(PartAction::Finish(PartFinish::SingleBodyCompleted {
                                written,
                            })) => BodyStreamOutcome::Completed { written },
                            Some(PartAction::Finish(PartFinish::BodyError(err))) => {
                                BodyStreamOutcome::BodyError(err)
                            }
                            other => {
                                assert!(
                                    matches!(
                                        other,
                                        Some(PartAction::Finish(
                                            PartFinish::SingleBodyCompleted { .. }
                                        ))
                                    ),
                                    "unexpected gt full finish: {other:?}"
                                );
                                BodyStreamOutcome::Completed { written: 0 }
                            }
                        };
                        coord.handle_event(CoordinatorEvent::BodyStreamFinished {
                            req_id,
                            outcome: body_outcome,
                            now_mono,
                        });
                    }
                    CoordinatorAction::SpawnPart { part_id, spec } => {
                        let range = spec.range;
                        let initial_body = if spec.initial_part0.is_some() {
                            held_resp.take().map(|(_, b, _)| b)
                        } else {
                            None
                        };
                        workers.push(GtWorker {
                            part_id,
                            range,
                            machine: PartStreamMachine::ranged(*spec),
                            initial_body,
                            active_body: None,
                            active_repl: None,
                            part_buf: Vec::new(),
                            reserved_budget: false,
                        });
                    }
                    CoordinatorAction::CancelWorkers => {
                        held_resp = None;
                        chunks_map.clear();
                        sink_buf.clear();
                        for mut w in workers.drain(..) {
                            w.machine.cancel();
                            while let Some(act) = w.machine.poll_action() {
                                if let PartAction::RetryBudget(RetryBudgetEffect::Refund) = act {
                                    assert!(w.reserved_budget);
                                    w.reserved_budget = false;
                                    sync_budget.refund();
                                }
                            }
                        }
                        coord.handle_event(CoordinatorEvent::WorkersDrained);
                    }
                    CoordinatorAction::InspectHeldReplacement { req_id, attempt } => {
                        assert!(workers.is_empty());
                        let Some((status, headers, body)) = held_replacement.take() else {
                            assert!(
                                held_replacement.is_some(),
                                "gt InspectHeldReplacement missing held replacement"
                            );
                            return;
                        };
                        coord.handle_event(CoordinatorEvent::GetResponse {
                            req_id,
                            status,
                            headers: &headers,
                            url: url.clone(),
                            attempt_after_send: attempt,
                            now_wall: FUZZ_WALL_TIME,
                            now_mono,
                            policy: None,
                        });
                        held_resp = Some((req_id, body, false));
                    }
                    CoordinatorAction::RetryBudget(effect) => match effect {
                        RetryBudgetEffect::Withdraw => {
                            let granted = sync_budget.withdraw();
                            if granted {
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
                            sync_budget.refund();
                        }
                        RetryBudgetEffect::Deposit => sync_budget.deposit(),
                    },
                    CoordinatorAction::ScheduleTimer { timer_id, deadline } => {
                        now_mono = now_mono.max(deadline);
                        if coord_reserved {
                            coord_reserved = false;
                            sync_budget.consume_on_timer();
                        }
                        coord.handle_event(CoordinatorEvent::TimerFired { timer_id, now_mono });
                    }
                    other @ CoordinatorAction::Decompress { .. } => {
                        assert!(
                            matches!(other, CoordinatorAction::Finish(_)),
                            "ground-truth plain/Sink scenario unexpectedly emitted Decompress"
                        );
                    }
                    CoordinatorAction::Finish(res) => {
                        assert!(coord.poll_action().is_none());
                        outcome = Some(res);
                        break;
                    }
                }
                continue;
            }

            assert!(
                !workers.is_empty(),
                "ground-truth coordinator stalled without active workers"
            );
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let idx = (seed as usize) % workers.len();
            let action = workers[idx].machine.poll_action();
            assert!(
                action.is_some(),
                "ground-truth worker stalled without action"
            );
            match action {
                Some(PartAction::ResetSubrange { part_written }) => {
                    assert!(part_written as usize <= workers[idx].part_buf.len());
                    workers[idx].part_buf.truncate(part_written as usize);
                }
                Some(PartAction::ReadInitialBody) => {
                    let body = workers[idx].initial_body.take().unwrap_or_default();
                    let slices = slice_payload_by_splits(&body, &scenario.chunk_invariance_splits);
                    for s in slices {
                        match workers[idx].machine.on_frame(s.len()) {
                            FrameDisposition::Write {
                                part_offset,
                                object_offset,
                            } => {
                                assert_eq!(part_offset as usize, workers[idx].part_buf.len());
                                assert_eq!(object_offset, workers[idx].range.start() + part_offset);
                                workers[idx].part_buf.extend_from_slice(s);
                                if delivery == DeliveryMode::Sink {
                                    write_delivery(
                                        delivery,
                                        &mut single_buf,
                                        &mut sink_buf,
                                        object_offset,
                                        s,
                                    );
                                }
                            }
                            FrameDisposition::IgnoreEmpty => {}
                            disp @ FrameDisposition::AbortBody => {
                                assert_ne!(disp, FrameDisposition::AbortBody);
                            }
                        }
                    }
                    workers[idx].machine.on_body_eof(now_mono);
                }
                Some(PartAction::SendGet {
                    opts,
                    initial_attempt,
                }) => {
                    assert!(opts.range.is_some());
                    assert!(opts.if_range.is_some());
                    get_count += 1;
                    let (start, req_end) = parse_req_range(&opts).unwrap_or((0, 0));

                    if gt_mode == 1 && !replacement_triggered && get_count >= 2 {
                        replacement_triggered = true;
                        let status = if scenario.order_seed & 1 == 0 {
                            StatusCode::OK
                        } else {
                            StatusCode::NON_AUTHORITATIVE_INFORMATION
                        };
                        let mut headers = HeaderMap::new();
                        if let Ok(hv) =
                            HeaderValue::from_str(&replacement_payload.len().to_string())
                        {
                            headers.insert(CONTENT_LENGTH, hv);
                        }
                        workers[idx].machine.on_response_headers(
                            status,
                            &headers,
                            url.clone(),
                            initial_attempt,
                            FUZZ_WALL_TIME,
                        );
                        workers[idx].active_repl =
                            Some((status, headers, replacement_payload.clone()));
                    } else if gt_mode == 2
                        && delivery == DeliveryMode::Sink
                        && scenario.probe == FuzzProbe::Head
                    {
                        let end = req_end.min(payload.len().saturating_sub(1));
                        let len = end.saturating_sub(start) + 1;
                        let mut headers = HeaderMap::new();
                        if let Ok(hv) =
                            HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                        {
                            headers.insert(CONTENT_RANGE, hv);
                        }
                        if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
                            headers.insert(CONTENT_LENGTH, hv);
                        }
                        headers.insert(ETAG, HeaderValue::from_static("\"gt-v1\""));
                        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                        workers[idx].machine.on_response_headers(
                            StatusCode::PARTIAL_CONTENT,
                            &headers,
                            url.clone(),
                            initial_attempt,
                            FUZZ_WALL_TIME,
                        );
                    } else {
                        let max_end = start.saturating_add(prefix_cap as usize - 1).min(req_end);
                        let end = max_end.min(payload.len().saturating_sub(1));
                        let slice = payload[start..=end].to_vec();
                        let mut headers = HeaderMap::new();
                        if let Ok(hv) =
                            HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                        {
                            headers.insert(CONTENT_RANGE, hv);
                        }
                        if let Ok(hv) = HeaderValue::from_str(&slice.len().to_string()) {
                            headers.insert(CONTENT_LENGTH, hv);
                        }
                        headers.insert(ETAG, HeaderValue::from_static("\"gt-v1\""));
                        let inject_fail = gt_mode == 3 && !transient_injected;
                        if inject_fail {
                            transient_injected = true;
                        }
                        workers[idx].machine.on_response_headers(
                            StatusCode::PARTIAL_CONTENT,
                            &headers,
                            url.clone(),
                            initial_attempt,
                            FUZZ_WALL_TIME,
                        );
                        workers[idx].active_body = Some((slice, inject_fail));
                    }
                }
                Some(PartAction::ReadBody) => {
                    let (body, fail) = workers[idx]
                        .active_body
                        .take()
                        .unwrap_or_else(|| (Vec::new(), false));
                    let slices = slice_payload_by_splits(&body, &scenario.chunk_invariance_splits);
                    for s in slices {
                        match workers[idx].machine.on_frame(s.len()) {
                            FrameDisposition::Write {
                                part_offset,
                                object_offset,
                            } => {
                                assert_eq!(part_offset as usize, workers[idx].part_buf.len());
                                assert_eq!(object_offset, workers[idx].range.start() + part_offset);
                                workers[idx].part_buf.extend_from_slice(s);
                                if delivery == DeliveryMode::Sink {
                                    write_delivery(
                                        delivery,
                                        &mut single_buf,
                                        &mut sink_buf,
                                        object_offset,
                                        s,
                                    );
                                }
                            }
                            FrameDisposition::IgnoreEmpty => {}
                            disp @ FrameDisposition::AbortBody => {
                                assert_ne!(disp, FrameDisposition::AbortBody);
                            }
                        }
                    }
                    if fail {
                        workers[idx]
                            .machine
                            .on_body_error(AioductError::Timeout, now_mono);
                    } else {
                        workers[idx].machine.on_body_eof(now_mono);
                    }
                }
                Some(PartAction::DropBody) => {
                    workers[idx].active_body = None;
                    workers[idx].active_repl = None;
                }
                Some(PartAction::RetryBudget(effect)) => match effect {
                    RetryBudgetEffect::Withdraw => {
                        let granted = sync_budget.withdraw();
                        if granted {
                            workers[idx].reserved_budget = true;
                        }
                        workers[idx]
                            .machine
                            .on_retry_budget_withdrawn(granted, now_mono);
                    }
                    RetryBudgetEffect::Refund => {
                        assert!(workers[idx].reserved_budget);
                        workers[idx].reserved_budget = false;
                        sync_budget.refund();
                    }
                    RetryBudgetEffect::Deposit => sync_budget.deposit(),
                },
                Some(PartAction::ScheduleTimer { id, deadline }) => {
                    now_mono = now_mono.max(deadline);
                    if workers[idx].reserved_budget {
                        workers[idx].reserved_budget = false;
                        sync_budget.consume_on_timer();
                    }
                    workers[idx].machine.on_timer_fired(id, now_mono);
                }
                Some(PartAction::Finish(finish)) => {
                    let mut slot = workers.swap_remove(idx);
                    assert!(slot.machine.poll_action().is_none());
                    assert!(!slot.machine.has_active_budget_reservation());
                    match finish {
                        PartFinish::Completed { encodings } => {
                            assert_eq!(slot.part_buf.len() as u64, slot.range.len());
                            chunks_map.insert(slot.range.start(), slot.part_buf);
                            coord.handle_event(CoordinatorEvent::PartCompleted {
                                part_id: slot.part_id,
                                encodings,
                            });
                        }
                        PartFinish::FullReplacement { attempt } => {
                            if held_replacement.is_none() {
                                held_replacement = slot.active_repl.take();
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
                        other => {
                            assert!(
                                matches!(other, PartFinish::Completed { .. }),
                                "unexpected ground-truth worker finish: {other:?}"
                            );
                        }
                    }
                }
                None => {}
            }
        }

        let res = outcome;
        assert!(res.is_some(), "ground-truth download did not reach Finish");
        assert!(workers.is_empty());
        assert!(!coord.has_active_budget_reservation());
        assert_eq!(sync_budget.active_reservations, 0);

        let expected = if replacement_triggered {
            &replacement_payload
        } else {
            payload
        };
        if let Some(limit) = scenario.max_bytes
            && (expected.len() as u64) > limit
        {
            assert!(
                matches!(&res, Some(Err(err)) if err.is_download_too_large()),
                "expected DownloadTooLarge for {} > {limit}, got {res:?}",
                expected.len()
            );
            continue;
        }

        let completion = match res {
            Some(Ok(c)) => c,
            other => {
                assert!(
                    matches!(other, Some(Ok(_))),
                    "ground-truth download failed unexpectedly: {other:?}"
                );
                continue;
            }
        };

        let assembled = match completion {
            DownloadCompletion::Empty => {
                assert_eq!(expected.len(), 0);
                Vec::new()
            }
            DownloadCompletion::Full { total_size } => {
                assert_eq!(total_size as usize, expected.len());
                if delivery == DeliveryMode::Sink {
                    sink_buf
                } else {
                    single_buf
                }
            }
            DownloadCompletion::Assembled { total_size } => {
                assert_eq!(total_size as usize, expected.len());
                if delivery == DeliveryMode::Sink {
                    sink_buf
                } else if !chunks_map.is_empty() {
                    let mut out = Vec::with_capacity(expected.len());
                    for (off, chunk) in chunks_map {
                        assert_eq!(off as usize, out.len());
                        out.extend_from_slice(&chunk);
                    }
                    out
                } else {
                    single_buf
                }
            }
        };
        assert_eq!(
            assembled.as_slice(),
            expected.as_slice(),
            "ground-truth reassembly mismatch for delivery={delivery:?} gt_mode={gt_mode}"
        );
    }
}
