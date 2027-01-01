use std::future::{self, Ready};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::__fuzz::chunk_download::{
    AcceptEncoding, DownloadConfig, DownloadTransport, GetOptions, PartSizing, UnixTime,
    extract_validator, make_gzip_accept_encoding, run_download_chunks_local,
    run_download_chunks_send, run_download_into, run_download_to_sink_local,
    run_download_to_sink_send,
};
use aioduct::__fuzz::decompress::encode_gzip;
use aioduct::chunk_download::Validator;
use aioduct::error::AioductError;
use aioduct::response::Response;
use aioduct::retry::{RetryBudget, RetryConfig};
use bytes::Bytes;
use http::header::{
    ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, DATE, ETAG, LAST_MODIFIED,
};
use http::{HeaderMap, HeaderValue, StatusCode};

use crate::runtime::*;
use crate::types::*;

// ── 3. Structured end-to-end download oracle across all 5 engine entry points ─

struct OracleTransport {
    scenario: FuzzOracleScenario,
    wire_payload: Vec<u8>,
    wire_encoding: Option<&'static str>,
    accept_encoding: AcceptEncoding,
    state: Mutex<OracleTransportState>,
}

#[derive(Default)]
struct OracleTransportState {
    get_count: usize,
    failed_once: bool,
    recorded: Vec<RecordedReq>,
}

fn maybe_encode_payload(payload: &[u8], use_gzip: bool) -> (Vec<u8>, Option<&'static str>) {
    if use_gzip {
        return (encode_gzip(payload), Some("gzip"));
    }
    (payload.to_vec(), Some("x-fuzz-custom"))
}

fn insert_server_validator(headers: &mut HeaderMap, kind: FuzzServerValidator, is_206_part: bool) {
    match kind {
        FuzzServerValidator::StrongEtag => {
            headers.insert(ETAG, HeaderValue::from_static(STRONG_ETAG_V1));
        }
        FuzzServerValidator::StrongLastModified => {
            if !is_206_part {
                headers.insert(LAST_MODIFIED, HeaderValue::from_static(STRONG_LM_DATE));
                headers.insert(DATE, HeaderValue::from_static(STRONG_DATE_HEADER));
            }
        }
        FuzzServerValidator::WeakEtag => {
            headers.insert(ETAG, HeaderValue::from_static("W/\"weak-v1\""));
        }
        FuzzServerValidator::Absent => {}
    }
}

pub(crate) fn parse_range_header(raw: &str) -> Option<(usize, usize)> {
    let spec = raw.strip_prefix("bytes=")?;
    let (a, b) = spec.split_once('-')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

impl OracleTransport {
    fn new(scenario: FuzzOracleScenario) -> Self {
        let (wire_payload, wire_encoding) = match scenario.server_mode {
            FuzzOracleServerMode::EncodedOmittedOn206 { use_gzip } => {
                maybe_encode_payload(&scenario.payload, use_gzip)
            }
            _ => (scenario.payload.clone(), None),
        };
        Self {
            scenario,
            wire_payload,
            wire_encoding,
            accept_encoding: make_gzip_accept_encoding(),
            state: Mutex::new(OracleTransportState::default()),
        }
    }

    fn check_all_recorded(&self) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for req in &guard.recorded {
            verify_request_invariants(req);
        }
    }

    fn full_get_bytes(&self, no_decompression: bool) -> &[u8] {
        // Real HttpEngine decompresses full 200/203 responses automatically when
        // `!opts.no_decompression` and `accept_encoding.supports_encoding(enc)`.
        if let Some(enc) = self.wire_encoding
            && !no_decompression
            && self.accept_encoding.supports_encoding(enc)
        {
            &self.scenario.payload
        } else {
            &self.wire_payload
        }
    }
}

impl DownloadTransport for OracleTransport {
    type Body = FuzzBody;
    type Sleep = YieldOnceSleep;
    type RequestFut<'a>
        = Ready<Result<Response<FuzzBody>, AioductError>>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        _url: &'a str,
        _retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        let rec = RecordedReq {
            method: "HEAD",
            range: None,
            if_range: None,
            no_decompression: true,
        };
        verify_request_invariants(&rec);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recorded
            .push(rec);

        let mut headers = HeaderMap::new();
        if let FuzzOracleServerMode::HeadFallbackGet { head_status } = self.scenario.server_mode {
            let status =
                StatusCode::from_u16(head_status).unwrap_or(StatusCode::METHOD_NOT_ALLOWED);
            if matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ) {
                headers.insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
                if let Ok(hv) = HeaderValue::from_str(&self.wire_payload.len().to_string()) {
                    headers.insert(CONTENT_LENGTH, hv);
                }
            }
            return future::ready(build_response(
                PRIMARY_URL,
                status,
                headers,
                FuzzBody::from_slice(&[], 1, false),
            ));
        }

        headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Ok(hv) = HeaderValue::from_str(&self.wire_payload.len().to_string()) {
            headers.insert(CONTENT_LENGTH, hv);
        }
        if let Some(enc) = self.wire_encoding {
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static(enc));
        }
        insert_server_validator(&mut headers, self.scenario.server_validator, false);

        future::ready(build_response(
            PRIMARY_URL,
            StatusCode::OK,
            headers,
            FuzzBody::from_slice(&[], 1, false),
        ))
    }

    fn send_get<'a>(
        &'a self,
        _url: &'a str,
        opts: GetOptions,
        _retry: Option<&'a RetryConfig>,
        _attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        let range_str = opts
            .range
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let if_range_str = opts
            .if_range
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let rec = RecordedReq {
            method: "GET",
            range: range_str.clone(),
            if_range: if_range_str,
            no_decompression: opts.no_decompression,
        };
        verify_request_invariants(&rec);

        let (get_idx, should_fail_now) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let idx = guard.get_count;
            guard.get_count += 1;
            guard.recorded.push(rec);
            if idx >= MAX_FUZZ_REQUESTS {
                return future::ready(Err(AioductError::Internal {
                    message: "fuzz request cap",
                }));
            }
            let fail = matches!(
                self.scenario.server_mode,
                FuzzOracleServerMode::TransientRetryThenSucceed { fail_get_idx, .. }
                if idx == fail_get_idx && !guard.failed_once
            );
            if fail {
                guard.failed_once = true;
            }
            (idx, fail)
        };

        // Full GET (no Range header).
        let Some(ref raw_range) = range_str else {
            let data = self.full_get_bytes(opts.no_decompression);
            let mut headers = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&data.len().to_string()) {
                headers.insert(CONTENT_LENGTH, hv);
            }
            if should_fail_now {
                let mid = matches!(
                    self.scenario.server_mode,
                    FuzzOracleServerMode::TransientRetryThenSucceed {
                        mid_body_fail: true,
                        ..
                    }
                );
                if mid {
                    let partial = &data[..data.len() / 2];
                    let body = FuzzBody::from_frames(
                        vec![Bytes::copy_from_slice(partial)],
                        FuzzBodyFault::RetryableIo,
                        self.scenario.yield_pending_once,
                    );
                    return future::ready(build_response(
                        PRIMARY_URL,
                        StatusCode::OK,
                        headers,
                        body,
                    ));
                }
            }
            let body = FuzzBody::from_slice(
                data,
                self.scenario.frame_split,
                self.scenario.yield_pending_once,
            );
            return future::ready(build_response(PRIMARY_URL, StatusCode::OK, headers, body));
        };

        // Probe::Get 416 scenario on the first GET.
        if let FuzzOracleServerMode::ProbeGet416 { unsatisfied_total } = self.scenario.server_mode
            && get_idx == 0
        {
            let mut headers = HeaderMap::new();
            if let Some(tot) = unsatisfied_total
                && let Ok(hv) = HeaderValue::from_str(&format!("bytes */{tot}"))
            {
                headers.insert(CONTENT_RANGE, hv);
            }
            return future::ready(build_response(
                PRIMARY_URL,
                StatusCode::RANGE_NOT_SATISFIABLE,
                headers,
                FuzzBody::from_slice(&[], 1, false),
            ));
        }

        // Full 200/203 replacement triggered on a chosen GET index.
        if let FuzzOracleServerMode::FullReplacementOnPart {
            trigger_get_idx,
            status_203,
        } = self.scenario.server_mode
            && get_idx == trigger_get_idx
        {
            let status = if status_203 {
                StatusCode::NON_AUTHORITATIVE_INFORMATION
            } else {
                StatusCode::OK
            };
            let mut headers = HeaderMap::new();
            if let Ok(hv) =
                HeaderValue::from_str(&self.scenario.replacement_payload.len().to_string())
            {
                headers.insert(CONTENT_LENGTH, hv);
            }
            headers.insert(ETAG, HeaderValue::from_static("\"fuzz-v2\""));
            let body = FuzzBody::from_slice(
                &self.scenario.replacement_payload,
                self.scenario.frame_split,
                self.scenario.yield_pending_once,
            );
            return future::ready(build_response(PRIMARY_URL, status, headers, body));
        }

        // Empty payload cannot satisfy bytes=0-*; return 416 bytes */0.
        if self.wire_payload.is_empty() {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_RANGE, HeaderValue::from_static("bytes */0"));
            return future::ready(build_response(
                PRIMARY_URL,
                StatusCode::RANGE_NOT_SATISFIABLE,
                headers,
                FuzzBody::from_slice(&[], 1, false),
            ));
        }

        let Some((start, req_end)) = parse_range_header(raw_range) else {
            return future::ready(Err(AioductError::InvalidHeader("invalid range".into())));
        };
        let mut end = req_end.min(self.wire_payload.len() - 1);
        if let FuzzOracleServerMode::PrefixSubrange { max_part_len } = self.scenario.server_mode {
            let cap = (max_part_len.max(1) as usize).saturating_sub(1);
            end = end.min(start.saturating_add(cap));
        }
        let slice = &self.wire_payload[start..=end];

        let mut headers = HeaderMap::new();
        if let Ok(hv) =
            HeaderValue::from_str(&format!("bytes {start}-{end}/{}", self.wire_payload.len()))
        {
            headers.insert(CONTENT_RANGE, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&slice.len().to_string()) {
            headers.insert(CONTENT_LENGTH, hv);
        }
        let is_probe_get_first = self.scenario.probe == FuzzProbe::Get && get_idx == 0;
        // Under EncodedOmittedOn206, omit Content-Encoding on non-probe 206 parts when
        // If-Range was sent (to test OmittedEncodingPolicy::InheritProbe); otherwise echo it.
        if let Some(enc) = self.wire_encoding
            && (is_probe_get_first || opts.if_range.is_none())
        {
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static(enc));
        }
        insert_server_validator(
            &mut headers,
            self.scenario.server_validator,
            !is_probe_get_first,
        );

        let body = if should_fail_now {
            let partial = &slice[..slice.len() / 2];
            FuzzBody::from_frames(
                vec![Bytes::copy_from_slice(partial)],
                FuzzBodyFault::RetryableIo,
                self.scenario.yield_pending_once,
            )
        } else {
            FuzzBody::from_slice(
                slice,
                self.scenario.frame_split,
                self.scenario.yield_pending_once,
            )
        };
        future::ready(build_response(
            PRIMARY_URL,
            StatusCode::PARTIAL_CONTENT,
            headers,
            body,
        ))
    }

    fn sleep(&self, _duration: Duration) -> Self::Sleep {
        YieldOnceSleep {
            pending_left: u8::from(self.scenario.yield_pending_once),
        }
    }

    fn wall_now(&self) -> UnixTime {
        FUZZ_WALL_TIME
    }

    fn accept_encoding(&self) -> AcceptEncoding {
        self.accept_encoding.clone()
    }

    fn default_retry(&self) -> Option<&RetryConfig> {
        None
    }
}

pub(crate) fn run_oracle_download_scenario(scenario: FuzzOracleScenario) {
    let safe_sizing = match scenario.sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 8)),
        FuzzPartSizing::ChunkBytes(sz) => PartSizing::ChunkBytes(sz.clamp(1, 128)),
    };
    let retry_cfg = if scenario.max_retries > 0 {
        Some(
            RetryConfig::default()
                .max_retries(scenario.max_retries.min(3))
                .initial_backoff(Duration::from_millis(1))
                .max_backoff(Duration::from_millis(2))
                .backoff_multiplier(1.0)
                .retry_on_status(true)
                .budget(RetryBudget::new(8, 1)),
        )
    } else {
        None
    };

    let config = DownloadConfig {
        probe: scenario.probe.into(),
        sizing: safe_sizing,
        concurrency: scenario.concurrency.map(|c| c.clamp(1, 6)),
        max_bytes: scenario.max_bytes,
        validator: scenario.validator_policy.into(),
        retry: retry_cfg,
        no_decompression: scenario.no_decompression,
    };

    // 1. run_download_into (with caller prefix to verify OutputGuard rollback/preservation)
    let t_into = OracleTransport::new(scenario.clone());
    let mut out = CALLER_PREFIX.to_vec();
    let res_into = block_on_cooperative(run_download_into(&t_into, PRIMARY_URL, &config, &mut out));
    t_into.check_all_recorded();
    assert!(res_into.is_some());
    let Some(res_into) = res_into else {
        return;
    };

    let is_expected_bytes = |actual: &[u8]| -> bool {
        actual == scenario.payload.as_slice()
            || actual == t_into.wire_payload.as_slice()
            || (matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
            ) && actual == scenario.replacement_payload.as_slice())
            || (matches!(
                scenario.server_mode,
                FuzzOracleServerMode::ProbeGet416 {
                    unsatisfied_total: Some(0)
                }
            ) && actual.is_empty())
    };

    let expected_bytes = match &res_into {
        Ok(written) => {
            assert_eq!(&out[..CALLER_PREFIX.len()], CALLER_PREFIX);
            let appended = &out[CALLER_PREFIX.len()..];
            assert_eq!(*written, appended.len() as u64);
            assert!(
                config.max_bytes.is_none_or(|limit| *written <= limit),
                "run_download_into exceeded max_bytes"
            );
            assert!(
                is_expected_bytes(appended),
                "reassembled bytes did not match expected representation (len={})",
                appended.len()
            );
            Some(appended.to_vec())
        }
        Err(_) => {
            assert_eq!(
                out.as_slice(),
                CALLER_PREFIX,
                "OutputGuard must restore caller buffer on error"
            );
            None
        }
    };

    // 2. run_download_chunks_local
    let t_chunks_local = OracleTransport::new(scenario.clone());
    let res_chunks_local = block_on_cooperative(run_download_chunks_local(
        &t_chunks_local,
        PRIMARY_URL,
        &config,
    ));
    t_chunks_local.check_all_recorded();
    assert!(res_chunks_local.is_some());
    if let Some(Ok(chunks_res)) = res_chunks_local {
        let flat = verify_chunks_contiguous(&chunks_res);
        assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        assert!(is_expected_bytes(&flat));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &flat, exp,
                "download_chunks_local disagreed with download_into"
            );
        }
    }

    // 3. run_download_to_sink_local
    let t_sink_local = OracleTransport::new(scenario.clone());
    let sink_local = FuzzInMemorySink::new(false, None);
    let sink_local_state = Arc::clone(&sink_local.state);
    let res_sink_local = block_on_cooperative(run_download_to_sink_local(
        &t_sink_local,
        PRIMARY_URL,
        &config,
        sink_local,
    ));
    t_sink_local.check_all_recorded();
    assert!(res_sink_local.is_some());
    if let Some(Ok(written)) = res_sink_local {
        assert!(config.max_bytes.is_none_or(|l| written <= l));
        let buf = sink_local_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buf
            .clone();
        assert_eq!(buf.len() as u64, written);
        assert!(is_expected_bytes(&buf));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &buf, exp,
                "download_to_sink_local disagreed with download_into"
            );
        }
    }

    // 4. run_download_chunks_send (exercises TaskGroup, WorkerDropGuard, SharedParallelJob)
    let t_chunks_send = Arc::new(OracleTransport::new(scenario.clone()));
    let res_chunks_send = block_on_cooperative(run_download_chunks_send::<FuzzSendRuntime, _>(
        Arc::clone(&t_chunks_send),
        PRIMARY_URL.to_owned(),
        config.clone(),
    ));
    t_chunks_send.check_all_recorded();
    assert!(res_chunks_send.is_some());
    if let Some(Ok(chunks_res)) = res_chunks_send {
        let flat = verify_chunks_contiguous(&chunks_res);
        assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        assert!(is_expected_bytes(&flat));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &flat, exp,
                "download_chunks_send disagreed with download_into"
            );
        }
    }

    // 5. run_download_to_sink_send
    let t_sink_send = Arc::new(OracleTransport::new(scenario.clone()));
    let sink_send = FuzzInMemorySink::new(false, None);
    let sink_send_state = Arc::clone(&sink_send.state);
    let res_sink_send = block_on_cooperative(run_download_to_sink_send::<FuzzSendRuntime, _, _>(
        Arc::clone(&t_sink_send),
        PRIMARY_URL.to_owned(),
        config.clone(),
        sink_send,
    ));
    t_sink_send.check_all_recorded();
    assert!(res_sink_send.is_some());
    if let Some(Ok(written)) = res_sink_send {
        assert!(config.max_bytes.is_none_or(|l| written <= l));
        let buf = sink_send_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buf
            .clone();
        assert_eq!(buf.len() as u64, written);
        assert!(is_expected_bytes(&buf));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &buf, exp,
                "download_to_sink_send disagreed with download_into"
            );
        }
    }

    // 6. RetryBudget exhaustion & refund-on-cancel exercise on transient failure mode.
    if matches!(
        scenario.server_mode,
        FuzzOracleServerMode::TransientRetryThenSucceed { .. }
    ) && scenario.max_retries > 0
    {
        let tight_cfg = DownloadConfig {
            retry: Some(
                RetryConfig::default()
                    .max_retries(scenario.max_retries.min(3))
                    .initial_backoff(Duration::from_millis(5))
                    .max_backoff(Duration::from_millis(10))
                    .backoff_multiplier(1.0)
                    .retry_on_status(true)
                    .budget(RetryBudget::new(1, 0)),
            ),
            ..config.clone()
        };
        let mut tight_scenario = scenario.clone();
        tight_scenario.yield_pending_once = true;
        let t_budget = OracleTransport::new(tight_scenario.clone());
        let mut budget_out = CALLER_PREFIX.to_vec();
        let budget_res = block_on_cooperative(run_download_into(
            &t_budget,
            PRIMARY_URL,
            &tight_cfg,
            &mut budget_out,
        ));
        assert!(budget_res.is_some());
        if let Some(Err(_)) = budget_res {
            assert_eq!(budget_out.as_slice(), CALLER_PREFIX);
        }
        t_budget.check_all_recorded();

        // Cancel during backoff sleep so `BodyRetryReservation::drop` refunds the budget token.
        let t_refund = OracleTransport::new(tight_scenario);
        let mut refund_out = CALLER_PREFIX.to_vec();
        let completed = poll_and_cancel_cooperative(
            run_download_into(&t_refund, PRIMARY_URL, &tight_cfg, &mut refund_out),
            2,
        );
        if !completed {
            assert_eq!(refund_out.as_slice(), CALLER_PREFIX);
        }
        t_refund.check_all_recorded();
    }

    // 7. Mid-flight cancellation rollback check across engine.rs and parallel.rs
    if scenario.cancel_after_polls > 0 && !scenario.payload.is_empty() {
        let mut cancel_scenario = scenario;
        cancel_scenario.yield_pending_once = true;
        cancel_scenario.frame_split = cancel_scenario.frame_split.max(2);
        let max_polls = cancel_scenario_polls(config.effective_concurrency());

        let t_cancel = OracleTransport::new(cancel_scenario.clone());
        let mut cancel_out = CALLER_PREFIX.to_vec();
        let completed = poll_and_cancel_cooperative(
            run_download_into(&t_cancel, PRIMARY_URL, &config, &mut cancel_out),
            max_polls,
        );
        if !completed {
            assert_eq!(
                cancel_out.as_slice(),
                CALLER_PREFIX,
                "OutputGuard must restore caller buffer on mid-flight future cancellation"
            );
        }
        t_cancel.check_all_recorded();

        let t_cancel_cl = OracleTransport::new(cancel_scenario.clone());
        let _ = poll_and_cancel_cooperative(
            run_download_chunks_local(&t_cancel_cl, PRIMARY_URL, &config),
            max_polls,
        );
        t_cancel_cl.check_all_recorded();

        let t_cancel_sl = OracleTransport::new(cancel_scenario.clone());
        let sink_cl = FuzzInMemorySink::new(false, None);
        let _ = poll_and_cancel_cooperative(
            run_download_to_sink_local(&t_cancel_sl, PRIMARY_URL, &config, sink_cl),
            max_polls,
        );
        t_cancel_sl.check_all_recorded();

        let t_cancel_cs = Arc::new(OracleTransport::new(cancel_scenario.clone()));
        let _ = poll_and_cancel_cooperative(
            run_download_chunks_send::<FuzzSendRuntime, _>(
                Arc::clone(&t_cancel_cs),
                PRIMARY_URL.to_owned(),
                config.clone(),
            ),
            max_polls,
        );
        t_cancel_cs.check_all_recorded();

        let t_cancel_ss = Arc::new(OracleTransport::new(cancel_scenario.clone()));
        let sink_ss = FuzzInMemorySink::new(false, None);
        let _ = poll_and_cancel_cooperative(
            run_download_to_sink_send::<FuzzSendRuntime, _, _>(
                Arc::clone(&t_cancel_ss),
                PRIMARY_URL.to_owned(),
                config.clone(),
                sink_ss,
            ),
            max_polls,
        );
        t_cancel_ss.check_all_recorded();

        // Exercise unpolled dropped worker task path (`WorkerDropGuard` -> `WorkerExit::Aborted`).
        if config.effective_concurrency() >= 2
            && cancel_scenario.server_validator == FuzzServerValidator::StrongEtag
            && cancel_scenario.probe == FuzzProbe::Head
            && matches!(
                cancel_scenario.server_mode,
                FuzzOracleServerMode::CleanRanged
            )
        {
            let t_drop = Arc::new(OracleTransport::new(cancel_scenario));
            let res_drop = block_on_cooperative(run_download_chunks_send::<DropSpawnRuntime, _>(
                Arc::clone(&t_drop),
                PRIMARY_URL.to_owned(),
                config,
            ));
            assert!(matches!(res_drop, Some(Err(_))));
            t_drop.check_all_recorded();
        }
    }
}

fn cancel_scenario_polls(concurrency: usize) -> usize {
    concurrency.clamp(1, 3)
}

// ── 4. Adversarial scripted download fuzzing ─────────────────────────────────

struct ScriptedTransport {
    head: FuzzScriptedResponse,
    gets: Vec<FuzzScriptedResponse>,
    accept_encoding: AcceptEncoding,
    state: Mutex<ScriptedTransportState>,
}

#[derive(Default)]
struct ScriptedTransportState {
    get_idx: usize,
    recorded: Vec<RecordedReq>,
    part_206_count: usize,
    saw_200_or_203: bool,
    saw_416_empty: bool,
    all_206_lacked_strong_validator: bool,
}

impl ScriptedTransport {
    fn new(head: FuzzScriptedResponse, gets: Vec<FuzzScriptedResponse>) -> Self {
        Self {
            head,
            gets,
            accept_encoding: make_gzip_accept_encoding(),
            state: Mutex::new(ScriptedTransportState {
                all_206_lacked_strong_validator: true,
                ..ScriptedTransportState::default()
            }),
        }
    }

    fn materialize(
        &self,
        spec: &FuzzScriptedResponse,
        is_get: bool,
    ) -> Result<Response<FuzzBody>, AioductError> {
        if let Some(err) = fault_to_error(spec.send_fault) {
            return Err(err);
        }
        let status = StatusCode::from_u16(spec.status).unwrap_or(StatusCode::OK);
        if is_get {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ) {
                guard.saw_200_or_203 = true;
            } else if status == StatusCode::RANGE_NOT_SATISFIABLE {
                guard.saw_416_empty = true;
            } else if status == StatusCode::PARTIAL_CONTENT {
                guard.part_206_count += 1;
                if extract_validator(&spec.headers, Validator::Strong, FUZZ_WALL_TIME).is_some() {
                    guard.all_206_lacked_strong_validator = false;
                }
            }
        }
        let url = if spec.use_alt_url {
            ALT_URL
        } else {
            PRIMARY_URL
        };
        let frames = spec
            .body_frames
            .iter()
            .map(|f| Bytes::copy_from_slice(f))
            .collect();
        let body = FuzzBody::from_frames(frames, spec.trailing_body_fault, spec.yield_pending_once);
        build_response(url, status, spec.headers.clone(), body)
    }

    fn check_invariants(&self, policy: Validator, succeeded: bool) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for req in &guard.recorded {
            verify_request_invariants(req);
        }
        // Under Validator::StrongEtag, if the server never returned a 200/203 or 416
        // and no 206 had a strong validator, combining >= 2 partial responses must never succeed.
        if succeeded
            && policy == Validator::StrongEtag
            && !guard.saw_200_or_203
            && !guard.saw_416_empty
            && guard.part_206_count >= 2
        {
            assert!(
                !guard.all_206_lacked_strong_validator,
                "multi-part 206 assembly succeeded under Validator::StrongEtag with zero strong validators"
            );
        }
    }
}

impl DownloadTransport for ScriptedTransport {
    type Body = FuzzBody;
    type Sleep = YieldOnceSleep;
    type RequestFut<'a>
        = Ready<Result<Response<FuzzBody>, AioductError>>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        _url: &'a str,
        _retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        let rec = RecordedReq {
            method: "HEAD",
            range: None,
            if_range: None,
            no_decompression: true,
        };
        verify_request_invariants(&rec);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recorded
            .push(rec);
        future::ready(self.materialize(&self.head, false))
    }

    fn send_get<'a>(
        &'a self,
        _url: &'a str,
        opts: GetOptions,
        _retry: Option<&'a RetryConfig>,
        _attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        let rec = RecordedReq {
            method: "GET",
            range: opts.range.and_then(|v| v.to_str().ok().map(str::to_owned)),
            if_range: opts
                .if_range
                .and_then(|v| v.to_str().ok().map(str::to_owned)),
            no_decompression: opts.no_decompression,
        };
        verify_request_invariants(&rec);
        let idx = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let idx = guard.get_idx;
            guard.get_idx += 1;
            guard.recorded.push(rec);
            idx
        };
        if idx >= MAX_FUZZ_REQUESTS || self.gets.is_empty() {
            return future::ready(Err(AioductError::Internal {
                message: "fuzz scripted GET budget exhausted",
            }));
        }
        let spec = &self.gets[idx % self.gets.len()];
        future::ready(self.materialize(spec, true))
    }

    fn sleep(&self, _duration: Duration) -> Self::Sleep {
        YieldOnceSleep { pending_left: 0 }
    }

    fn wall_now(&self) -> UnixTime {
        FUZZ_WALL_TIME
    }

    fn accept_encoding(&self) -> AcceptEncoding {
        self.accept_encoding.clone()
    }

    fn default_retry(&self) -> Option<&RetryConfig> {
        None
    }
}

pub(crate) fn run_adversarial_download_scenario(scenario: FuzzAdversarialScenario) {
    let retry_cfg = if scenario.max_retries > 0 {
        Some(
            RetryConfig::default()
                .max_retries(scenario.max_retries.min(2))
                .initial_backoff(Duration::from_millis(1))
                .max_backoff(Duration::from_millis(2))
                .backoff_multiplier(1.0)
                .retry_on_status(true)
                .budget(RetryBudget::new(4, 1)),
        )
    } else {
        None
    };

    let policy: Validator = scenario.validator_policy.into();
    let config = DownloadConfig {
        probe: scenario.probe.into(),
        sizing: scenario.sizing.into(),
        concurrency: scenario.concurrency.map(|c| c.min(6)),
        max_bytes: scenario.max_bytes,
        validator: policy,
        retry: retry_cfg,
        no_decompression: scenario.no_decompression,
    };

    // 1. run_download_into
    let t1 = ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    );
    let mut out = CALLER_PREFIX.to_vec();
    let r1 = block_on_cooperative(run_download_into(&t1, PRIMARY_URL, &config, &mut out));
    assert!(r1.is_some());
    if let Some(res) = r1 {
        t1.check_invariants(policy, res.is_ok());
        match res {
            Ok(written) => {
                assert_eq!(&out[..CALLER_PREFIX.len()], CALLER_PREFIX);
                assert_eq!(out.len() - CALLER_PREFIX.len(), written as usize);
                assert!(config.max_bytes.is_none_or(|l| written <= l));
            }
            Err(_) => {
                assert_eq!(
                    out.as_slice(),
                    CALLER_PREFIX,
                    "OutputGuard must restore caller buffer on adversarial error"
                );
            }
        }
    }

    // 2. run_download_chunks_local
    let t2 = ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    );
    let r2 = block_on_cooperative(run_download_chunks_local(&t2, PRIMARY_URL, &config));
    assert!(r2.is_some());
    if let Some(res) = r2 {
        t2.check_invariants(policy, res.is_ok());
        if let Ok(chunks_res) = res {
            let _ = verify_chunks_contiguous(&chunks_res);
            assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        }
    }

    // 3. run_download_to_sink_local (including injected sink errors)
    let t3 = ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    );
    let sink3 = FuzzInMemorySink::new(
        scenario.fail_sink_on_prepare,
        scenario.fail_sink_on_write_idx,
    );
    let sink3_state = Arc::clone(&sink3.state);
    let r3 = block_on_cooperative(run_download_to_sink_local(&t3, PRIMARY_URL, &config, sink3));
    assert!(r3.is_some());
    if let Some(res) = r3 {
        t3.check_invariants(policy, res.is_ok());
        let sink_failed = sink3_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed_since_prepare;
        if sink_failed {
            assert!(
                res.is_err(),
                "download_to_sink_local must abort with Err when sink returns an error"
            );
        }
        if let Ok(written) = res {
            assert!(config.max_bytes.is_none_or(|l| written <= l));
        }
    }

    // 4. run_download_chunks_send
    let t4 = Arc::new(ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    ));
    let r4 = block_on_cooperative(run_download_chunks_send::<FuzzSendRuntime, _>(
        Arc::clone(&t4),
        PRIMARY_URL.to_owned(),
        config.clone(),
    ));
    assert!(r4.is_some());
    if let Some(res) = r4 {
        t4.check_invariants(policy, res.is_ok());
        if let Ok(chunks_res) = res {
            let _ = verify_chunks_contiguous(&chunks_res);
            assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        }
    }

    // 5. run_download_to_sink_send
    let t5 = Arc::new(ScriptedTransport::new(
        scenario.head_response,
        scenario.get_responses,
    ));
    let sink5 = FuzzInMemorySink::new(
        scenario.fail_sink_on_prepare,
        scenario.fail_sink_on_write_idx,
    );
    let sink5_state = Arc::clone(&sink5.state);
    let r5 = block_on_cooperative(run_download_to_sink_send::<FuzzSendRuntime, _, _>(
        Arc::clone(&t5),
        PRIMARY_URL.to_owned(),
        config.clone(),
        sink5,
    ));
    assert!(r5.is_some());
    if let Some(res) = r5 {
        t5.check_invariants(policy, res.is_ok());
        let sink_failed = sink5_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed_since_prepare;
        if sink_failed {
            assert!(
                res.is_err(),
                "download_to_sink_send must abort with Err when sink returns an error"
            );
        }
        if let Ok(written) = res {
            assert!(scenario.max_bytes.is_none_or(|l| written <= l));
        }
    }

    // 6. Exercise mid-flight cancellation on SendMode parallel workers under adversarial scripts.
    if config.effective_concurrency() >= 2 && config.validate().is_ok() {
        let t_cancel = Arc::new(ScriptedTransport::new(t5.head.clone(), t5.gets.clone()));
        let _ = poll_and_cancel_cooperative(
            run_download_chunks_send::<FuzzSendRuntime, _>(
                Arc::clone(&t_cancel),
                PRIMARY_URL.to_owned(),
                config,
            ),
            2,
        );
        t_cancel.check_invariants(policy, false);
    }
}
