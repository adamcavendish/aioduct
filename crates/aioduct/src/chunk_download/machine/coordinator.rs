//! Tier 1 pure Sans-IO control-plane state machine (`ChunkDownloadCoordinator`)
//! for parallel range downloads.
//!
//! Orchestrates upfront configuration validation, lazy engine policy snapshots,
//! `HEAD`/`GET` probing, `SingleBuffer`/`Chunks`/`Sink` delivery modes, worker
//! concurrency scheduling, `Content-Encoding` agreement, explicit
//! `CancelWorkers -> WorkersDrained` barriers, full-body fallback/replacement
//! retry backoff timers with deterministic retry-budget accounting, and final
//! decompression dispatch without owning any buffers, sinks, leases, locks,
//! clocks, or futures.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderMap, HeaderValue, StatusCode, Uri};

use crate::content_range::ContentRange;
use crate::core::time::{MonoTime, UnixTime};
use crate::decompress::parse_content_encodings;
use crate::error::AioductError;
use crate::message_framing::parse_content_length;
use crate::retry::RetryConfig;

use super::super::Probe;
use super::super::validator::{SelectedValidator, extract_validator};
use super::part_stream::{InitialPart0Meta, RangedPartSpec, RangedPhaseConfig};
use super::plan::{
    DeliveryMode, DownloadConfig, EncodedPartPolicy, GetOptions, HeadProbe, OmittedEncodingPolicy,
    PartId, PolicySnapshot, RangeQueue, RequestId, RetryBudgetEffect, TimerId,
    check_ranged_max_bytes, classify_head_probe, evaluate_body_retry,
    is_complete_representation_status, map_decoded_size_error, plan_ranges,
    reconcile_part_encodings, should_decode, validate_probe_get_headers,
};

/// Outcome of streaming a single `200`/`203` full response or single-part `206`
/// response body reported back to [`ChunkDownloadCoordinator`].
#[derive(Debug)]
pub(in crate::chunk_download) enum BodyStreamOutcome {
    /// Body reached EOF cleanly with `written` bytes delivered.
    Completed { written: u64 },
    /// Transport/protocol/length body failure (eligible for retry policy).
    BodyError(AioductError),
    /// Destination sink or allocation failure (aborts immediately without retry).
    SinkError(AioductError),
}

/// Terminal completion kind emitted via [`CoordinatorAction::Finish`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::chunk_download) enum DownloadCompletion {
    /// Empty representation (`0` bytes).
    Empty,
    /// Complete representation delivered via full `200`/`203` `GET`.
    Full { total_size: u64 },
    /// Representation delivered via single-part `206` or parallel ranged
    /// assembly (reflecting decoded length when [`CoordinatorAction::Decompress`]
    /// ran).
    Assembled { total_size: u64 },
}

/// Synchronous input events for [`ChunkDownloadCoordinator::handle_event`].
#[derive(Debug)]
pub(in crate::chunk_download) enum CoordinatorEvent<'a> {
    /// Validate configuration and start the initial probe.
    Start,
    /// `HEAD` probe response arrived with the lazily snapshotted engine policy.
    HeadResponse {
        req_id: RequestId,
        status: StatusCode,
        headers: &'a HeaderMap,
        url: Uri,
        now_wall: UnixTime,
        policy: PolicySnapshot,
    },
    /// `GET` response arrived (initial `Probe::Get`, full-body `FallbackGet`,
    /// or held `FullReplacement` response inspection after `WorkersDrained`).
    GetResponse {
        req_id: RequestId,
        status: StatusCode,
        headers: &'a HeaderMap,
        url: Uri,
        attempt_after_send: u32,
        now_wall: UnixTime,
        now_mono: MonoTime,
        policy: Option<PolicySnapshot>,
    },
    /// A coordinator-issued `SendHead` or `SendGet` failed before yielding a
    /// response.
    RequestFailed {
        req_id: RequestId,
        error: AioductError,
        policy: Option<PolicySnapshot>,
    },
    /// Driver finished executing `PrepareEmptySink`, `PrepareSinglePart206`,
    /// `PrepareFullOutput`, or `PrepareRanged`.
    Prepared { result: Result<(), AioductError> },
    /// Single-part `206` or full-response body stream completed or failed.
    BodyStreamFinished {
        req_id: RequestId,
        outcome: BodyStreamOutcome,
        now_mono: MonoTime,
    },
    /// Ranged worker completed its assigned logical part.
    PartCompleted {
        part_id: PartId,
        encodings: Vec<String>,
    },
    /// Ranged worker received a `200`/`203` complete replacement response.
    PartFullReplacement { part_id: PartId, attempt: u32 },
    /// Ranged worker detected a decodable `Content-Encoding` on a `206` part
    /// under [`EncodedPartPolicy::FallbackDecodedGet`] and dropped its response.
    PartFallbackCompressed {
        part_id: PartId,
        encodings: Vec<String>,
    },
    /// Ranged worker failed (protocol/validation/sink error, panic, or abort).
    PartFailed {
        part_id: PartId,
        error: AioductError,
    },
    /// All ranged workers have stopped and dropped their leases after
    /// [`CoordinatorAction::CancelWorkers`].
    WorkersDrained,
    /// Synchronous outcome of [`CoordinatorAction::RetryBudget(RetryBudgetEffect::Withdraw)`].
    RetryBudgetWithdrawn { granted: bool, now_mono: MonoTime },
    /// Previously scheduled monotonic backoff timer fired.
    TimerFired {
        timer_id: TimerId,
        now_mono: MonoTime,
    },
    /// Post-assembly decompression finished (returning decoded length or raw
    /// decoder error to be mapped against `max_bytes`).
    DecompressFinished { result: Result<u64, AioductError> },
    /// Caller cancelled/dropped the download. Refunds any active retry-budget
    /// reservation deterministically.
    Cancel,
}

/// Commands emitted by [`ChunkDownloadCoordinator::poll_action`].
#[derive(Debug)]
pub(in crate::chunk_download) enum CoordinatorAction {
    /// Issue a `HEAD` probe request (and drain any empty trailing body frame).
    SendHead { req_id: RequestId },
    /// Issue a `GET` request with `opts` and shared `initial_attempt`.
    SendGet {
        req_id: RequestId,
        opts: GetOptions,
        initial_attempt: u32,
    },
    /// Drop the held response body for `req_id` immediately (releases lease).
    DropResponse { req_id: RequestId },
    /// Reset buffered output before starting or retrying a full `200`/`203`
    /// response (`SingleBuffer`: truncate, `Chunks`: clear, `Sink`: no-op).
    ResetFullOutput,
    /// Call `ChunkSink::prepare(Some(0))` and reply with `Prepared`.
    PrepareEmptySink,
    /// Prepare destination for an unvalidated single-part `206` of `total_size`
    /// bytes and reply with `Prepared`.
    PrepareSinglePart206 { total_size: u64, probe_url: Uri },
    /// Prepare destination for a full `200`/`203` response and reply with
    /// `Prepared`.
    PrepareFullOutput {
        content_length: Option<u64>,
        url: Uri,
    },
    /// Stream the already-opened `SinglePart206` response body using
    /// `PartStreamMachine::exact_body`, then reply with `BodyStreamFinished`.
    StreamSinglePart206 {
        req_id: RequestId,
        total_size: u64,
        probe_url: Uri,
    },
    /// Stream the active `200`/`203` full response body using
    /// `PartStreamMachine::full_body`, then reply with `BodyStreamFinished`.
    StreamFullBody {
        req_id: RequestId,
        url: Uri,
        max_bytes: Option<u64>,
        client_max_decoded_size: Option<u64>,
    },
    /// Prepare destination for a parallel ranged download of `total_size` bytes
    /// and reply with `Prepared`.
    PrepareRanged { total_size: u64, probe_url: Uri },
    /// Spawn (or push) a lock-free worker running `PartStreamMachine::ranged`.
    SpawnPart {
        part_id: PartId,
        spec: Box<RangedPartSpec>,
    },
    /// Stop all in-flight ranged workers and wait until every worker and lease
    /// is drained (`SendMode`: `group.close(); group.drained().await;`,
    /// `LocalMode`: drop `FuturesUnordered`), then reply with `WorkersDrained`.
    CancelWorkers,
    /// Inspect the unopened `200`/`203` replacement response held by the driver
    /// and feed `CoordinatorEvent::GetResponse { req_id, ... }`.
    InspectHeldReplacement { req_id: RequestId, attempt: u32 },
    /// Execute a side effect on the effective `RetryBudget`.
    RetryBudget(RetryBudgetEffect),
    /// Sleep until monotonic `deadline`, then feed `TimerFired`.
    ScheduleTimer {
        timer_id: TimerId,
        deadline: MonoTime,
    },
    /// Decompress assembled output (`SingleBuffer`/`Chunks`) using
    /// `decompress_slice` and reply with `DecompressFinished`.
    Decompress {
        encodings: Vec<String>,
        max_bytes: Option<u64>,
        probe_url: Uri,
    },
    /// Download reached its terminal outcome.
    Finish(Result<DownloadCompletion, AioductError>),
}

#[derive(Debug)]
struct PendingRanged {
    probe_url: Uri,
    total_size: u64,
    validator: SelectedValidator,
    initial_encodings: Option<Vec<String>>,
    omitted_encoding: OmittedEncodingPolicy,
    encoded_part: EncodedPartPolicy,
    initial_part0: Option<(RequestId, InitialPart0Meta)>,
}

#[derive(Debug)]
struct RangedRunningState {
    shared: Arc<RangedPhaseConfig>,
    total_size: u64,
    agreed_encodings: Option<Vec<String>>,
    queue: RangeQueue,
    in_flight: BTreeSet<PartId>,
}

#[derive(Debug)]
enum AfterDrain {
    FullReplacement { attempt: u32 },
    FallbackCompressed,
    Fail(AioductError),
}

#[derive(Debug)]
enum Phase {
    Init,
    ProbingHead {
        req_id: RequestId,
    },
    ProbingGet {
        req_id: RequestId,
        probe_end: u64,
    },
    PreparingEmptySink,
    PreparingSinglePart206 {
        req_id: RequestId,
        probe_url: Uri,
        total_size: u64,
        encodings: Vec<String>,
        attempt: u32,
    },
    StreamingSinglePart206 {
        req_id: RequestId,
        probe_url: Uri,
        total_size: u64,
        encodings: Vec<String>,
        attempt: u32,
    },
    PreparingRanged(Box<PendingRanged>),
    RangedRunning(Box<RangedRunningState>),
    DrainingWorkers {
        next: AfterDrain,
    },
    InspectingReplacement {
        req_id: RequestId,
    },
    AwaitingFullResponse {
        req_id: RequestId,
    },
    PreparingFullOutput {
        req_id: RequestId,
        url: Uri,
        attempt: u32,
    },
    StreamingFullBody {
        req_id: RequestId,
        attempt: u32,
    },
    AwaitingFullBudget {
        error: AioductError,
        delay: Duration,
        attempt: u32,
    },
    WaitingFullBackoff {
        timer_id: TimerId,
        deadline: MonoTime,
        attempt: u32,
    },
    Decompressing {
        probe_url: Uri,
    },
    Done,
}

/// Tier 1 pure Sans-IO control-plane state machine for `chunk_download`.
///
/// Unifies `SingleBuffer`, `Chunks`, and `Sink` orchestration across `SendMode`
/// and `LocalMode` while owning zero response bodies, buffers, sinks, leases,
/// locks, clocks, or futures.
#[derive(Debug)]
pub(in crate::chunk_download) struct ChunkDownloadCoordinator {
    config: DownloadConfig,
    url: String,
    delivery: DeliveryMode,
    policy: PolicySnapshot,
    next_req_id: u64,
    next_timer_id: u64,
    budget_reserved: bool,
    phase: Phase,
    actions: VecDeque<CoordinatorAction>,
}

impl ChunkDownloadCoordinator {
    pub(in crate::chunk_download) fn new(
        config: DownloadConfig,
        url: String,
        delivery: DeliveryMode,
    ) -> Self {
        Self {
            config,
            url,
            delivery,
            policy: PolicySnapshot::default(),
            next_req_id: 1,
            next_timer_id: 1,
            budget_reserved: false,
            phase: Phase::Init,
            actions: VecDeque::new(),
        }
    }

    /// Pop the next emitted control-plane action.
    pub(in crate::chunk_download) fn poll_action(&mut self) -> Option<CoordinatorAction> {
        self.actions.pop_front()
    }

    /// Monotonic deadline of the active coordinator backoff timer, if any.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(in crate::chunk_download) fn next_timeout(&self) -> Option<MonoTime> {
        match self.phase {
            Phase::WaitingFullBackoff { deadline, .. } => Some(deadline),
            _ => None,
        }
    }

    /// Whether the coordinator currently holds an unconsumed retry-budget
    /// reservation that must be refunded on cancel.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(in crate::chunk_download) fn has_active_budget_reservation(&self) -> bool {
        self.budget_reserved
    }

    /// Effective retry configuration (`config.retry` overriding `policy.default_retry`).
    pub(in crate::chunk_download) fn effective_retry(&self) -> Option<&RetryConfig> {
        self.config
            .retry
            .as_ref()
            .or(self.policy.default_retry.as_ref())
    }

    fn has_retry_budget(&self) -> bool {
        self.effective_retry()
            .is_some_and(|cfg| cfg.budget.is_some())
    }

    fn alloc_req_id(&mut self) -> RequestId {
        let id = RequestId(self.next_req_id);
        self.next_req_id = self.next_req_id.saturating_add(1);
        id
    }

    fn alloc_timer_id(&mut self) -> TimerId {
        let id = TimerId(self.next_timer_id);
        self.next_timer_id = self.next_timer_id.saturating_add(1);
        id
    }

    fn should_decode(&self, encodings: &[String]) -> bool {
        should_decode(self.config.no_decompression, self.policy.decode, encodings)
    }

    fn map_decoded_size_error(&self, err: AioductError, url: Option<&Uri>) -> AioductError {
        map_decoded_size_error(
            err,
            url,
            &self.url,
            self.config.max_bytes,
            self.policy.decode.max_decoded_size,
        )
    }

    /// Advance the coordinator synchronously on `event`.
    pub(in crate::chunk_download) fn handle_event(&mut self, event: CoordinatorEvent<'_>) {
        match event {
            CoordinatorEvent::Start => self.on_start(),
            CoordinatorEvent::HeadResponse {
                req_id,
                status,
                headers,
                url,
                now_wall,
                policy,
            } => self.on_head_response(req_id, status, headers, url, now_wall, policy),
            CoordinatorEvent::GetResponse {
                req_id,
                status,
                headers,
                url,
                attempt_after_send,
                now_wall,
                now_mono,
                policy,
            } => self.on_get_response(
                req_id,
                status,
                headers,
                url,
                attempt_after_send,
                now_wall,
                now_mono,
                policy,
            ),
            CoordinatorEvent::RequestFailed {
                req_id,
                error,
                policy,
            } => self.on_request_failed(req_id, error, policy),
            CoordinatorEvent::Prepared { result } => self.on_prepared(result),
            CoordinatorEvent::BodyStreamFinished {
                req_id,
                outcome,
                now_mono,
            } => self.on_body_stream_finished(req_id, outcome, now_mono),
            CoordinatorEvent::PartCompleted { part_id, encodings } => {
                self.on_part_completed(part_id, encodings)
            }
            CoordinatorEvent::PartFullReplacement { part_id, attempt } => {
                self.on_part_full_replacement(part_id, attempt)
            }
            CoordinatorEvent::PartFallbackCompressed { part_id, encodings } => {
                self.on_part_fallback_compressed(part_id, encodings)
            }
            CoordinatorEvent::PartFailed { part_id, error } => self.on_part_failed(part_id, error),
            CoordinatorEvent::WorkersDrained => self.on_workers_drained(),
            CoordinatorEvent::RetryBudgetWithdrawn { granted, now_mono } => {
                self.on_retry_budget_withdrawn(granted, now_mono)
            }
            CoordinatorEvent::TimerFired { timer_id, now_mono } => {
                self.on_timer_fired(timer_id, now_mono)
            }
            CoordinatorEvent::DecompressFinished { result } => self.on_decompress_finished(result),
            CoordinatorEvent::Cancel => self.on_cancel(),
        }
    }

    fn on_start(&mut self) {
        if !matches!(self.phase, Phase::Init) {
            return;
        }
        if let Err(err) = self.config.validate() {
            self.finish_err(err);
            return;
        }

        match self.config.probe {
            Probe::Head => {
                let req_id = self.alloc_req_id();
                self.phase = Phase::ProbingHead { req_id };
                self.actions
                    .push_back(CoordinatorAction::SendHead { req_id });
            }
            //= references/rfc/rfc9110.txt#section-14.3
            //# A client MAY generate range requests regardless of having received an
            //# Accept-Ranges field.  The information only provides advice for the
            //# sake of improving performance and reducing unnecessary network
            //# transfers.
            Probe::Get => {
                let probe_end = self.config.probe_get_end();
                //= references/rfc/rfc9110.txt#section-15.3.7.2
                //# A
                //# client that cannot process a "multipart/byteranges" response MUST NOT
                //# generate a request that asks for multiple ranges.
                let probe_range = match HeaderValue::from_str(&format!("bytes=0-{probe_end}")) {
                    Ok(v) => v,
                    Err(e) => {
                        self.finish_err(AioductError::InvalidHeader(format!(
                            "invalid Range header: {e}"
                        )));
                        return;
                    }
                };
                let req_id = self.alloc_req_id();
                self.phase = Phase::ProbingGet { req_id, probe_end };
                //= references/rfc/rfc9110.txt#section-13.1.5
                //# A client MUST NOT generate an If-Range header field in a request that
                //# does not contain a Range header field.
                self.actions.push_back(CoordinatorAction::SendGet {
                    req_id,
                    opts: GetOptions {
                        range: Some(probe_range),
                        if_range: None,
                        no_decompression: self.config.no_decompression,
                        max_bytes: self.config.max_bytes,
                    },
                    initial_attempt: 0,
                });
            }
        }
    }

    fn on_head_response(
        &mut self,
        req_id: RequestId,
        status: StatusCode,
        headers: &HeaderMap,
        probe_url: Uri,
        now_wall: UnixTime,
        policy: PolicySnapshot,
    ) {
        let Phase::ProbingHead { req_id: expected } = self.phase else {
            return;
        };
        if req_id != expected {
            return;
        }
        self.policy = policy;

        let probe = match classify_head_probe(
            status,
            headers,
            self.config.validator,
            self.config.max_bytes,
            now_wall,
        ) {
            Ok(p) => p,
            Err(err) => {
                self.finish_err(err.with_url(probe_url));
                return;
            }
        };

        match probe {
            HeadProbe::FallbackGet => self.start_fresh_full_get(0),
            HeadProbe::Ranged {
                total_size,
                encodings,
                validator,
            } => {
                let probe_established = !encodings.is_empty();
                let initial_encodings = probe_established.then_some(encodings);
                let omitted_encoding =
                    OmittedEncodingPolicy::for_plan(&validator, probe_established);
                self.enter_ranged_plan(
                    probe_url,
                    total_size,
                    validator,
                    initial_encodings,
                    omitted_encoding,
                    None,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_get_response(
        &mut self,
        req_id: RequestId,
        status: StatusCode,
        headers: &HeaderMap,
        url: Uri,
        attempt_after_send: u32,
        now_wall: UnixTime,
        now_mono: MonoTime,
        policy: Option<PolicySnapshot>,
    ) {
        match self.phase {
            Phase::ProbingGet {
                req_id: expected,
                probe_end,
            } if req_id == expected => {
                if let Some(p) = policy {
                    self.policy = p;
                }
                self.handle_probe_get_response(
                    req_id,
                    probe_end,
                    status,
                    headers,
                    url,
                    attempt_after_send,
                    now_wall,
                    now_mono,
                );
            }
            Phase::AwaitingFullResponse { req_id: expected }
            | Phase::InspectingReplacement { req_id: expected }
                if req_id == expected =>
            {
                if let Some(p) = policy {
                    self.policy = p;
                }
                self.handle_full_response_headers(
                    req_id,
                    status,
                    headers,
                    url,
                    attempt_after_send,
                    now_mono,
                );
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_probe_get_response(
        &mut self,
        req_id: RequestId,
        probe_end: u64,
        status: StatusCode,
        headers: &HeaderMap,
        probe_url: Uri,
        attempt: u32,
        now_wall: UnixTime,
        now_mono: MonoTime,
    ) {
        match status {
            StatusCode::PARTIAL_CONTENT => {
                let parsed = match validate_probe_get_headers(headers, probe_end) {
                    Ok(p) => p,
                    Err(err) => {
                        self.actions
                            .push_back(CoordinatorAction::DropResponse { req_id });
                        self.finish_err(err.with_url(probe_url));
                        return;
                    }
                };

                let Some(total_size) = parsed.complete_length else {
                    // Unknown complete length (`bytes 0-N/*`): cannot split remaining
                    // ranges reliably; drop the partial probe and fall back to a
                    // bounded single GET.
                    self.actions
                        .push_back(CoordinatorAction::DropResponse { req_id });
                    self.emit_deposit_if_budget();
                    self.start_fresh_full_get(0);
                    return;
                };

                if let Some(limit) = self.config.max_bytes
                    && total_size > limit
                {
                    self.actions
                        .push_back(CoordinatorAction::DropResponse { req_id });
                    self.finish_err(
                        AioductError::DownloadTooLarge {
                            limit_bytes: limit,
                            actual_bytes: Some(total_size),
                        }
                        .with_url(probe_url),
                    );
                    return;
                }

                let probe_encodings = parse_content_encodings(headers);

                if let Some(validator) = extract_validator(headers, self.config.validator, now_wall)
                {
                    let omitted_encoding = OmittedEncodingPolicy::for_plan(&validator, true);
                    self.enter_ranged_plan(
                        probe_url,
                        total_size,
                        validator,
                        Some(probe_encodings),
                        omitted_encoding,
                        Some((
                            req_id,
                            InitialPart0Meta {
                                sub_len: parsed.len,
                                attempt,
                            },
                        )),
                    );
                    return;
                }

                // Without a qualifying strong validator:
                // - If the entire representation arrived in this single 206, no
                //   multi-part combining occurs (RFC 9110 §15.3.7.3), so stream it
                //   directly and retry any transient mid-body failure with a bounded
                //   full GET.
                // - Otherwise fall back to a bounded single GET.
                if parsed.last.checked_add(1) == Some(total_size) {
                    if self.delivery == DeliveryMode::Sink && self.should_decode(&probe_encodings) {
                        self.actions
                            .push_back(CoordinatorAction::DropResponse { req_id });
                        self.emit_deposit_if_budget();
                        self.start_fresh_full_get(0);
                        return;
                    }
                    self.phase = Phase::PreparingSinglePart206 {
                        req_id,
                        probe_url: probe_url.clone(),
                        total_size,
                        encodings: probe_encodings,
                        attempt,
                    };
                    self.actions
                        .push_back(CoordinatorAction::PrepareSinglePart206 {
                            total_size,
                            probe_url,
                        });
                    return;
                }

                self.actions
                    .push_back(CoordinatorAction::DropResponse { req_id });
                self.emit_deposit_if_budget();
                self.start_fresh_full_get(0);
            }
            //= references/rfc/rfc9110.txt#section-14.4
            //# The complete-length in a 416 response indicates the current length of
            //# the selected representation.
            //
            //= references/rfc/rfc9110.txt#section-15.5.17
            //# |  *Note:* Because servers are free to ignore Range, many
            //# |  implementations will respond with the entire selected
            //# |  representation in a 200 (OK) response.  That is partly because
            //# |  most clients are prepared to receive a 200 (OK) to complete the
            //# |  task (albeit less efficiently) and partly because clients might
            //# |  not stop making an invalid range request until they have
            //# |  received a complete representation.  Thus, clients cannot
            //# |  depend on receiving a 416 (Range Not Satisfiable) response even
            //# |  when it is most appropriate.
            StatusCode::RANGE_NOT_SATISFIABLE => {
                let range = ContentRange::from_response(status, headers);
                self.actions
                    .push_back(CoordinatorAction::DropResponse { req_id });
                if let Some(cr) = range
                    && cr.is_unsatisfied()
                    && let Some(total) = cr.complete_length()
                {
                    if total == 0 {
                        self.emit_deposit_if_budget();
                        if self.delivery == DeliveryMode::Sink {
                            self.phase = Phase::PreparingEmptySink;
                            self.actions.push_back(CoordinatorAction::PrepareEmptySink);
                        } else {
                            self.finish_ok(DownloadCompletion::Empty);
                        }
                        return;
                    }
                    if let Some(limit) = self.config.max_bytes
                        && total > limit
                    {
                        self.finish_err(
                            AioductError::DownloadTooLarge {
                                limit_bytes: limit,
                                actual_bytes: Some(total),
                            }
                            .with_url(probe_url),
                        );
                        return;
                    }
                }
                self.emit_deposit_if_budget();
                self.start_fresh_full_get(0);
            }
            s if is_complete_representation_status(s) => {
                self.actions.push_back(CoordinatorAction::ResetFullOutput);
                self.handle_full_response_headers(
                    req_id, status, headers, probe_url, attempt, now_mono,
                );
            }
            _ => {
                self.actions
                    .push_back(CoordinatorAction::DropResponse { req_id });
                self.finish_err(AioductError::Status(status).with_url(probe_url));
            }
        }
    }

    fn enter_ranged_plan(
        &mut self,
        probe_url: Uri,
        total_size: u64,
        validator: SelectedValidator,
        initial_encodings: Option<Vec<String>>,
        omitted_encoding: OmittedEncodingPolicy,
        initial_part0: Option<(RequestId, InitialPart0Meta)>,
    ) {
        if self.delivery == DeliveryMode::Sink {
            let probe_decodable = initial_encodings
                .as_deref()
                .is_some_and(|enc| self.should_decode(enc));
            if probe_decodable {
                if let Some((req_id, _)) = initial_part0 {
                    self.actions
                        .push_back(CoordinatorAction::DropResponse { req_id });
                    self.emit_deposit_if_budget();
                }
                self.start_fresh_full_get(0);
                return;
            }
        }

        if let Err(err) = check_ranged_max_bytes(total_size, self.config.max_bytes, &probe_url) {
            if let Some((req_id, _)) = initial_part0 {
                self.actions
                    .push_back(CoordinatorAction::DropResponse { req_id });
            }
            self.finish_err(err);
            return;
        }

        let encoded_part = if self.delivery == DeliveryMode::Sink
            && initial_encodings.is_none()
            && !self.config.no_decompression
            && !self.policy.decode.is_empty()
        {
            EncodedPartPolicy::FallbackDecodedGet
        } else {
            EncodedPartPolicy::StreamRaw
        };

        let prepare_url = probe_url.clone();
        self.phase = Phase::PreparingRanged(Box::new(PendingRanged {
            probe_url,
            total_size,
            validator,
            initial_encodings,
            omitted_encoding,
            encoded_part,
            initial_part0,
        }));
        self.actions.push_back(CoordinatorAction::PrepareRanged {
            total_size,
            probe_url: prepare_url,
        });
    }

    fn handle_full_response_headers(
        &mut self,
        req_id: RequestId,
        status: StatusCode,
        headers: &HeaderMap,
        url: Uri,
        attempt: u32,
        now_mono: MonoTime,
    ) {
        if !is_complete_representation_status(status) {
            self.actions
                .push_back(CoordinatorAction::DropResponse { req_id });
            self.finish_err(AioductError::Status(status).with_url(url));
            return;
        }

        let content_length = match parse_content_length(headers, "download response") {
            Ok(cl) => cl,
            Err(err) => {
                self.actions
                    .push_back(CoordinatorAction::DropResponse { req_id });
                self.handle_full_body_failure(err.with_url(url), attempt, now_mono);
                return;
            }
        };

        if let (Some(len), Some(limit)) = (content_length, self.config.max_bytes)
            && len > limit
        {
            self.actions
                .push_back(CoordinatorAction::DropResponse { req_id });
            self.finish_err(
                AioductError::DownloadTooLarge {
                    limit_bytes: limit,
                    actual_bytes: Some(len),
                }
                .with_url(url),
            );
            return;
        }

        self.phase = Phase::PreparingFullOutput {
            req_id,
            url: url.clone(),
            attempt,
        };
        self.actions
            .push_back(CoordinatorAction::PrepareFullOutput {
                content_length,
                url,
            });
    }

    fn on_request_failed(
        &mut self,
        req_id: RequestId,
        error: AioductError,
        policy: Option<PolicySnapshot>,
    ) {
        match self.phase {
            Phase::ProbingHead { req_id: expected } if req_id == expected => {
                if let Some(p) = policy {
                    self.policy = p;
                }
                self.finish_err(error);
            }
            Phase::ProbingGet {
                req_id: expected, ..
            }
            | Phase::AwaitingFullResponse { req_id: expected }
                if req_id == expected =>
            {
                if let Some(p) = policy {
                    self.policy = p;
                }
                let mapped = self.map_decoded_size_error(error, None);
                self.finish_err(mapped);
            }
            _ => {}
        }
    }

    fn on_prepared(&mut self, result: Result<(), AioductError>) {
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        match phase {
            Phase::PreparingEmptySink => match result {
                Ok(()) => self.finish_ok(DownloadCompletion::Empty),
                Err(err) => self.finish_err(err),
            },
            Phase::PreparingSinglePart206 {
                req_id,
                probe_url,
                total_size,
                encodings,
                attempt,
            } => match result {
                Ok(()) => {
                    self.phase = Phase::StreamingSinglePart206 {
                        req_id,
                        probe_url: probe_url.clone(),
                        total_size,
                        encodings,
                        attempt,
                    };
                    self.actions
                        .push_back(CoordinatorAction::StreamSinglePart206 {
                            req_id,
                            total_size,
                            probe_url,
                        });
                }
                Err(err) => {
                    self.actions
                        .push_back(CoordinatorAction::DropResponse { req_id });
                    self.finish_err(err);
                }
            },
            Phase::PreparingFullOutput {
                req_id,
                url,
                attempt,
            } => match result {
                Ok(()) => {
                    self.phase = Phase::StreamingFullBody { req_id, attempt };
                    self.actions.push_back(CoordinatorAction::StreamFullBody {
                        req_id,
                        url,
                        max_bytes: self.config.max_bytes,
                        client_max_decoded_size: self.policy.decode.max_decoded_size,
                    });
                }
                Err(err) => {
                    self.actions
                        .push_back(CoordinatorAction::DropResponse { req_id });
                    self.finish_err(err);
                }
            },
            Phase::PreparingRanged(pending) => {
                let PendingRanged {
                    probe_url,
                    total_size,
                    validator,
                    initial_encodings,
                    omitted_encoding,
                    encoded_part,
                    mut initial_part0,
                } = *pending;
                if let Err(err) = result {
                    if let Some((req_id, _)) = initial_part0 {
                        self.actions
                            .push_back(CoordinatorAction::DropResponse { req_id });
                    }
                    self.finish_err(err);
                    return;
                }

                let mut queue = RangeQueue::new(plan_ranges(total_size, self.config.sizing));
                let concurrency = self.config.effective_concurrency();
                let mut in_flight = BTreeSet::new();
                let shared = Arc::new(RangedPhaseConfig {
                    url: self.url.clone(),
                    probe_url,
                    validator,
                    probe_encodings: initial_encodings.clone(),
                    omitted_encoding,
                    encoded_part,
                    no_decompression: self.config.no_decompression,
                    max_bytes: self.config.max_bytes,
                    retry_override: self.config.retry.clone(),
                    policy: self.policy.clone(),
                });

                for _ in 0..concurrency {
                    let Some((part_id, range)) = queue.pop() else {
                        break;
                    };
                    let part0 = if in_flight.is_empty() {
                        initial_part0.take().map(|(_, meta)| meta)
                    } else {
                        None
                    };
                    in_flight.insert(part_id);
                    let spec = RangedPartSpec {
                        shared: Arc::clone(&shared),
                        range,
                        initial_part0: part0,
                    };
                    self.actions.push_back(CoordinatorAction::SpawnPart {
                        part_id,
                        spec: Box::new(spec),
                    });
                }

                if in_flight.is_empty() {
                    if let Some((req_id, _)) = initial_part0 {
                        self.actions
                            .push_back(CoordinatorAction::DropResponse { req_id });
                    }
                    self.finish_ok(DownloadCompletion::Assembled { total_size: 0 });
                    return;
                }

                self.phase = Phase::RangedRunning(Box::new(RangedRunningState {
                    shared,
                    total_size,
                    agreed_encodings: initial_encodings,
                    queue,
                    in_flight,
                }));
            }
            other => {
                self.phase = other;
            }
        }
    }

    fn on_body_stream_finished(
        &mut self,
        req_id: RequestId,
        outcome: BodyStreamOutcome,
        now_mono: MonoTime,
    ) {
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        match phase {
            Phase::StreamingSinglePart206 {
                req_id: expected,
                probe_url,
                total_size,
                encodings,
                attempt,
            } if req_id == expected => match outcome {
                BodyStreamOutcome::Completed { written } => {
                    debug_assert_eq!(written, total_size);
                    self.emit_deposit_if_budget();
                    self.finish_assembled_or_decompress(total_size, encodings, probe_url);
                }
                BodyStreamOutcome::BodyError(err) => {
                    self.handle_full_body_failure(err, attempt, now_mono);
                }
                BodyStreamOutcome::SinkError(err) => self.finish_err(err),
            },
            Phase::StreamingFullBody {
                req_id: expected,
                attempt,
            } if req_id == expected => match outcome {
                BodyStreamOutcome::Completed { written } => {
                    self.emit_deposit_if_budget();
                    self.finish_ok(DownloadCompletion::Full {
                        total_size: written,
                    });
                }
                BodyStreamOutcome::BodyError(err) => {
                    self.handle_full_body_failure(err, attempt, now_mono);
                }
                BodyStreamOutcome::SinkError(err) => self.finish_err(err),
            },
            other => {
                self.phase = other;
            }
        }
    }

    fn on_part_completed(&mut self, part_id: PartId, encodings: Vec<String>) {
        let mut state = match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::RangedRunning(state) => state,
            other => {
                self.phase = other;
                return;
            }
        };
        if !state.in_flight.remove(&part_id) {
            self.phase = Phase::RangedRunning(state);
            return;
        }
        if let Err(err) = reconcile_part_encodings(
            &mut state.agreed_encodings,
            encodings,
            state.shared.omitted_encoding,
            &state.shared.probe_url,
        ) {
            self.begin_worker_drain(AfterDrain::Fail(err));
            return;
        }

        if let Some((next_id, next_range)) = state.queue.pop() {
            state.in_flight.insert(next_id);
            let spec = RangedPartSpec {
                shared: Arc::clone(&state.shared),
                range: next_range,
                initial_part0: None,
            };
            self.phase = Phase::RangedRunning(state);
            self.actions.push_back(CoordinatorAction::SpawnPart {
                part_id: next_id,
                spec: Box::new(spec),
            });
            return;
        }

        if !state.in_flight.is_empty() {
            self.phase = Phase::RangedRunning(state);
            return;
        }

        //= references/rfc/rfc9110.txt#section-14.1.2
        //# If the representation data has a content coding applied, each byte
        //# range is calculated with respect to the encoded sequence of bytes,
        //# not the sequence of underlying bytes that would be obtained after
        //# decoding.
        //
        //= references/rfc/rfc9110.txt#section-15.3.7.3
        //# The combined response content consists of the union of partial
        //# content ranges within the new response and all of the matching stored
        //# responses.  If the union consists of the entire range of the
        //# representation, then the client MUST process the combined response as
        //# if it were a complete 200 (OK) response, including a Content-Length
        //# header field that reflects the complete length.
        let agreed = state.agreed_encodings.unwrap_or_default();
        self.finish_assembled_or_decompress(
            state.total_size,
            agreed,
            state.shared.probe_url.clone(),
        );
    }

    fn on_part_full_replacement(&mut self, part_id: PartId, attempt: u32) {
        let Phase::RangedRunning(state) = &self.phase else {
            return;
        };
        if !state.in_flight.contains(&part_id) {
            return;
        }
        //= references/rfc/rfc9110.txt#section-13.1.5
        //# The "If-Range" header field allows a client to "short-circuit" the
        //# second request.  Informally, its meaning is as follows: if the
        //# representation is unchanged, send me the part(s) that I am requesting
        //# in Range; otherwise, send me the entire representation.
        //
        //= references/rfc/rfc9110.txt#section-14.2
        //# A server MAY ignore the Range header field.
        //
        //= references/rfc/rfc9110.txt#section-14.3
        //# Conversely, a client MUST NOT assume that receiving an Accept-Ranges
        //# field means that future range requests will return partial responses.
        //# The content might change, the server might only support range
        //# requests at certain times or under certain conditions, or a different
        //# intermediary might process the next request.
        self.begin_worker_drain(AfterDrain::FullReplacement { attempt });
    }

    fn on_part_fallback_compressed(&mut self, part_id: PartId, encodings: Vec<String>) {
        let mut state = match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::RangedRunning(state) => state,
            other => {
                self.phase = other;
                return;
            }
        };
        if !state.in_flight.contains(&part_id) {
            self.phase = Phase::RangedRunning(state);
            return;
        }
        match reconcile_part_encodings(
            &mut state.agreed_encodings,
            encodings,
            state.shared.omitted_encoding,
            &state.shared.probe_url,
        ) {
            Ok(()) => self.begin_worker_drain(AfterDrain::FallbackCompressed),
            Err(err) => self.begin_worker_drain(AfterDrain::Fail(err)),
        }
    }

    fn on_part_failed(&mut self, part_id: PartId, error: AioductError) {
        let Phase::RangedRunning(state) = &self.phase else {
            return;
        };
        if !state.in_flight.contains(&part_id) {
            return;
        }
        self.begin_worker_drain(AfterDrain::Fail(error));
    }

    fn begin_worker_drain(&mut self, next: AfterDrain) {
        self.actions
            .retain(|action| !matches!(action, CoordinatorAction::SpawnPart { .. }));
        self.phase = Phase::DrainingWorkers { next };
        self.actions.push_back(CoordinatorAction::CancelWorkers);
    }

    fn on_workers_drained(&mut self) {
        let next = match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::DrainingWorkers { next } => next,
            other => {
                self.phase = other;
                return;
            }
        };
        match next {
            AfterDrain::Fail(err) => self.finish_err(err),
            AfterDrain::FallbackCompressed => {
                self.emit_deposit_if_budget();
                self.start_fresh_full_get(0);
            }
            AfterDrain::FullReplacement { attempt } => {
                let req_id = self.alloc_req_id();
                self.phase = Phase::InspectingReplacement { req_id };
                self.actions.push_back(CoordinatorAction::ResetFullOutput);
                self.actions
                    .push_back(CoordinatorAction::InspectHeldReplacement { req_id, attempt });
            }
        }
    }

    fn handle_full_body_failure(&mut self, err: AioductError, attempt: u32, now_mono: MonoTime) {
        let Some(plan) = evaluate_body_retry(self.effective_retry(), &err, attempt) else {
            self.finish_err(err);
            return;
        };
        if plan.needs_budget {
            self.phase = Phase::AwaitingFullBudget {
                error: err,
                delay: plan.delay,
                attempt,
            };
            self.actions
                .push_back(CoordinatorAction::RetryBudget(RetryBudgetEffect::Withdraw));
        } else {
            let timer_id = self.alloc_timer_id();
            let deadline = now_mono.saturating_add(plan.delay);
            self.phase = Phase::WaitingFullBackoff {
                timer_id,
                deadline,
                attempt,
            };
            self.actions
                .push_back(CoordinatorAction::ScheduleTimer { timer_id, deadline });
        }
    }

    fn on_retry_budget_withdrawn(&mut self, granted: bool, now_mono: MonoTime) {
        let (error, delay, attempt) = match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::AwaitingFullBudget {
                error,
                delay,
                attempt,
            } => (error, delay, attempt),
            other => {
                self.phase = other;
                return;
            }
        };
        if !granted {
            self.finish_err(error);
            return;
        }
        self.budget_reserved = true;
        let timer_id = self.alloc_timer_id();
        let deadline = now_mono.saturating_add(delay);
        self.phase = Phase::WaitingFullBackoff {
            timer_id,
            deadline,
            attempt,
        };
        self.actions
            .push_back(CoordinatorAction::ScheduleTimer { timer_id, deadline });
    }

    fn on_timer_fired(&mut self, timer_id: TimerId, now_mono: MonoTime) {
        let Phase::WaitingFullBackoff {
            timer_id: expected,
            deadline,
            attempt,
        } = self.phase
        else {
            return;
        };
        if timer_id != expected || now_mono < deadline {
            return;
        }
        self.budget_reserved = false;
        self.start_fresh_full_get(attempt.saturating_add(1));
    }

    fn finish_assembled_or_decompress(
        &mut self,
        total_size: u64,
        encodings: Vec<String>,
        probe_url: Uri,
    ) {
        if self.delivery != DeliveryMode::Sink && total_size > 0 && self.should_decode(&encodings) {
            self.phase = Phase::Decompressing {
                probe_url: probe_url.clone(),
            };
            self.actions.push_back(CoordinatorAction::Decompress {
                encodings,
                max_bytes: self.config.max_bytes,
                probe_url,
            });
        } else {
            self.finish_ok(DownloadCompletion::Assembled { total_size });
        }
    }

    fn on_decompress_finished(&mut self, result: Result<u64, AioductError>) {
        let probe_url = match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::Decompressing { probe_url } => probe_url,
            other => {
                self.phase = other;
                return;
            }
        };
        match result {
            Ok(decoded_size) => self.finish_ok(DownloadCompletion::Assembled {
                total_size: decoded_size,
            }),
            Err(err) => {
                let mapped = self.map_decoded_size_error(err, Some(&probe_url));
                self.finish_err(mapped);
            }
        }
    }

    fn on_cancel(&mut self) {
        self.actions.retain(|action| {
            matches!(
                action,
                CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund)
            )
        });
        if self.budget_reserved {
            self.budget_reserved = false;
            self.actions
                .push_back(CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund));
        }
        self.phase = Phase::Done;
    }

    fn start_fresh_full_get(&mut self, attempt: u32) {
        let req_id = self.alloc_req_id();
        self.phase = Phase::AwaitingFullResponse { req_id };
        self.actions.push_back(CoordinatorAction::ResetFullOutput);
        self.actions.push_back(CoordinatorAction::SendGet {
            req_id,
            opts: GetOptions {
                range: None,
                if_range: None,
                no_decompression: self.config.no_decompression,
                max_bytes: self.config.max_bytes,
            },
            initial_attempt: attempt,
        });
    }

    fn emit_deposit_if_budget(&mut self) {
        if self.has_retry_budget() {
            self.actions
                .push_back(CoordinatorAction::RetryBudget(RetryBudgetEffect::Deposit));
        }
    }

    fn finish_ok(&mut self, completion: DownloadCompletion) {
        self.phase = Phase::Done;
        self.actions
            .push_back(CoordinatorAction::Finish(Ok(completion)));
    }

    fn finish_err(&mut self, err: AioductError) {
        self.phase = Phase::Done;
        self.actions.push_back(CoordinatorAction::Finish(Err(err)));
    }
}

#[cfg(test)]
mod tests {
    use http::header::{ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG};

    use crate::error::{ChunkDownloadError, ChunkWorkerFailureKind};
    use crate::retry::RetryBudget;

    use super::super::plan::{DecodeCapabilities, PartSizing};
    use super::*;

    const WALL: UnixTime = UnixTime::from_secs(1_796_947_200);
    const T0: MonoTime = MonoTime::ZERO;

    fn uri(s: &str) -> Uri {
        s.parse().unwrap()
    }

    fn head_ranged_headers(len: &str, etag: &str, ce: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        h.insert(CONTENT_LENGTH, len.parse().unwrap());
        h.insert(ETAG, etag.parse().unwrap());
        if let Some(ce) = ce {
            h.insert(CONTENT_ENCODING, ce.parse().unwrap());
        }
        h
    }

    #[test]
    fn coordinator_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<ChunkDownloadCoordinator>();
        assert_send::<CoordinatorAction>();
    }

    #[test]
    fn upfront_config_validation_rejects_zero_limits_before_any_probe_or_prepare() {
        for (cfg, field) in [
            (
                DownloadConfig {
                    sizing: PartSizing::Chunks(0),
                    ..DownloadConfig::default()
                },
                "chunks",
            ),
            (
                DownloadConfig {
                    sizing: PartSizing::ChunkBytes(0),
                    ..DownloadConfig::default()
                },
                "chunk_bytes",
            ),
            (
                DownloadConfig {
                    concurrency: Some(0),
                    ..DownloadConfig::default()
                },
                "concurrency",
            ),
        ] {
            for mode in [
                DeliveryMode::SingleBuffer,
                DeliveryMode::Chunks,
                DeliveryMode::Sink,
            ] {
                let mut c = ChunkDownloadCoordinator::new(
                    cfg.clone(),
                    "http://example.com/file".to_owned(),
                    mode,
                );
                c.handle_event(CoordinatorEvent::Start);
                assert!(matches!(
                    c.poll_action(),
                    Some(CoordinatorAction::Finish(Err(AioductError::ZeroLimit { field: f })))
                        if f == field
                ));
                assert!(c.poll_action().is_none());
            }
        }
    }

    #[test]
    fn head_ranged_concurrency_out_of_order_completion_and_decompress() {
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(4),
            concurrency: Some(2),
            max_bytes: Some(100),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg,
            "http://example.com/file".to_owned(),
            DeliveryMode::Chunks,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };

        let h = head_ranged_headers("16", "\"v1\"", Some("gzip"));
        let policy = PolicySnapshot {
            decode: DecodeCapabilities {
                gzip: true,
                max_decoded_size: Some(200),
                ..DecodeCapabilities::default()
            },
            default_retry: None,
        };
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/file"),
            now_wall: WALL,
            policy,
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::PrepareRanged { total_size: 16, .. })
        ));
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });

        // Concurrency = 2 -> spawns Part 0 and Part 1 initially.
        let Some(CoordinatorAction::SpawnPart {
            part_id: p0,
            spec: s0,
        }) = c.poll_action()
        else {
            panic!("expected SpawnPart 0");
        };
        let Some(CoordinatorAction::SpawnPart {
            part_id: p1,
            spec: s1,
        }) = c.poll_action()
        else {
            panic!("expected SpawnPart 1");
        };
        assert_eq!((p0.index(), s0.range.start(), s0.range.end()), (0, 0, 3));
        assert_eq!((p1.index(), s1.range.start(), s1.range.end()), (1, 4, 7));
        assert!(c.poll_action().is_none());

        // Complete Part 1 first (out-of-order!) -> spawns Part 2.
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id: p1,
            encodings: vec![],
        });
        let Some(CoordinatorAction::SpawnPart {
            part_id: p2,
            spec: s2,
        }) = c.poll_action()
        else {
            panic!("expected SpawnPart 2");
        };
        assert_eq!((p2.index(), s2.range.start(), s2.range.end()), (2, 8, 11));

        // Duplicate completion for p1 is safely ignored.
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id: p1,
            encodings: vec![],
        });
        assert!(c.poll_action().is_none());

        // Complete p0 -> spawns p3.
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id: p0,
            encodings: vec!["gzip".to_owned()],
        });
        let Some(CoordinatorAction::SpawnPart { part_id: p3, .. }) = c.poll_action() else {
            panic!("expected SpawnPart 3");
        };
        assert_eq!(p3.index(), 3);

        // Complete p3 and p2 -> emits Decompress!
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id: p3,
            encodings: vec![],
        });
        assert!(c.poll_action().is_none());
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id: p2,
            encodings: vec!["gzip".to_owned()],
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::Decompress {
                encodings,
                max_bytes: Some(100),
                ..
            }) if encodings == vec!["gzip"]
        ));

        // Decompress succeeds -> Assembled with decoded length.
        c.handle_event(CoordinatorEvent::DecompressFinished { result: Ok(42) });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::Finish(Ok(
                DownloadCompletion::Assembled { total_size: 42 }
            )))
        ));
    }

    #[test]
    fn decompress_decoded_size_exceeded_maps_to_download_too_large() {
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(1),
            max_bytes: Some(50),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg,
            "http://example.com/file".to_owned(),
            DeliveryMode::SingleBuffer,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        let h = head_ranged_headers("10", "\"v1\"", Some("gzip"));
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/file"),
            now_wall: WALL,
            policy: PolicySnapshot {
                decode: DecodeCapabilities {
                    gzip: true,
                    max_decoded_size: Some(100),
                    ..DecodeCapabilities::default()
                },
                default_retry: None,
            },
        });
        let _ = c.poll_action(); // PrepareRanged
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let Some(CoordinatorAction::SpawnPart { part_id, .. }) = c.poll_action() else {
            panic!("expected SpawnPart");
        };
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id,
            encodings: vec!["gzip".to_owned()],
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::Decompress { .. })
        ));
        c.handle_event(CoordinatorEvent::DecompressFinished {
            result: Err(AioductError::DecodedSizeExceeded { limit_bytes: 50 }),
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::Finish(Err(err))) if err.is_download_too_large()
        ));
    }

    #[test]
    fn full_replacement_enforces_cancel_workers_to_workers_drained_barrier() {
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg,
            "http://example.com/file".to_owned(),
            DeliveryMode::Sink,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        let h = head_ranged_headers("16", "\"v1\"", None);
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/file"),
            now_wall: WALL,
            policy: PolicySnapshot::default(),
        });
        let _ = c.poll_action(); // PrepareRanged
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let Some(CoordinatorAction::SpawnPart { part_id: p0, .. }) = c.poll_action() else {
            panic!("expected SpawnPart 0");
        };
        let Some(CoordinatorAction::SpawnPart { part_id: p1, .. }) = c.poll_action() else {
            panic!("expected SpawnPart 1");
        };

        // Part 1 triggers FullReplacement -> Coordinator MUST emit CancelWorkers and NOT PrepareFullOutput yet!
        c.handle_event(CoordinatorEvent::PartFullReplacement {
            part_id: p1,
            attempt: 1,
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::CancelWorkers)
        ));
        assert!(c.poll_action().is_none());

        // Trailing failure or completion from sibling p0 during drain is ignored.
        c.handle_event(CoordinatorEvent::PartFailed {
            part_id: p0,
            error: AioductError::ChunkDownload(ChunkDownloadError::WorkerFailure {
                kind: ChunkWorkerFailureKind::Cancelled,
            }),
        });
        assert!(c.poll_action().is_none());

        // WorkersDrained -> ResetFullOutput + InspectHeldReplacement.
        c.handle_event(CoordinatorEvent::WorkersDrained);
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::ResetFullOutput)
        ));
        let Some(CoordinatorAction::InspectHeldReplacement {
            req_id: repl_req,
            attempt,
        }) = c.poll_action()
        else {
            panic!("expected InspectHeldReplacement");
        };
        assert_eq!(attempt, 1);

        let mut repl_h = HeaderMap::new();
        repl_h.insert(CONTENT_LENGTH, "20".parse().unwrap());
        c.handle_event(CoordinatorEvent::GetResponse {
            req_id: repl_req,
            status: StatusCode::NON_AUTHORITATIVE_INFORMATION,
            headers: &repl_h,
            url: uri("http://example.com/file"),
            attempt_after_send: 1,
            now_wall: WALL,
            now_mono: T0,
            policy: None,
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::PrepareFullOutput {
                content_length: Some(20),
                ..
            })
        ));
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::StreamFullBody { req_id, .. }) if req_id == repl_req
        ));
        c.handle_event(CoordinatorEvent::BodyStreamFinished {
            req_id: repl_req,
            outcome: BodyStreamOutcome::Completed { written: 20 },
            now_mono: T0,
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::Finish(Ok(DownloadCompletion::Full {
                total_size: 20
            })))
        ));
    }

    #[test]
    fn sink_compressed_fallback_reconciles_and_drains_workers_before_full_get() {
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            retry: Some(RetryConfig::default().budget(RetryBudget::new(4, 1))),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg,
            "http://example.com/file".to_owned(),
            DeliveryMode::Sink,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        // HEAD omits Content-Encoding, client supports gzip -> Sink sets FallbackDecodedGet!
        let h = head_ranged_headers("16", "\"v1\"", None);
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/file"),
            now_wall: WALL,
            policy: PolicySnapshot {
                decode: DecodeCapabilities {
                    gzip: true,
                    ..DecodeCapabilities::default()
                },
                default_retry: None,
            },
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::PrepareRanged { total_size: 16, .. })
        ));
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let Some(CoordinatorAction::SpawnPart {
            part_id: p0,
            spec: s0,
        }) = c.poll_action()
        else {
            panic!("expected SpawnPart 0");
        };
        assert_eq!(
            s0.shared.encoded_part,
            EncodedPartPolicy::FallbackDecodedGet
        );
        let _ = c.poll_action(); // SpawnPart 1

        c.handle_event(CoordinatorEvent::PartFallbackCompressed {
            part_id: p0,
            encodings: vec!["gzip".to_owned()],
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::CancelWorkers)
        ));
        assert!(c.poll_action().is_none());

        c.handle_event(CoordinatorEvent::WorkersDrained);
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Deposit))
        ));
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::ResetFullOutput)
        ));
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::SendGet {
                opts,
                initial_attempt: 0,
                ..
            }) if opts.range.is_none()
        ));
    }

    #[test]
    fn probe_get_416_empty_and_single_part_206_retry_transitions_to_full_without_double_decode() {
        // 1. Probe::Get -> 416 bytes */0 on Sink deposits budget and prepares empty sink.
        let cfg = DownloadConfig {
            probe: Probe::Get,
            retry: Some(RetryConfig::default().budget(RetryBudget::new(2, 1))),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg,
            "http://example.com/empty".to_owned(),
            DeliveryMode::Sink,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendGet { req_id, opts, .. }) = c.poll_action() else {
            panic!("expected Probe::Get SendGet");
        };
        assert_eq!(opts.range.as_ref().unwrap(), "bytes=0-0");
        assert!(opts.if_range.is_none());

        let mut h416 = HeaderMap::new();
        h416.insert(CONTENT_RANGE, "bytes */0".parse().unwrap());
        c.handle_event(CoordinatorEvent::GetResponse {
            req_id,
            status: StatusCode::RANGE_NOT_SATISFIABLE,
            headers: &h416,
            url: uri("http://example.com/empty"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: Some(PolicySnapshot::default()),
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::DropResponse { .. })
        ));
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Deposit))
        ));
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::PrepareEmptySink)
        ));
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::Finish(Ok(DownloadCompletion::Empty)))
        ));

        // 2. SinglePart206 mid-body failure retries with backoff + budget, then transitions
        // to Full GET and completes WITHOUT running post-assembly Decompress.
        let cfg2 = DownloadConfig {
            probe: Probe::Get,
            sizing: PartSizing::ChunkBytes(16),
            retry: Some(
                RetryConfig::default()
                    .max_retries(2)
                    .initial_backoff(Duration::from_millis(50))
                    .budget(RetryBudget::new(2, 1)),
            ),
            ..DownloadConfig::default()
        };
        let mut c2 = ChunkDownloadCoordinator::new(
            cfg2,
            "http://example.com/single".to_owned(),
            DeliveryMode::SingleBuffer,
        );
        c2.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendGet { req_id, .. }) = c2.poll_action() else {
            panic!("expected Probe::Get SendGet");
        };
        let mut h206 = HeaderMap::new();
        h206.insert(CONTENT_RANGE, "bytes 0-4/5".parse().unwrap());
        h206.insert(CONTENT_LENGTH, "5".parse().unwrap());
        h206.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
        c2.handle_event(CoordinatorEvent::GetResponse {
            req_id,
            status: StatusCode::PARTIAL_CONTENT,
            headers: &h206,
            url: uri("http://example.com/single"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: Some(PolicySnapshot {
                decode: DecodeCapabilities {
                    gzip: true,
                    ..DecodeCapabilities::default()
                },
                default_retry: None,
            }),
        });
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::PrepareSinglePart206 { total_size: 5, .. })
        ));
        c2.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::StreamSinglePart206 { total_size: 5, .. })
        ));
        c2.handle_event(CoordinatorEvent::BodyStreamFinished {
            req_id,
            outcome: BodyStreamOutcome::BodyError(AioductError::Timeout),
            now_mono: T0,
        });
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Withdraw))
        ));
        c2.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
            granted: true,
            now_mono: T0,
        });
        assert!(c2.has_active_budget_reservation());
        let Some(CoordinatorAction::ScheduleTimer { timer_id, deadline }) = c2.poll_action() else {
            panic!("expected ScheduleTimer");
        };
        assert_eq!(c2.next_timeout(), Some(deadline));
        // Early wake ignored.
        c2.handle_event(CoordinatorEvent::TimerFired {
            timer_id,
            now_mono: T0.plus(Duration::from_millis(10)),
        });
        assert!(c2.poll_action().is_none());

        // Timer fires -> fresh full GET at attempt 1.
        c2.handle_event(CoordinatorEvent::TimerFired {
            timer_id,
            now_mono: deadline,
        });
        assert!(!c2.has_active_budget_reservation());
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::ResetFullOutput)
        ));
        let Some(CoordinatorAction::SendGet {
            req_id: retry_req,
            opts,
            initial_attempt,
        }) = c2.poll_action()
        else {
            panic!("expected retry full SendGet");
        };
        assert!(opts.range.is_none());
        assert_eq!(initial_attempt, 1);

        c2.handle_event(CoordinatorEvent::GetResponse {
            req_id: retry_req,
            status: StatusCode::OK,
            headers: &HeaderMap::new(),
            url: uri("http://example.com/single"),
            attempt_after_send: 1,
            now_wall: WALL,
            now_mono: deadline,
            policy: None,
        });
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::PrepareFullOutput { .. })
        ));
        c2.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::StreamFullBody { .. })
        ));
        c2.handle_event(CoordinatorEvent::BodyStreamFinished {
            req_id: retry_req,
            outcome: BodyStreamOutcome::Completed { written: 9 },
            now_mono: deadline,
        });
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Deposit))
        ));
        // Completed as Full (NOT Decompress!).
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::Finish(Ok(DownloadCompletion::Full {
                total_size: 9
            })))
        ));
    }

    #[test]
    fn cancel_mid_backoff_emits_refund_once_and_is_idempotent() {
        let cfg = DownloadConfig {
            probe: Probe::Head,
            retry: Some(
                RetryConfig::default()
                    .max_retries(2)
                    .initial_backoff(Duration::from_millis(50))
                    .budget(RetryBudget::new(1, 0)),
            ),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg,
            "http://example.com/cancel".to_owned(),
            DeliveryMode::SingleBuffer,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::METHOD_NOT_ALLOWED,
            headers: &HeaderMap::new(),
            url: uri("http://example.com/cancel"),
            now_wall: WALL,
            policy: PolicySnapshot::default(),
        });
        let _ = c.poll_action(); // ResetFullOutput
        let Some(CoordinatorAction::SendGet {
            req_id: get_req, ..
        }) = c.poll_action()
        else {
            panic!("expected SendGet");
        };
        c.handle_event(CoordinatorEvent::GetResponse {
            req_id: get_req,
            status: StatusCode::OK,
            headers: &HeaderMap::new(),
            url: uri("http://example.com/cancel"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: None,
        });
        let _ = c.poll_action(); // PrepareFullOutput
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let _ = c.poll_action(); // StreamFullBody
        c.handle_event(CoordinatorEvent::BodyStreamFinished {
            req_id: get_req,
            outcome: BodyStreamOutcome::BodyError(AioductError::Timeout),
            now_mono: T0,
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Withdraw))
        ));
        c.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
            granted: true,
            now_mono: T0,
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::ScheduleTimer { .. })
        ));
        assert!(c.has_active_budget_reservation());

        c.handle_event(CoordinatorEvent::Cancel);
        assert!(!c.has_active_budget_reservation());
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund))
        ));
        assert!(c.poll_action().is_none());

        c.handle_event(CoordinatorEvent::Cancel);
        assert!(c.poll_action().is_none());
    }

    #[test]
    fn huge_concurrency_on_small_object_spawns_only_actual_parts() {
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(usize::MAX),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg,
            "http://example.com/tiny".to_owned(),
            DeliveryMode::Chunks,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        let h = head_ranged_headers("8", "\"v1\"", None);
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/tiny"),
            now_wall: WALL,
            policy: PolicySnapshot::default(),
        });
        let _ = c.poll_action();
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });

        let mut spawned = 0;
        while let Some(action) = c.poll_action() {
            assert!(matches!(action, CoordinatorAction::SpawnPart { .. }));
            spawned += 1;
        }
        assert_eq!(spawned, 2);
    }

    #[test]
    fn sink_head_decodable_falls_back_without_extra_deposit_whereas_probe_get_deposits() {
        // 1. HEAD with gzip on Sink -> falls back to full GET without extra Deposit.
        let cfg_head = DownloadConfig {
            probe: Probe::Head,
            retry: Some(RetryConfig::default().budget(RetryBudget::new(2, 1))),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg_head,
            "http://example.com/gz".to_owned(),
            DeliveryMode::Sink,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        let h = head_ranged_headers("32", "\"v1\"", Some("gzip"));
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/gz"),
            now_wall: WALL,
            policy: PolicySnapshot {
                decode: DecodeCapabilities {
                    gzip: true,
                    ..DecodeCapabilities::default()
                },
                default_retry: None,
            },
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::ResetFullOutput)
        ));
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::SendGet { opts, .. }) if opts.range.is_none()
        ));

        // 2. Probe::Get 206 with strong validator + gzip on Sink -> DropResponse + Deposit + Full GET.
        let cfg_get = DownloadConfig {
            probe: Probe::Get,
            sizing: PartSizing::ChunkBytes(8),
            retry: Some(RetryConfig::default().budget(RetryBudget::new(2, 1))),
            ..DownloadConfig::default()
        };
        let mut c2 = ChunkDownloadCoordinator::new(
            cfg_get,
            "http://example.com/gz".to_owned(),
            DeliveryMode::Sink,
        );
        c2.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendGet { req_id, .. }) = c2.poll_action() else {
            panic!("expected Probe::Get SendGet");
        };
        let mut h206 = HeaderMap::new();
        h206.insert(CONTENT_RANGE, "bytes 0-7/32".parse().unwrap());
        h206.insert(CONTENT_LENGTH, "8".parse().unwrap());
        h206.insert(ETAG, "\"v1\"".parse().unwrap());
        h206.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
        c2.handle_event(CoordinatorEvent::GetResponse {
            req_id,
            status: StatusCode::PARTIAL_CONTENT,
            headers: &h206,
            url: uri("http://example.com/gz"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: Some(PolicySnapshot {
                decode: DecodeCapabilities {
                    gzip: true,
                    ..DecodeCapabilities::default()
                },
                default_retry: None,
            }),
        });
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::DropResponse { .. })
        ));
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Deposit))
        ));
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::ResetFullOutput)
        ));
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::SendGet { opts, .. }) if opts.range.is_none()
        ));
    }

    #[test]
    fn probe_get_wildcard_weak_partial_416_limits_and_strong_part0_transitions() {
        // 1. Probe::Get 206 with wildcard complete length (`bytes 0-3/*`) -> Drop + Deposit + Full GET.
        let cfg = DownloadConfig {
            probe: Probe::Get,
            sizing: PartSizing::ChunkBytes(4),
            retry: Some(RetryConfig::default().budget(RetryBudget::new(2, 1))),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg.clone(),
            "http://example.com/wild".to_owned(),
            DeliveryMode::SingleBuffer,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendGet { req_id, .. }) = c.poll_action() else {
            panic!("expected Probe::Get SendGet");
        };
        let mut h_wild = HeaderMap::new();
        h_wild.insert(CONTENT_RANGE, "bytes 0-3/*".parse().unwrap());
        c.handle_event(CoordinatorEvent::GetResponse {
            req_id,
            status: StatusCode::PARTIAL_CONTENT,
            headers: &h_wild,
            url: uri("http://example.com/wild"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: Some(PolicySnapshot::default()),
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::DropResponse { .. })
        ));
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Deposit))
        ));
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::ResetFullOutput)
        ));
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::SendGet { opts, .. }) if opts.range.is_none()
        ));

        // 2. Probe::Get 206 weak validator covering only prefix -> Drop + Deposit + Full GET.
        let mut c2 = ChunkDownloadCoordinator::new(
            cfg.clone(),
            "http://example.com/weak".to_owned(),
            DeliveryMode::Chunks,
        );
        c2.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendGet { req_id, .. }) = c2.poll_action() else {
            panic!("expected Probe::Get SendGet");
        };
        let mut h_weak = HeaderMap::new();
        h_weak.insert(CONTENT_RANGE, "bytes 0-3/12".parse().unwrap());
        h_weak.insert(ETAG, "W/\"weak\"".parse().unwrap());
        c2.handle_event(CoordinatorEvent::GetResponse {
            req_id,
            status: StatusCode::PARTIAL_CONTENT,
            headers: &h_weak,
            url: uri("http://example.com/weak"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: Some(PolicySnapshot::default()),
        });
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::DropResponse { .. })
        ));
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Deposit))
        ));
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::ResetFullOutput)
        ));
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::SendGet { opts, .. }) if opts.range.is_none()
        ));

        // 3. Probe::Get 416 exceeding max_bytes fails with DownloadTooLarge.
        let mut c3 = ChunkDownloadCoordinator::new(
            DownloadConfig {
                max_bytes: Some(10),
                ..cfg.clone()
            },
            "http://example.com/big416".to_owned(),
            DeliveryMode::Sink,
        );
        c3.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendGet { req_id, .. }) = c3.poll_action() else {
            panic!("expected Probe::Get SendGet");
        };
        let mut h_416 = HeaderMap::new();
        h_416.insert(CONTENT_RANGE, "bytes */100".parse().unwrap());
        c3.handle_event(CoordinatorEvent::GetResponse {
            req_id,
            status: StatusCode::RANGE_NOT_SATISFIABLE,
            headers: &h_416,
            url: uri("http://example.com/big416"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: Some(PolicySnapshot::default()),
        });
        assert!(matches!(
            c3.poll_action(),
            Some(CoordinatorAction::DropResponse { .. })
        ));
        assert!(matches!(
            c3.poll_action(),
            Some(CoordinatorAction::Finish(Err(err))) if err.is_download_too_large()
        ));

        // 4. Probe::Get 206 with strong validator passes initial_part0 to Part 0 only.
        let mut c4 = ChunkDownloadCoordinator::new(
            DownloadConfig {
                concurrency: Some(2),
                ..cfg
            },
            "http://example.com/strong".to_owned(),
            DeliveryMode::Chunks,
        );
        c4.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendGet { req_id, .. }) = c4.poll_action() else {
            panic!("expected Probe::Get SendGet");
        };
        let mut h_strong = HeaderMap::new();
        h_strong.insert(CONTENT_RANGE, "bytes 0-3/8".parse().unwrap());
        h_strong.insert(CONTENT_LENGTH, "4".parse().unwrap());
        h_strong.insert(ETAG, "\"s1\"".parse().unwrap());
        c4.handle_event(CoordinatorEvent::GetResponse {
            req_id,
            status: StatusCode::PARTIAL_CONTENT,
            headers: &h_strong,
            url: uri("http://example.com/strong"),
            attempt_after_send: 1,
            now_wall: WALL,
            now_mono: T0,
            policy: Some(PolicySnapshot::default()),
        });
        assert!(matches!(
            c4.poll_action(),
            Some(CoordinatorAction::PrepareRanged { total_size: 8, .. })
        ));
        c4.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let Some(CoordinatorAction::SpawnPart {
            part_id: p0,
            spec: s0,
        }) = c4.poll_action()
        else {
            panic!("expected SpawnPart 0");
        };
        let Some(CoordinatorAction::SpawnPart {
            part_id: p1,
            spec: s1,
        }) = c4.poll_action()
        else {
            panic!("expected SpawnPart 1");
        };
        assert_eq!(p0.index(), 0);
        assert_eq!(
            s0.initial_part0,
            Some(InitialPart0Meta {
                sub_len: 4,
                attempt: 1,
            })
        );
        assert_eq!(p1.index(), 1);
        assert!(s1.initial_part0.is_none());
        assert!(Arc::ptr_eq(&s0.shared, &s1.shared));
    }

    #[test]
    fn worker_panic_and_encoding_mismatch_drain_workers_before_failing() {
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg.clone(),
            "http://example.com/fail".to_owned(),
            DeliveryMode::Sink,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        let h = head_ranged_headers("16", "\"v1\"", None);
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/fail"),
            now_wall: WALL,
            policy: PolicySnapshot {
                decode: DecodeCapabilities {
                    gzip: true,
                    ..DecodeCapabilities::default()
                },
                default_retry: None,
            },
        });
        let _ = c.poll_action();
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let Some(CoordinatorAction::SpawnPart { part_id: p0, .. }) = c.poll_action() else {
            panic!("expected SpawnPart 0");
        };
        let Some(CoordinatorAction::SpawnPart { part_id: p1, .. }) = c.poll_action() else {
            panic!("expected SpawnPart 1");
        };

        // Part 0 completes with identity (`[]`), Part 1 attempts FallbackCompressed(`gzip`)
        // -> cross-part encoding mismatch MUST cancel workers and fail instead of falling back!
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id: p0,
            encodings: vec![],
        });
        c.handle_event(CoordinatorEvent::PartFallbackCompressed {
            part_id: p1,
            encodings: vec!["gzip".to_owned()],
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::CancelWorkers)
        ));
        c.handle_event(CoordinatorEvent::WorkersDrained);
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::Finish(Err(err)))
                if matches!(
                    err.chunk_download(),
                    Some(ChunkDownloadError::ContentEncodingMismatch { .. })
                )
        ));

        // Worker panic triggers CancelWorkers -> WorkersDrained -> Finish(Err(Panicked)).
        let mut c2 = ChunkDownloadCoordinator::new(
            cfg,
            "http://example.com/panic".to_owned(),
            DeliveryMode::Chunks,
        );
        c2.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c2.poll_action() else {
            panic!("expected SendHead");
        };
        c2.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/panic"),
            now_wall: WALL,
            policy: PolicySnapshot::default(),
        });
        let _ = c2.poll_action();
        c2.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let Some(CoordinatorAction::SpawnPart { part_id: p0, .. }) = c2.poll_action() else {
            panic!("expected SpawnPart 0");
        };
        let _ = c2.poll_action();

        c2.handle_event(CoordinatorEvent::PartFailed {
            part_id: p0,
            error: AioductError::ChunkDownload(ChunkDownloadError::WorkerFailure {
                kind: ChunkWorkerFailureKind::Panicked,
            }),
        });
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::CancelWorkers)
        ));
        assert!(c2.poll_action().is_none());
        c2.handle_event(CoordinatorEvent::WorkersDrained);
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::Finish(Err(err)))
                if matches!(
                    err.chunk_download(),
                    Some(ChunkDownloadError::WorkerFailure {
                        kind: ChunkWorkerFailureKind::Panicked
                    })
                )
        ));
    }

    #[test]
    fn full_response_zero_byte_and_max_bytes_content_length_rejection() {
        let cfg = DownloadConfig {
            probe: Probe::Head,
            max_bytes: Some(10),
            ..DownloadConfig::default()
        };
        // 1. 0-byte 200 OK full response completes with Full { total_size: 0 }.
        let mut c = ChunkDownloadCoordinator::new(
            cfg.clone(),
            "http://example.com/zero".to_owned(),
            DeliveryMode::SingleBuffer,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &HeaderMap::new(),
            url: uri("http://example.com/zero"),
            now_wall: WALL,
            policy: PolicySnapshot::default(),
        });
        let _ = c.poll_action(); // ResetFullOutput
        let Some(CoordinatorAction::SendGet { req_id: g, .. }) = c.poll_action() else {
            panic!("expected SendGet");
        };
        let mut h0 = HeaderMap::new();
        h0.insert(CONTENT_LENGTH, "0".parse().unwrap());
        c.handle_event(CoordinatorEvent::GetResponse {
            req_id: g,
            status: StatusCode::OK,
            headers: &h0,
            url: uri("http://example.com/zero"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: None,
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::PrepareFullOutput {
                content_length: Some(0),
                ..
            })
        ));
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::StreamFullBody { .. })
        ));
        c.handle_event(CoordinatorEvent::BodyStreamFinished {
            req_id: g,
            outcome: BodyStreamOutcome::Completed { written: 0 },
            now_mono: T0,
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::Finish(Ok(DownloadCompletion::Full {
                total_size: 0
            })))
        ));

        // 2. Full GET response with Content-Length > max_bytes drops body and rejects before PrepareFullOutput.
        let mut c2 = ChunkDownloadCoordinator::new(
            cfg,
            "http://example.com/big".to_owned(),
            DeliveryMode::Sink,
        );
        c2.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c2.poll_action() else {
            panic!("expected SendHead");
        };
        c2.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::METHOD_NOT_ALLOWED,
            headers: &HeaderMap::new(),
            url: uri("http://example.com/big"),
            now_wall: WALL,
            policy: PolicySnapshot::default(),
        });
        let _ = c2.poll_action(); // ResetFullOutput
        let Some(CoordinatorAction::SendGet { req_id: g, .. }) = c2.poll_action() else {
            panic!("expected SendGet");
        };
        let mut hbig = HeaderMap::new();
        hbig.insert(CONTENT_LENGTH, "11".parse().unwrap());
        c2.handle_event(CoordinatorEvent::GetResponse {
            req_id: g,
            status: StatusCode::OK,
            headers: &hbig,
            url: uri("http://example.com/big"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: None,
        });
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::DropResponse { .. })
        ));
        assert!(matches!(
            c2.poll_action(),
            Some(CoordinatorAction::Finish(Err(err))) if err.is_download_too_large()
        ));
    }

    #[test]
    fn part_failed_purges_queued_spawn_parts_before_cancel_workers() {
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(4),
            concurrency: Some(4),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg,
            "http://example.com/purge".to_owned(),
            DeliveryMode::Chunks,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        let mut h = HeaderMap::new();
        h.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        h.insert(CONTENT_LENGTH, "16".parse().unwrap());
        h.insert(ETAG, "\"v1\"".parse().unwrap());
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/purge"),
            now_wall: WALL,
            policy: PolicySnapshot::default(),
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::PrepareRanged { total_size: 16, .. })
        ));
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });

        // Pop only SpawnPart(0); SpawnPart(1), (2), (3) remain queued.
        let Some(CoordinatorAction::SpawnPart { part_id: p0, .. }) = c.poll_action() else {
            panic!("expected SpawnPart 0");
        };
        c.handle_event(CoordinatorEvent::PartFailed {
            part_id: p0,
            error: AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
                message: "oom".into(),
            }),
        });

        // Remaining queued SpawnPart actions must be purged; next action is CancelWorkers.
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::CancelWorkers)
        ));
        assert!(c.poll_action().is_none());

        c.handle_event(CoordinatorEvent::WorkersDrained);
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::Finish(Err(AioductError::ChunkDownload(
                ChunkDownloadError::AllocationFailed { .. }
            ))))
        ));
    }

    #[test]
    fn out_of_phase_events_during_drain_backoff_and_decompress_preserve_phase_and_budget() {
        // 1. Trailing PartCompleted & PartFallbackCompressed during DrainingWorkers must NOT
        //    clobber DrainingWorkers into Done.
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            retry: Some(
                RetryConfig::default()
                    .max_retries(2)
                    .initial_backoff(Duration::from_millis(50))
                    .budget(crate::retry::RetryBudget::new(2, 1)),
            ),
            ..DownloadConfig::default()
        };
        let mut c = ChunkDownloadCoordinator::new(
            cfg.clone(),
            "http://example.com/drain".to_owned(),
            DeliveryMode::SingleBuffer,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        let mut h = HeaderMap::new();
        h.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        h.insert(CONTENT_LENGTH, "16".parse().unwrap());
        h.insert(ETAG, "\"v1\"".parse().unwrap());
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/drain"),
            now_wall: WALL,
            policy: PolicySnapshot::default(),
        });
        let _ = c.poll_action(); // PrepareRanged
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let Some(CoordinatorAction::SpawnPart { part_id: p0, .. }) = c.poll_action() else {
            panic!("expected SpawnPart 0");
        };
        let Some(CoordinatorAction::SpawnPart { part_id: p1, .. }) = c.poll_action() else {
            panic!("expected SpawnPart 1");
        };

        c.handle_event(CoordinatorEvent::PartFullReplacement {
            part_id: p0,
            attempt: 0,
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::CancelWorkers)
        ));

        // Deliver out-of-phase events while DrainingWorkers is active.
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id: p1,
            encodings: Vec::new(),
        });
        c.handle_event(CoordinatorEvent::PartFallbackCompressed {
            part_id: p1,
            encodings: vec!["gzip".to_owned()],
        });
        c.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
            granted: false,
            now_mono: T0,
        });
        c.handle_event(CoordinatorEvent::DecompressFinished { result: Ok(16) });
        assert!(c.poll_action().is_none());

        // WorkersDrained must still advance cleanly to InspectHeldReplacement!
        c.handle_event(CoordinatorEvent::WorkersDrained);
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::ResetFullOutput)
        ));
        let Some(CoordinatorAction::InspectHeldReplacement {
            req_id: repl_id, ..
        }) = c.poll_action()
        else {
            panic!("expected InspectHeldReplacement");
        };

        // 2. Drive into WaitingFullBackoff with budget_reserved == true, then send out-of-phase
        //    events and verify WaitingFullBackoff + budget_reserved survive intact.
        c.handle_event(CoordinatorEvent::GetResponse {
            req_id: repl_id,
            status: StatusCode::OK,
            headers: &HeaderMap::new(),
            url: uri("http://example.com/drain"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: None,
        });
        let _ = c.poll_action(); // PrepareFullOutput
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let _ = c.poll_action(); // StreamFullBody
        c.handle_event(CoordinatorEvent::BodyStreamFinished {
            req_id: repl_id,
            outcome: BodyStreamOutcome::BodyError(AioductError::Timeout),
            now_mono: T0,
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Withdraw))
        ));

        // Out-of-phase events during AwaitingFullBudget must not clobber phase.
        c.handle_event(CoordinatorEvent::WorkersDrained);
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id: p0,
            encodings: Vec::new(),
        });
        c.handle_event(CoordinatorEvent::DecompressFinished { result: Ok(1) });
        assert!(c.poll_action().is_none());

        c.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
            granted: true,
            now_mono: T0,
        });
        assert!(c.has_active_budget_reservation());
        let expected_deadline = T0.plus(Duration::from_millis(50));
        assert_eq!(c.next_timeout(), Some(expected_deadline));

        // Note: ScheduleTimer is still queued in self.actions! Out-of-phase events must NOT
        // clobber WaitingFullBackoff or drop budget_reserved.
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id: p0,
            encodings: Vec::new(),
        });
        c.handle_event(CoordinatorEvent::PartFallbackCompressed {
            part_id: p0,
            encodings: vec!["gzip".to_owned()],
        });
        c.handle_event(CoordinatorEvent::WorkersDrained);
        c.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
            granted: false,
            now_mono: T0,
        });
        c.handle_event(CoordinatorEvent::DecompressFinished { result: Ok(1) });
        assert!(c.has_active_budget_reservation());
        assert_eq!(c.next_timeout(), Some(expected_deadline));

        // Cancel must purge the unpolled ScheduleTimer and emit exactly ONE Refund idempotently.
        c.handle_event(CoordinatorEvent::Cancel);
        c.handle_event(CoordinatorEvent::Cancel);
        assert!(!c.has_active_budget_reservation());
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund))
        ));
        assert!(c.poll_action().is_none());

        // 3. Out-of-phase events during Decompressing must not clobber Decompressing.
        let mut c3 = ChunkDownloadCoordinator::new(
            DownloadConfig {
                probe: Probe::Head,
                sizing: PartSizing::Chunks(1),
                ..DownloadConfig::default()
            },
            "http://example.com/gz".to_owned(),
            DeliveryMode::SingleBuffer,
        );
        c3.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id: hr }) = c3.poll_action() else {
            panic!("expected SendHead");
        };
        let mut hgz = HeaderMap::new();
        hgz.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        hgz.insert(CONTENT_LENGTH, "8".parse().unwrap());
        hgz.insert(ETAG, "\"gz1\"".parse().unwrap());
        hgz.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
        c3.handle_event(CoordinatorEvent::HeadResponse {
            req_id: hr,
            status: StatusCode::OK,
            headers: &hgz,
            url: uri("http://example.com/gz"),
            now_wall: WALL,
            policy: PolicySnapshot {
                decode: super::super::plan::DecodeCapabilities {
                    gzip: true,
                    ..super::super::plan::DecodeCapabilities::default()
                },
                default_retry: None,
            },
        });
        let _ = c3.poll_action(); // PrepareRanged
        c3.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let Some(CoordinatorAction::SpawnPart { part_id: pg, .. }) = c3.poll_action() else {
            panic!("expected SpawnPart 0");
        };
        c3.handle_event(CoordinatorEvent::PartCompleted {
            part_id: pg,
            encodings: vec!["gzip".to_owned()],
        });
        assert!(matches!(
            c3.poll_action(),
            Some(CoordinatorAction::Decompress { .. })
        ));
        c3.handle_event(CoordinatorEvent::WorkersDrained);
        c3.handle_event(CoordinatorEvent::RetryBudgetWithdrawn {
            granted: false,
            now_mono: T0,
        });
        c3.handle_event(CoordinatorEvent::PartCompleted {
            part_id: pg,
            encodings: Vec::new(),
        });
        assert!(c3.poll_action().is_none());
        c3.handle_event(CoordinatorEvent::DecompressFinished { result: Ok(32) });
        assert!(matches!(
            c3.poll_action(),
            Some(CoordinatorAction::Finish(Ok(
                DownloadCompletion::Assembled { total_size: 32 }
            )))
        ));
    }

    #[test]
    fn stale_get_response_and_request_failed_do_not_overwrite_policy() {
        let mut c = ChunkDownloadCoordinator::new(
            DownloadConfig {
                probe: Probe::Head,
                sizing: PartSizing::Chunks(1),
                ..DownloadConfig::default()
            },
            "http://example.com/policy".to_owned(),
            DeliveryMode::SingleBuffer,
        );
        c.handle_event(CoordinatorEvent::Start);
        let Some(CoordinatorAction::SendHead { req_id }) = c.poll_action() else {
            panic!("expected SendHead");
        };
        let mut h = HeaderMap::new();
        h.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        h.insert(CONTENT_LENGTH, "8".parse().unwrap());
        h.insert(ETAG, "\"p1\"".parse().unwrap());
        h.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
        c.handle_event(CoordinatorEvent::HeadResponse {
            req_id,
            status: StatusCode::OK,
            headers: &h,
            url: uri("http://example.com/policy"),
            now_wall: WALL,
            policy: PolicySnapshot {
                decode: super::super::plan::DecodeCapabilities {
                    gzip: true,
                    ..super::super::plan::DecodeCapabilities::default()
                },
                default_retry: None,
            },
        });
        let _ = c.poll_action(); // PrepareRanged

        // Send stale GetResponse and RequestFailed with bogus req_id carrying gzip=false policy.
        let stale_policy = PolicySnapshot {
            decode: super::super::plan::DecodeCapabilities {
                gzip: false,
                ..super::super::plan::DecodeCapabilities::default()
            },
            default_retry: None,
        };
        c.handle_event(CoordinatorEvent::GetResponse {
            req_id: RequestId(999),
            status: StatusCode::OK,
            headers: &HeaderMap::new(),
            url: uri("http://example.com/policy"),
            attempt_after_send: 0,
            now_wall: WALL,
            now_mono: T0,
            policy: Some(stale_policy.clone()),
        });
        c.handle_event(CoordinatorEvent::RequestFailed {
            req_id: RequestId(999),
            error: AioductError::Timeout,
            policy: Some(stale_policy),
        });
        assert!(c.poll_action().is_none());

        // Original gzip=true policy must remain intact so completion triggers Decompress.
        c.handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
        let Some(CoordinatorAction::SpawnPart { part_id, .. }) = c.poll_action() else {
            panic!("expected SpawnPart");
        };
        c.handle_event(CoordinatorEvent::PartCompleted {
            part_id,
            encodings: vec!["gzip".to_owned()],
        });
        assert!(matches!(
            c.poll_action(),
            Some(CoordinatorAction::Decompress { .. })
        ));
    }
}
