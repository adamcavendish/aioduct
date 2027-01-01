//! Tier 2 pure Sans-IO data-plane state machine (`PartStreamMachine`) owned
//! locally by each ranged worker or full-body streaming task.
//!
//! Handles per-part `206` header validation, `200`/`203` replacement detection,
//! compressed-part fallback, zero-allocation exact/bounded frame accounting,
//! short-prefix continuation, mid-body retry backoff timers, and explicit
//! retry-budget effects without acquiring any coordinator lock per frame.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderMap, StatusCode, Uri};

use crate::core::time::{MonoTime, UnixTime};
use crate::error::{AioductError, ChunkDownloadError};
use crate::retry::RetryConfig;

use super::super::validator::SelectedValidator;
use super::plan::{
    EncodedPartPolicy, ExpectedChunkRange, GetOptions, OmittedEncodingPolicy, PolicySnapshot,
    RetryBudgetEffect, TimerId, evaluate_body_retry, is_complete_representation_status,
    map_decoded_size_error, reconcile_part_encodings, should_decode, validate_part_headers,
};

/// Metadata for an already-opened `Probe::Get` `206` prefix response handed to
/// part 0 so the worker streams those bytes without issuing a duplicate request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::chunk_download) struct InitialPart0Meta {
    pub(in crate::chunk_download) sub_len: u64,
    pub(in crate::chunk_download) attempt: u32,
}

/// Immutable configuration shared via `Arc` across all logical parts of a
/// single ranged download phase (allocated once when entering `RangedRunning`).
#[derive(Debug)]
pub(in crate::chunk_download) struct RangedPhaseConfig {
    pub(in crate::chunk_download) url: String,
    pub(in crate::chunk_download) probe_url: Uri,
    pub(in crate::chunk_download) validator: SelectedValidator,
    pub(in crate::chunk_download) probe_encodings: Option<Vec<String>>,
    pub(in crate::chunk_download) omitted_encoding: OmittedEncodingPolicy,
    pub(in crate::chunk_download) encoded_part: EncodedPartPolicy,
    pub(in crate::chunk_download) no_decompression: bool,
    pub(in crate::chunk_download) max_bytes: Option<u64>,
    pub(in crate::chunk_download) retry_override: Option<RetryConfig>,
    pub(in crate::chunk_download) policy: PolicySnapshot,
}

/// Complete, immutable specification for one logical ranged part executed
/// lock-free by a worker owning a [`PartStreamMachine`].
#[derive(Clone, Debug)]
pub(in crate::chunk_download) struct RangedPartSpec {
    pub(in crate::chunk_download) shared: Arc<RangedPhaseConfig>,
    pub(in crate::chunk_download) range: ExpectedChunkRange,
    pub(in crate::chunk_download) initial_part0: Option<InitialPart0Meta>,
}

/// Synchronous hot-path verdict returned by [`PartStreamMachine::on_frame`].
///
/// Kept `Copy` and zero-allocation so drivers pass only `data.len()` without
/// moving `Bytes` buffers through an action queue on every frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::chunk_download) enum FrameDisposition {
    /// Deliver this non-empty frame to the writer at `(part_offset, object_offset)`.
    Write {
        part_offset: u64,
        object_offset: u64,
    },
    /// Frame carried zero bytes; skip invoking the writer.
    IgnoreEmpty,
    /// Frame violated byte-length or `max_bytes` bounds (or the stream is no
    /// longer active). Drop the response body immediately; in ranged mode,
    /// follow up with [`PartStreamMachine::on_frame_aborted`] supplying the
    /// current monotonic timestamp so retry backoff can be evaluated without
    /// reading the clock on the hot frame path.
    AbortBody,
}

/// Commands emitted by [`PartStreamMachine::poll_action`].
#[derive(Debug)]
pub(in crate::chunk_download) enum PartAction {
    /// Notify the `PartWriter` before streaming a subrange starting at
    /// `part_written` bytes into the logical part.
    ResetSubrange { part_written: u64 },
    /// Stream frames from the already-opened `Probe::Get` part-0 response body.
    ReadInitialBody,
    /// Send a ranged `GET` request with `opts` and shared `initial_attempt`.
    SendGet {
        opts: GetOptions,
        initial_attempt: u32,
    },
    /// Stream frames from the active `206` response body.
    ReadBody,
    /// Drop the active response body immediately (releases any provider lease).
    DropBody,
    /// Execute a side effect on the effective `RetryBudget`.
    RetryBudget(RetryBudgetEffect),
    /// Sleep until monotonic `deadline`, then deliver `on_timer_fired(id, now)`.
    ScheduleTimer { id: TimerId, deadline: MonoTime },
    /// Part or body stream reached a terminal state.
    Finish(PartFinish),
}

/// Terminal outcome emitted via [`PartAction::Finish`].
#[derive(Debug, PartialEq, Eq)]
pub(in crate::chunk_download) enum PartFinish {
    /// Ranged logical part completed `[range.start, range.end]` cleanly.
    Completed { encodings: Vec<String> },
    /// Single-body (`full_body` or `exact_body`) stream reached EOF cleanly.
    SingleBodyCompleted { written: u64 },
    /// Ranged part received a `200`/`203` complete replacement response; the
    /// driver preserves the unopened response for the coordinator.
    FullReplacement { attempt: u32 },
    /// Ranged `206` part revealed a decodable `Content-Encoding` under
    /// [`EncodedPartPolicy::FallbackDecodedGet`] and dropped the response
    /// before writing compressed frames.
    FallbackCompressed { encodings: Vec<String> },
    /// Single-body (`full_body` or `exact_body`) stream encountered a
    /// transport/protocol/length body failure (eligible for coordinator retry).
    BodyError(AioductError),
    /// Fatal error (sink failure, validator mismatch, redirect, status, or
    /// exhausted per-part retries).
    Error(AioductError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameWrite {
    Write {
        part_offset: u64,
        object_offset: u64,
    },
    IgnoreEmpty,
}

#[derive(Debug)]
enum BodyFrameKind {
    Exact {
        expected_len: u64,
        part_base: u64,
        object_base: u64,
        pos: u64,
    },
    Full {
        max_bytes: Option<u64>,
        client_max_decoded_size: Option<u64>,
        fallback_url: String,
        written: u64,
    },
}

#[derive(Debug)]
struct BodyFrameTracker {
    kind: BodyFrameKind,
    resp_url: Uri,
}

impl BodyFrameTracker {
    fn exact(expected_len: u64, part_base: u64, object_base: u64, resp_url: Uri) -> Self {
        Self {
            kind: BodyFrameKind::Exact {
                expected_len,
                part_base,
                object_base,
                pos: 0,
            },
            resp_url,
        }
    }

    fn full(
        max_bytes: Option<u64>,
        client_max_decoded_size: Option<u64>,
        fallback_url: String,
        resp_url: Uri,
    ) -> Self {
        Self {
            kind: BodyFrameKind::Full {
                max_bytes,
                client_max_decoded_size,
                fallback_url,
                written: 0,
            },
            resp_url,
        }
    }

    fn on_frame(&mut self, frame_len: usize) -> Result<FrameWrite, AioductError> {
        let len = frame_len as u64;
        match &mut self.kind {
            BodyFrameKind::Exact {
                expected_len,
                part_base,
                object_base,
                pos,
            } => {
                let Some(new_pos) = pos.checked_add(len) else {
                    return Err(AioductError::ChunkDownload(
                        ChunkDownloadError::BodyLengthMismatch {
                            expected: *expected_len,
                            actual: None,
                        },
                    )
                    .with_url(self.resp_url.clone()));
                };
                if new_pos > *expected_len {
                    return Err(AioductError::ChunkDownload(
                        ChunkDownloadError::BodyLengthMismatch {
                            expected: *expected_len,
                            actual: None,
                        },
                    )
                    .with_url(self.resp_url.clone()));
                }
                if frame_len == 0 {
                    return Ok(FrameWrite::IgnoreEmpty);
                }
                let Some(part_offset) = part_base.checked_add(*pos) else {
                    return Err(AioductError::ChunkDownload(
                        ChunkDownloadError::BodyLengthMismatch {
                            expected: *expected_len,
                            actual: None,
                        },
                    )
                    .with_url(self.resp_url.clone()));
                };
                let Some(object_offset) = object_base.checked_add(*pos) else {
                    return Err(AioductError::ChunkDownload(
                        ChunkDownloadError::BodyLengthMismatch {
                            expected: *expected_len,
                            actual: None,
                        },
                    )
                    .with_url(self.resp_url.clone()));
                };
                *pos = new_pos;
                Ok(FrameWrite::Write {
                    part_offset,
                    object_offset,
                })
            }
            BodyFrameKind::Full {
                max_bytes, written, ..
            } => {
                let Some(new_written) = written.checked_add(len) else {
                    return Err(AioductError::DownloadTooLarge {
                        limit_bytes: max_bytes.unwrap_or(u64::MAX),
                        actual_bytes: None,
                    }
                    .with_url(self.resp_url.clone()));
                };
                if let Some(limit) = *max_bytes
                    && new_written > limit
                {
                    return Err(AioductError::DownloadTooLarge {
                        limit_bytes: limit,
                        actual_bytes: None,
                    }
                    .with_url(self.resp_url.clone()));
                }
                if frame_len == 0 {
                    return Ok(FrameWrite::IgnoreEmpty);
                }
                let offset = *written;
                *written = new_written;
                Ok(FrameWrite::Write {
                    part_offset: offset,
                    object_offset: offset,
                })
            }
        }
    }

    fn map_stream_error(&self, err: AioductError) -> AioductError {
        match &self.kind {
            BodyFrameKind::Exact { .. } => err.with_url(self.resp_url.clone()),
            BodyFrameKind::Full {
                max_bytes,
                client_max_decoded_size,
                fallback_url,
                ..
            } => map_decoded_size_error(
                err,
                Some(&self.resp_url),
                fallback_url,
                *max_bytes,
                *client_max_decoded_size,
            ),
        }
    }

    fn on_eof(&self) -> Result<u64, AioductError> {
        match &self.kind {
            BodyFrameKind::Exact {
                expected_len, pos, ..
            } => {
                if *pos != *expected_len {
                    Err(
                        AioductError::ChunkDownload(ChunkDownloadError::BodyLengthMismatch {
                            expected: *expected_len,
                            actual: Some(*pos),
                        })
                        .with_url(self.resp_url.clone()),
                    )
                } else {
                    Ok(*pos)
                }
            }
            BodyFrameKind::Full { written, .. } => Ok(*written),
        }
    }
}

#[derive(Debug)]
enum ActiveSubrange {
    InitialPart0 {
        sub_len: u64,
        tracker: BodyFrameTracker,
    },
    Fetched206 {
        sub_len: u64,
        sub_last: u64,
        tracker: BodyFrameTracker,
    },
}

impl ActiveSubrange {
    fn tracker(&self) -> &BodyFrameTracker {
        match self {
            Self::InitialPart0 { tracker, .. } | Self::Fetched206 { tracker, .. } => tracker,
        }
    }

    fn tracker_mut(&mut self) -> &mut BodyFrameTracker {
        match self {
            Self::InitialPart0 { tracker, .. } | Self::Fetched206 { tracker, .. } => tracker,
        }
    }
}

#[derive(Debug)]
enum RangedPhase {
    AwaitingResponse {
        sub_range: ExpectedChunkRange,
    },
    Streaming(ActiveSubrange),
    AbortedFrame(AioductError),
    AwaitingBudget {
        error: AioductError,
        delay: Duration,
    },
    WaitingBackoff {
        timer_id: TimerId,
        deadline: MonoTime,
    },
    Done,
}

#[derive(Debug)]
struct RangedState {
    spec: RangedPartSpec,
    cursor: u64,
    written: u64,
    part_encodings: Option<Vec<String>>,
    attempt: u32,
    next_timer_id: u64,
    budget_reserved: bool,
    phase: RangedPhase,
}

impl RangedState {
    fn effective_retry(&self) -> Option<&RetryConfig> {
        self.spec
            .shared
            .retry_override
            .as_ref()
            .or(self.spec.shared.policy.default_retry.as_ref())
    }

    fn has_retry_budget(&self) -> bool {
        self.effective_retry()
            .is_some_and(|cfg| cfg.budget.is_some())
    }

    fn alloc_timer_id(&mut self) -> TimerId {
        let id = TimerId(self.next_timer_id);
        self.next_timer_id = self.next_timer_id.saturating_add(1);
        id
    }

    fn effective_encodings(&self) -> Option<&[String]> {
        self.part_encodings
            .as_deref()
            .or(self.spec.shared.probe_encodings.as_deref())
    }

    fn take_final_encodings(&mut self) -> Vec<String> {
        self.part_encodings
            .take()
            .or_else(|| self.spec.shared.probe_encodings.clone())
            .unwrap_or_default()
    }
}

#[derive(Debug)]
enum StreamMode {
    Ranged(Box<RangedState>),
    SingleBody {
        tracker: BodyFrameTracker,
        done: bool,
    },
}

/// Tier 2 pure Sans-IO data-plane state machine owned locally by each worker
/// (or full-body streaming task) with zero coordinator lock acquisition per
/// frame.
#[derive(Debug)]
pub(in crate::chunk_download) struct PartStreamMachine {
    mode: StreamMode,
    actions: VecDeque<PartAction>,
}

impl PartStreamMachine {
    /// Create a ranged per-worker state machine covering `[spec.range.start, spec.range.end]`.
    pub(in crate::chunk_download) fn ranged(mut spec: RangedPartSpec) -> Self {
        let cursor = spec.range.start();
        let initial_part0 = spec.initial_part0.take();
        let attempt = initial_part0.as_ref().map_or(0, |p| p.attempt);

        let mut actions = VecDeque::new();
        let phase = if let Some(part0) = initial_part0 {
            let tracker =
                BodyFrameTracker::exact(part0.sub_len, 0, cursor, spec.shared.probe_url.clone());
            actions.push_back(PartAction::ResetSubrange { part_written: 0 });
            actions.push_back(PartAction::ReadInitialBody);
            RangedPhase::Streaming(ActiveSubrange::InitialPart0 {
                sub_len: part0.sub_len,
                tracker,
            })
        } else {
            RangedPhase::Done
        };

        let mut machine = Self {
            mode: StreamMode::Ranged(Box::new(RangedState {
                spec,
                cursor,
                written: 0,
                part_encodings: None,
                attempt,
                next_timer_id: 1,
                budget_reserved: false,
                phase,
            })),
            actions,
        };

        if matches!(
            &machine.mode,
            StreamMode::Ranged(state) if matches!(state.phase, RangedPhase::Done)
        ) {
            machine.issue_next_ranged_get();
        }

        machine
    }

    /// Create a frame-level bounded full-response tracker (`200`/`203` bodies).
    pub(in crate::chunk_download) fn full_body(
        max_bytes: Option<u64>,
        client_max_decoded_size: Option<u64>,
        fallback_url: String,
        resp_url: Uri,
    ) -> Self {
        Self {
            mode: StreamMode::SingleBody {
                tracker: BodyFrameTracker::full(
                    max_bytes,
                    client_max_decoded_size,
                    fallback_url,
                    resp_url,
                ),
                done: false,
            },
            actions: VecDeque::new(),
        }
    }

    /// Create a frame-level exact-length tracker for an unvalidated single-part
    /// `206` response covering `0..expected_len`.
    pub(in crate::chunk_download) fn exact_body(expected_len: u64, resp_url: Uri) -> Self {
        Self {
            mode: StreamMode::SingleBody {
                tracker: BodyFrameTracker::exact(expected_len, 0, 0, resp_url),
                done: false,
            },
            actions: VecDeque::new(),
        }
    }

    /// Pop the next pending action emitted by the machine.
    pub(in crate::chunk_download) fn poll_action(&mut self) -> Option<PartAction> {
        self.actions.pop_front()
    }

    /// Target URL for ranged `SendGet` actions, if this machine is in ranged mode.
    pub(in crate::chunk_download) fn url(&self) -> Option<&str> {
        match &self.mode {
            StreamMode::Ranged(state) => Some(&state.spec.shared.url),
            StreamMode::SingleBody { .. } => None,
        }
    }

    /// Per-download retry override passed to `DownloadTransport::send_get`.
    pub(in crate::chunk_download) fn retry_override(&self) -> Option<&RetryConfig> {
        match &self.mode {
            StreamMode::Ranged(state) => state.spec.shared.retry_override.as_ref(),
            StreamMode::SingleBody { .. } => None,
        }
    }

    /// Effective retry configuration (`retry_override` falling back to `policy.default_retry`).
    pub(in crate::chunk_download) fn effective_retry(&self) -> Option<&RetryConfig> {
        match &self.mode {
            StreamMode::Ranged(state) => state.effective_retry(),
            StreamMode::SingleBody { .. } => None,
        }
    }

    /// Monotonic deadline of the active backoff timer, if any.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(in crate::chunk_download) fn next_timeout(&self) -> Option<MonoTime> {
        match &self.mode {
            StreamMode::Ranged(state) => match state.phase {
                RangedPhase::WaitingBackoff { deadline, .. } => Some(deadline),
                _ => None,
            },
            StreamMode::SingleBody { .. } => None,
        }
    }

    /// Whether this machine currently holds an unconsumed retry-budget token
    /// that must be refunded if cancelled.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(in crate::chunk_download) fn has_active_budget_reservation(&self) -> bool {
        match &self.mode {
            StreamMode::Ranged(state) => state.budget_reserved,
            StreamMode::SingleBody { .. } => false,
        }
    }

    /// Report that `SendGet` failed before yielding a response.
    pub(in crate::chunk_download) fn on_send_error(&mut self, err: AioductError) {
        let StreamMode::Ranged(state) = &mut self.mode else {
            return;
        };
        if !matches!(state.phase, RangedPhase::AwaitingResponse { .. }) {
            return;
        }
        let mapped = map_decoded_size_error(
            err,
            None,
            &state.spec.shared.url,
            state.spec.shared.max_bytes,
            state.spec.shared.policy.decode.max_decoded_size,
        );
        state.phase = RangedPhase::Done;
        self.actions
            .push_back(PartAction::Finish(PartFinish::Error(mapped)));
    }

    /// Validate headers received in response to [`PartAction::SendGet`].
    pub(in crate::chunk_download) fn on_response_headers(
        &mut self,
        status: StatusCode,
        headers: &HeaderMap,
        resp_url: Uri,
        attempt_after_send: u32,
        now_wall: UnixTime,
    ) {
        let StreamMode::Ranged(state) = &mut self.mode else {
            return;
        };
        let RangedPhase::AwaitingResponse { sub_range } = state.phase else {
            return;
        };
        state.attempt = attempt_after_send;

        if is_complete_representation_status(status) {
            state.phase = RangedPhase::Done;
            self.actions
                .push_back(PartAction::Finish(PartFinish::FullReplacement {
                    attempt: state.attempt,
                }));
            return;
        }

        if status != StatusCode::PARTIAL_CONTENT {
            state.phase = RangedPhase::Done;
            self.actions.push_back(PartAction::DropBody);
            self.actions.push_back(PartAction::Finish(PartFinish::Error(
                AioductError::Status(status).with_url(resp_url),
            )));
            return;
        }

        //= references/rfc/rfc9110.txt#section-8.8.1
        //# A
        //# strong validator is unique across all versions of all representations
        //# associated with a particular resource over time.  However, there is
        //# no implication of uniqueness across representations of different
        //# resources (i.e., the same strong validator might be in use for
        //# representations of multiple resources at the same time and does not
        //# imply that those representations are equivalent).
        if resp_url != state.spec.shared.probe_url {
            state.phase = RangedPhase::Done;
            self.actions.push_back(PartAction::DropBody);
            self.actions.push_back(PartAction::Finish(PartFinish::Error(
                AioductError::Redirect(
                    "partial response targets a different resource than the download probe".into(),
                )
                .with_url(resp_url),
            )));
            return;
        }

        let validated =
            match validate_part_headers(headers, sub_range, &state.spec.shared.validator, now_wall)
            {
                Ok(v) => v,
                Err(err) => {
                    state.phase = RangedPhase::Done;
                    self.actions.push_back(PartAction::DropBody);
                    self.actions.push_back(PartAction::Finish(PartFinish::Error(
                        err.with_url(resp_url),
                    )));
                    return;
                }
            };

        if let Some(probe_enc) = state.spec.shared.probe_encodings.as_ref() {
            let omit_ok = state.spec.shared.omitted_encoding == OmittedEncodingPolicy::InheritProbe
                && validated.encodings.is_empty();
            if !omit_ok && *probe_enc != validated.encodings {
                state.phase = RangedPhase::Done;
                self.actions.push_back(PartAction::DropBody);
                self.actions.push_back(PartAction::Finish(PartFinish::Error(
                    AioductError::ChunkDownload(ChunkDownloadError::ContentEncodingMismatch {
                        expected: probe_enc.clone(),
                        actual: validated.encodings,
                    })
                    .with_url(resp_url),
                )));
                return;
            }
            if !omit_ok && state.part_encodings.is_none() {
                state.part_encodings = Some(validated.encodings);
            }
        } else if let Err(err) = reconcile_part_encodings(
            &mut state.part_encodings,
            validated.encodings,
            state.spec.shared.omitted_encoding,
            &resp_url,
        ) {
            state.phase = RangedPhase::Done;
            self.actions.push_back(PartAction::DropBody);
            self.actions
                .push_back(PartAction::Finish(PartFinish::Error(err)));
            return;
        }

        if state.spec.shared.encoded_part == EncodedPartPolicy::FallbackDecodedGet
            && let Some(encodings) = state.effective_encodings()
            && should_decode(
                state.spec.shared.no_decompression,
                state.spec.shared.policy.decode,
                encodings,
            )
        {
            let encodings = state.take_final_encodings();
            state.phase = RangedPhase::Done;
            self.actions.push_back(PartAction::DropBody);
            self.actions
                .push_back(PartAction::Finish(PartFinish::FallbackCompressed {
                    encodings,
                }));
            return;
        }

        let tracker = BodyFrameTracker::exact(validated.len, state.written, state.cursor, resp_url);
        let part_written = state.written;
        state.phase = RangedPhase::Streaming(ActiveSubrange::Fetched206 {
            sub_len: validated.len,
            sub_last: validated.last,
            tracker,
        });
        self.actions
            .push_back(PartAction::ResetSubrange { part_written });
        self.actions.push_back(PartAction::ReadBody);
    }

    /// Account for one received body data frame of `frame_len` bytes.
    ///
    /// Performs zero clock reads on the hot streaming path. If this returns
    /// [`FrameDisposition::AbortBody`] on a ranged machine, the caller drops
    /// the response body and invokes [`Self::on_frame_aborted`] with the
    /// current monotonic clock.
    pub(in crate::chunk_download) fn on_frame(&mut self, frame_len: usize) -> FrameDisposition {
        match &mut self.mode {
            StreamMode::SingleBody { tracker, done } => {
                if *done {
                    return FrameDisposition::AbortBody;
                }
                match tracker.on_frame(frame_len) {
                    Ok(FrameWrite::Write {
                        part_offset,
                        object_offset,
                    }) => FrameDisposition::Write {
                        part_offset,
                        object_offset,
                    },
                    Ok(FrameWrite::IgnoreEmpty) => FrameDisposition::IgnoreEmpty,
                    Err(err) => {
                        *done = true;
                        self.actions
                            .push_back(PartAction::Finish(PartFinish::BodyError(err)));
                        FrameDisposition::AbortBody
                    }
                }
            }
            StreamMode::Ranged(state) => {
                let RangedPhase::Streaming(active) = &mut state.phase else {
                    return FrameDisposition::AbortBody;
                };
                match active.tracker_mut().on_frame(frame_len) {
                    Ok(FrameWrite::Write {
                        part_offset,
                        object_offset,
                    }) => FrameDisposition::Write {
                        part_offset,
                        object_offset,
                    },
                    Ok(FrameWrite::IgnoreEmpty) => FrameDisposition::IgnoreEmpty,
                    Err(err) => {
                        state.phase = RangedPhase::AbortedFrame(err);
                        FrameDisposition::AbortBody
                    }
                }
            }
        }
    }

    /// Finalize a ranged body abort triggered by [`Self::on_frame`] returning
    /// [`FrameDisposition::AbortBody`], evaluating retry backoff using
    /// `now_mono` after the driver has dropped the response body.
    pub(in crate::chunk_download) fn on_frame_aborted(&mut self, now_mono: MonoTime) {
        let StreamMode::Ranged(state) = &mut self.mode else {
            return;
        };
        let err = match std::mem::replace(&mut state.phase, RangedPhase::Done) {
            RangedPhase::AbortedFrame(err) => err,
            other => {
                state.phase = other;
                return;
            }
        };
        self.handle_ranged_body_failure(err, now_mono);
    }

    /// Report a body transport/stream error while reading frames.
    pub(in crate::chunk_download) fn on_body_error(
        &mut self,
        err: AioductError,
        now_mono: MonoTime,
    ) {
        match &mut self.mode {
            StreamMode::SingleBody { tracker, done } => {
                if *done {
                    return;
                }
                let mapped = tracker.map_stream_error(err);
                *done = true;
                self.actions
                    .push_back(PartAction::Finish(PartFinish::BodyError(mapped)));
            }
            StreamMode::Ranged(state) => {
                let RangedPhase::Streaming(active) = &state.phase else {
                    return;
                };
                let mapped = active.tracker().map_stream_error(err);
                self.handle_ranged_body_failure(mapped, now_mono);
            }
        }
    }

    /// Report a destination writer/sink error; aborts immediately without retry.
    pub(in crate::chunk_download) fn on_sink_error(&mut self, err: AioductError) {
        match &mut self.mode {
            StreamMode::SingleBody { done, .. } => {
                if *done {
                    return;
                }
                *done = true;
                self.actions
                    .push_back(PartAction::Finish(PartFinish::Error(err)));
            }
            StreamMode::Ranged(state) => {
                if !matches!(state.phase, RangedPhase::Streaming(_)) {
                    return;
                }
                state.phase = RangedPhase::Done;
                self.actions
                    .push_back(PartAction::Finish(PartFinish::Error(err)));
            }
        }
    }

    /// Report end-of-stream (`None`) for the active response body.
    pub(in crate::chunk_download) fn on_body_eof(&mut self, now_mono: MonoTime) {
        match &mut self.mode {
            StreamMode::SingleBody { tracker, done } => {
                if *done {
                    return;
                }
                *done = true;
                match tracker.on_eof() {
                    Ok(written) => self.actions.push_back(PartAction::Finish(
                        PartFinish::SingleBodyCompleted { written },
                    )),
                    Err(err) => self
                        .actions
                        .push_back(PartAction::Finish(PartFinish::BodyError(err))),
                }
            }
            StreamMode::Ranged(state) => {
                let active = match std::mem::replace(&mut state.phase, RangedPhase::Done) {
                    RangedPhase::Streaming(active) => active,
                    other => {
                        state.phase = other;
                        return;
                    }
                };
                if let Err(err) = active.tracker().on_eof() {
                    self.handle_ranged_body_failure(err, now_mono);
                    return;
                }

                let next_cursor = match active {
                    ActiveSubrange::InitialPart0 { sub_len, .. } => {
                        state.written = sub_len;
                        state.cursor.checked_add(sub_len)
                    }
                    ActiveSubrange::Fetched206 {
                        sub_len, sub_last, ..
                    } => {
                        state.written = state.written.saturating_add(sub_len);
                        //= references/rfc/rfc9110.txt#section-14.2
                        //# The above does not imply that a server will send all requested
                        //# ranges.  In some cases, it may only be possible (or efficient) to
                        //# send a portion of the requested ranges first, while expecting the
                        //# client to re-request the remaining portions later if they are still
                        //# desired (see Section 15.3.7).
                        sub_last.checked_add(1)
                    }
                };

                if let Some(next) = next_cursor
                    && next <= state.spec.range.end()
                {
                    state.cursor = next;
                    self.issue_next_ranged_get();
                } else {
                    debug_assert_eq!(state.written, state.spec.range.len());
                    // A probe byte or a short prefix must not replenish the
                    // budget before this logical part has completed.
                    if state.has_retry_budget() {
                        self.actions
                            .push_back(PartAction::RetryBudget(RetryBudgetEffect::Deposit));
                    }
                    let encodings = state.take_final_encodings();
                    self.actions
                        .push_back(PartAction::Finish(PartFinish::Completed { encodings }));
                }
            }
        }
    }

    /// Report the synchronous result of [`PartAction::RetryBudget(RetryBudgetEffect::Withdraw)`].
    pub(in crate::chunk_download) fn on_retry_budget_withdrawn(
        &mut self,
        granted: bool,
        now_mono: MonoTime,
    ) {
        let StreamMode::Ranged(state) = &mut self.mode else {
            return;
        };
        let (error, delay) = match std::mem::replace(&mut state.phase, RangedPhase::Done) {
            RangedPhase::AwaitingBudget { error, delay } => (error, delay),
            other => {
                state.phase = other;
                return;
            }
        };
        if !granted {
            self.actions
                .push_back(PartAction::Finish(PartFinish::Error(error)));
            return;
        }
        state.budget_reserved = true;
        let timer_id = state.alloc_timer_id();
        let deadline = now_mono.saturating_add(delay);
        state.phase = RangedPhase::WaitingBackoff { timer_id, deadline };
        self.actions.push_back(PartAction::ScheduleTimer {
            id: timer_id,
            deadline,
        });
    }

    /// Report that a previously scheduled backoff timer fired at `now_mono`.
    pub(in crate::chunk_download) fn on_timer_fired(&mut self, id: TimerId, now_mono: MonoTime) {
        let StreamMode::Ranged(state) = &mut self.mode else {
            return;
        };
        let RangedPhase::WaitingBackoff { timer_id, deadline } = state.phase else {
            return;
        };
        if id != timer_id || now_mono < deadline {
            return;
        }
        // Reservation is consumed once backoff finishes and the next attempt starts.
        state.budget_reserved = false;
        state.attempt = state.attempt.saturating_add(1);
        state.phase = RangedPhase::Done;
        self.issue_next_ranged_get();
    }

    /// Cancel this machine (e.g., on worker abort or future drop), deterministically
    /// refunding any unconsumed retry-budget reservation and purging stale queued actions.
    pub(in crate::chunk_download) fn cancel(&mut self) {
        self.actions
            .retain(|action| matches!(action, PartAction::RetryBudget(RetryBudgetEffect::Refund)));
        match &mut self.mode {
            StreamMode::SingleBody { done, .. } => {
                *done = true;
            }
            StreamMode::Ranged(state) => {
                if state.budget_reserved {
                    state.budget_reserved = false;
                    self.actions
                        .push_back(PartAction::RetryBudget(RetryBudgetEffect::Refund));
                }
                state.phase = RangedPhase::Done;
            }
        }
    }

    fn handle_ranged_body_failure(&mut self, err: AioductError, now_mono: MonoTime) {
        let StreamMode::Ranged(state) = &mut self.mode else {
            return;
        };
        let Some(plan) = evaluate_body_retry(state.effective_retry(), &err, state.attempt) else {
            state.phase = RangedPhase::Done;
            self.actions
                .push_back(PartAction::Finish(PartFinish::Error(err)));
            return;
        };
        if plan.needs_budget {
            state.phase = RangedPhase::AwaitingBudget {
                error: err,
                delay: plan.delay,
            };
            self.actions
                .push_back(PartAction::RetryBudget(RetryBudgetEffect::Withdraw));
        } else {
            let timer_id = state.alloc_timer_id();
            let deadline = now_mono.saturating_add(plan.delay);
            state.phase = RangedPhase::WaitingBackoff { timer_id, deadline };
            self.actions.push_back(PartAction::ScheduleTimer {
                id: timer_id,
                deadline,
            });
        }
    }

    fn issue_next_ranged_get(&mut self) {
        let StreamMode::Ranged(state) = &mut self.mode else {
            return;
        };
        let sub_range = match ExpectedChunkRange::new(
            state.cursor,
            state.spec.range.end(),
            state.spec.range.total(),
        ) {
            Ok(r) => r,
            Err(err) => {
                state.phase = RangedPhase::Done;
                self.actions
                    .push_back(PartAction::Finish(PartFinish::Error(err)));
                return;
            }
        };
        let range_header = match sub_range.range_header_value() {
            Ok(hv) => hv,
            Err(err) => {
                state.phase = RangedPhase::Done;
                self.actions
                    .push_back(PartAction::Finish(PartFinish::Error(err)));
                return;
            }
        };
        let opts = GetOptions {
            range: Some(range_header),
            if_range: state.spec.shared.validator.if_range_header(),
            no_decompression: state.spec.shared.no_decompression,
            max_bytes: state.spec.shared.max_bytes,
        };
        let initial_attempt = state.attempt;
        state.phase = RangedPhase::AwaitingResponse { sub_range };
        self.actions.push_back(PartAction::SendGet {
            opts,
            initial_attempt,
        });
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG};

    use crate::retry::RetryBudget;

    use super::super::plan::DecodeCapabilities;
    use super::*;

    const WALL: UnixTime = UnixTime::from_secs(1_796_947_200);
    const T0: MonoTime = MonoTime::ZERO;

    fn uri(s: &str) -> Uri {
        s.parse().unwrap()
    }

    fn base_shared() -> RangedPhaseConfig {
        RangedPhaseConfig {
            url: "http://example.com/file".to_owned(),
            probe_url: uri("http://example.com/file"),
            validator: SelectedValidator::StrongEtag(HeaderValue::from_static("\"v1\"")),
            probe_encodings: None,
            omitted_encoding: OmittedEncodingPolicy::RequireExplicit,
            encoded_part: EncodedPartPolicy::StreamRaw,
            no_decompression: false,
            max_bytes: None,
            retry_override: None,
            policy: PolicySnapshot::default(),
        }
    }

    fn base_spec(range: ExpectedChunkRange) -> RangedPartSpec {
        RangedPartSpec {
            shared: Arc::new(base_shared()),
            range,
            initial_part0: None,
        }
    }

    fn spec_with(
        range: ExpectedChunkRange,
        mutate: impl FnOnce(&mut RangedPhaseConfig),
    ) -> RangedPartSpec {
        let mut shared = base_shared();
        mutate(&mut shared);
        RangedPartSpec {
            shared: Arc::new(shared),
            range,
            initial_part0: None,
        }
    }

    fn headers_206(
        range: &str,
        cl: Option<&str>,
        etag: Option<&str>,
        ce: Option<&str>,
    ) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_RANGE, range.parse().unwrap());
        if let Some(cl) = cl {
            h.insert(CONTENT_LENGTH, cl.parse().unwrap());
        }
        if let Some(etag) = etag {
            h.insert(ETAG, etag.parse().unwrap());
        }
        if let Some(ce) = ce {
            h.insert(CONTENT_ENCODING, ce.parse().unwrap());
        }
        h
    }

    #[test]
    fn part_stream_machine_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<PartStreamMachine>();
        assert_send::<RangedPartSpec>();
        assert_send::<PartAction>();
    }

    #[test]
    fn ranged_short_prefix_continuation_and_budget_deposit() {
        let spec = spec_with(ExpectedChunkRange::new(0, 7, 16).unwrap(), |s| {
            s.retry_override = Some(RetryConfig::default().budget(RetryBudget::new(4, 1)));
        });
        let mut m = PartStreamMachine::ranged(spec);

        let Some(PartAction::SendGet {
            opts,
            initial_attempt,
        }) = m.poll_action()
        else {
            panic!("expected initial SendGet");
        };
        assert_eq!(opts.range.as_ref().unwrap(), "bytes=0-7");
        assert_eq!(opts.if_range.as_ref().unwrap(), "\"v1\"");
        assert_eq!(initial_attempt, 0);

        // First response is a short 3-byte prefix (0..=2).
        let h1 = headers_206("bytes 0-2/16", Some("3"), Some("\"v1\""), None);
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h1,
            uri("http://example.com/file"),
            0,
            WALL,
        );
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::ResetSubrange { part_written: 0 })
        ));
        assert!(matches!(m.poll_action(), Some(PartAction::ReadBody)));

        assert_eq!(m.on_frame(0), FrameDisposition::IgnoreEmpty);
        assert_eq!(
            m.on_frame(2),
            FrameDisposition::Write {
                part_offset: 0,
                object_offset: 0
            }
        );
        assert_eq!(
            m.on_frame(1),
            FrameDisposition::Write {
                part_offset: 2,
                object_offset: 2
            }
        );
        m.on_body_eof(T0);

        // Must NOT deposit budget after a short prefix; must continue at bytes=3-7.
        let Some(PartAction::SendGet {
            opts,
            initial_attempt,
        }) = m.poll_action()
        else {
            panic!("expected continuation SendGet");
        };
        assert_eq!(opts.range.as_ref().unwrap(), "bytes=3-7");
        assert_eq!(initial_attempt, 0);

        let h2 = headers_206("bytes 3-7/16", Some("5"), Some("\"v1\""), None);
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h2,
            uri("http://example.com/file"),
            0,
            WALL,
        );
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::ResetSubrange { part_written: 3 })
        ));
        assert!(matches!(m.poll_action(), Some(PartAction::ReadBody)));
        assert_eq!(
            m.on_frame(5),
            FrameDisposition::Write {
                part_offset: 3,
                object_offset: 3
            }
        );
        m.on_body_eof(T0);

        assert!(matches!(
            m.poll_action(),
            Some(PartAction::RetryBudget(RetryBudgetEffect::Deposit))
        ));
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::Finish(PartFinish::Completed { encodings })) if encodings.is_empty()
        ));
        assert!(m.poll_action().is_none());
    }

    #[test]
    fn ranged_initial_part0_full_and_partial_continuation() {
        let mut spec = spec_with(ExpectedChunkRange::new(0, 3, 8).unwrap(), |s| {
            s.probe_encodings = Some(vec!["gzip".to_owned()]);
            s.omitted_encoding = OmittedEncodingPolicy::InheritProbe;
        });
        spec.initial_part0 = Some(InitialPart0Meta {
            sub_len: 1,
            attempt: 1,
        });
        let mut m = PartStreamMachine::ranged(spec);

        assert!(matches!(
            m.poll_action(),
            Some(PartAction::ResetSubrange { part_written: 0 })
        ));
        assert!(matches!(m.poll_action(), Some(PartAction::ReadInitialBody)));
        assert_eq!(
            m.on_frame(1),
            FrameDisposition::Write {
                part_offset: 0,
                object_offset: 0
            }
        );
        m.on_body_eof(T0);

        let Some(PartAction::SendGet {
            opts,
            initial_attempt,
        }) = m.poll_action()
        else {
            panic!("expected continuation SendGet after 1-byte part0");
        };
        assert_eq!(opts.range.as_ref().unwrap(), "bytes=1-3");
        assert_eq!(initial_attempt, 1);

        // Omit Content-Encoding on 206; InheritProbe keeps ["gzip"].
        let h = headers_206("bytes 1-3/8", Some("3"), Some("\"v1\""), None);
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h,
            uri("http://example.com/file"),
            1,
            WALL,
        );
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::ResetSubrange { part_written: 1 })
        ));
        assert!(matches!(m.poll_action(), Some(PartAction::ReadBody)));
        assert_eq!(
            m.on_frame(3),
            FrameDisposition::Write {
                part_offset: 1,
                object_offset: 1
            }
        );
        m.on_body_eof(T0);

        assert!(matches!(
            m.poll_action(),
            Some(PartAction::Finish(PartFinish::Completed { encodings })) if encodings == vec!["gzip"]
        ));
    }

    #[test]
    fn ranged_200_and_203_trigger_full_replacement_without_dropping_body() {
        for status in [StatusCode::OK, StatusCode::NON_AUTHORITATIVE_INFORMATION] {
            let spec = base_spec(ExpectedChunkRange::new(4, 7, 8).unwrap());
            let mut m = PartStreamMachine::ranged(spec);
            assert!(matches!(m.poll_action(), Some(PartAction::SendGet { .. })));

            m.on_response_headers(
                status,
                &HeaderMap::new(),
                uri("http://example.com/file"),
                2,
                WALL,
            );
            assert!(matches!(
                m.poll_action(),
                Some(PartAction::Finish(PartFinish::FullReplacement {
                    attempt: 2
                }))
            ));
            assert!(m.poll_action().is_none());
        }
    }

    #[test]
    fn ranged_rejects_redirect_uri_validator_mismatch_and_triggers_fallback_compressed() {
        // 1. Different final resource URI rejected even with matching ETag.
        let mut m = PartStreamMachine::ranged(base_spec(ExpectedChunkRange::new(0, 3, 8).unwrap()));
        let _ = m.poll_action();
        let h = headers_206("bytes 0-3/8", Some("4"), Some("\"v1\""), None);
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h,
            uri("http://example.com/other"),
            0,
            WALL,
        );
        assert!(matches!(m.poll_action(), Some(PartAction::DropBody)));
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::Finish(PartFinish::Error(err))) if err.is_redirect()
        ));

        // 2. Validator mismatch drops body and fails immediately.
        let mut m = PartStreamMachine::ranged(base_spec(ExpectedChunkRange::new(0, 3, 8).unwrap()));
        let _ = m.poll_action();
        let h_bad = headers_206("bytes 0-3/8", Some("4"), Some("\"v2\""), None);
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h_bad,
            uri("http://example.com/file"),
            0,
            WALL,
        );
        assert!(matches!(m.poll_action(), Some(PartAction::DropBody)));
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::Finish(PartFinish::Error(err))) if err.is_validator_mismatch()
        ));

        // 3. FallbackDecodedGet with decodable gzip drops body and emits FallbackCompressed.
        let spec = spec_with(ExpectedChunkRange::new(0, 3, 8).unwrap(), |s| {
            s.encoded_part = EncodedPartPolicy::FallbackDecodedGet;
            s.policy.decode = DecodeCapabilities {
                gzip: true,
                ..DecodeCapabilities::default()
            };
        });
        let mut m = PartStreamMachine::ranged(spec);
        let _ = m.poll_action();
        let h_gz = headers_206("bytes 0-3/8", Some("4"), Some("\"v1\""), Some("gzip"));
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h_gz,
            uri("http://example.com/file"),
            0,
            WALL,
        );
        assert!(matches!(m.poll_action(), Some(PartAction::DropBody)));
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::Finish(PartFinish::FallbackCompressed { encodings }))
                if encodings == vec!["gzip"]
        ));
    }

    #[test]
    fn ranged_body_retry_backoff_budget_and_cancel_refund() {
        let spec = spec_with(ExpectedChunkRange::new(0, 7, 16).unwrap(), |s| {
            s.retry_override = Some(
                RetryConfig::default()
                    .max_retries(2)
                    .initial_backoff(Duration::from_millis(100))
                    .budget(RetryBudget::new(2, 1)),
            );
        });
        let mut m = PartStreamMachine::ranged(spec);
        assert!(matches!(m.poll_action(), Some(PartAction::SendGet { .. })));

        // First subrange receives 206 for 0..=7, writes 3 bytes, then fails mid-body.
        let h = headers_206("bytes 0-7/16", Some("8"), Some("\"v1\""), None);
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h,
            uri("http://example.com/file"),
            0,
            WALL,
        );
        let _ = m.poll_action(); // ResetSubrange(0)
        let _ = m.poll_action(); // ReadBody
        assert_eq!(
            m.on_frame(3),
            FrameDisposition::Write {
                part_offset: 0,
                object_offset: 0
            }
        );
        // Truncated EOF -> BodyLengthMismatch -> Retryable? Check: BodyLengthMismatch is not
        // default-retryable, whereas IO/Timeout IS retryable. Trigger retryable IO error!
        m.on_body_error(
            AioductError::from(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "reset",
            )),
            T0,
        );
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::RetryBudget(RetryBudgetEffect::Withdraw))
        ));
        m.on_retry_budget_withdrawn(true, T0);
        assert!(m.has_active_budget_reservation());
        let Some(PartAction::ScheduleTimer { id, deadline }) = m.poll_action() else {
            panic!("expected ScheduleTimer");
        };
        assert_eq!(deadline, T0.plus(Duration::from_millis(100)));
        assert_eq!(m.next_timeout(), Some(deadline));

        // Early timer wake is ignored.
        m.on_timer_fired(id, T0.plus(Duration::from_millis(50)));
        assert!(m.poll_action().is_none());
        assert!(m.has_active_budget_reservation());

        // Firing at deadline consumes reservation, increments attempt to 1, and retries 0..=7.
        m.on_timer_fired(id, deadline);
        assert!(!m.has_active_budget_reservation());
        assert_eq!(m.next_timeout(), None);
        let Some(PartAction::SendGet {
            opts,
            initial_attempt,
        }) = m.poll_action()
        else {
            panic!("expected retry SendGet");
        };
        assert_eq!(opts.range.as_ref().unwrap(), "bytes=0-7");
        assert_eq!(initial_attempt, 1);

        // Second attempt fails again and is cancelled mid-backoff -> MUST emit Refund once!
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h,
            uri("http://example.com/file"),
            1,
            WALL,
        );
        let _ = m.poll_action();
        let _ = m.poll_action();
        m.on_body_error(AioductError::Timeout, T0.plus(Duration::from_millis(120)));
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::RetryBudget(RetryBudgetEffect::Withdraw))
        ));
        m.on_retry_budget_withdrawn(true, T0.plus(Duration::from_millis(120)));
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::ScheduleTimer { .. })
        ));
        assert!(m.has_active_budget_reservation());

        m.cancel();
        assert!(!m.has_active_budget_reservation());
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::RetryBudget(RetryBudgetEffect::Refund))
        ));
        assert!(m.poll_action().is_none());

        // Idempotent second cancel does not double-refund.
        m.cancel();
        assert!(m.poll_action().is_none());
    }

    #[test]
    fn ranged_budget_denied_and_sink_error_abort_immediately() {
        let spec = spec_with(ExpectedChunkRange::new(0, 3, 4).unwrap(), |s| {
            s.retry_override = Some(
                RetryConfig::default()
                    .max_retries(2)
                    .budget(RetryBudget::new(0, 0)),
            );
        });
        let mut m = PartStreamMachine::ranged(spec.clone());
        let _ = m.poll_action();
        let h = headers_206("bytes 0-3/4", Some("4"), Some("\"v1\""), None);
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h,
            uri("http://example.com/file"),
            0,
            WALL,
        );
        let _ = m.poll_action();
        let _ = m.poll_action();
        m.on_body_error(AioductError::Timeout, T0);
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::RetryBudget(RetryBudgetEffect::Withdraw))
        ));
        m.on_retry_budget_withdrawn(false, T0);
        assert!(!m.has_active_budget_reservation());
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::Finish(PartFinish::Error(err))) if err.is_timeout()
        ));

        // Sink error never consults retry.
        let mut m2 = PartStreamMachine::ranged(spec);
        let _ = m2.poll_action();
        m2.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h,
            uri("http://example.com/file"),
            0,
            WALL,
        );
        let _ = m2.poll_action();
        let _ = m2.poll_action();
        m2.on_sink_error(AioductError::ChunkDownload(ChunkDownloadError::Sink(
            "disk full".into(),
        )));
        assert!(matches!(
            m2.poll_action(),
            Some(PartAction::Finish(PartFinish::Error(
                AioductError::ChunkDownload(ChunkDownloadError::Sink(_))
            )))
        ));
    }

    #[test]
    fn full_body_and_exact_body_frame_accounting() {
        // Full body enforces max_bytes and maps DecodedSizeExceeded.
        let mut full = PartStreamMachine::full_body(
            Some(5),
            Some(10),
            "http://example.com/full".to_owned(),
            uri("http://example.com/full"),
        );
        assert_eq!(full.on_frame(0), FrameDisposition::IgnoreEmpty);
        assert_eq!(
            full.on_frame(3),
            FrameDisposition::Write {
                part_offset: 0,
                object_offset: 0
            }
        );
        assert_eq!(full.on_frame(3), FrameDisposition::AbortBody);
        assert!(matches!(
            full.poll_action(),
            Some(PartAction::Finish(PartFinish::BodyError(err))) if err.is_download_too_large()
        ));

        let mut full2 = PartStreamMachine::full_body(
            Some(100),
            Some(200),
            "http://example.com/full".to_owned(),
            uri("http://example.com/full"),
        );
        full2.on_body_error(AioductError::DecodedSizeExceeded { limit_bytes: 100 }, T0);
        assert!(matches!(
            full2.poll_action(),
            Some(PartAction::Finish(PartFinish::BodyError(err))) if err.is_download_too_large()
        ));

        // Exact body rejects truncated EOF and oversized frames.
        let mut exact = PartStreamMachine::exact_body(4, uri("http://example.com/part"));
        assert_eq!(
            exact.on_frame(2),
            FrameDisposition::Write {
                part_offset: 0,
                object_offset: 0
            }
        );
        exact.on_body_eof(T0);
        assert!(matches!(
            exact.poll_action(),
            Some(PartAction::Finish(PartFinish::BodyError(err)))
                if matches!(
                    err.chunk_download(),
                    Some(ChunkDownloadError::BodyLengthMismatch {
                        expected: 4,
                        actual: Some(2),
                    })
                )
        ));

        let mut exact_over = PartStreamMachine::exact_body(4, uri("http://example.com/part"));
        assert_eq!(exact_over.on_frame(5), FrameDisposition::AbortBody);
        assert!(matches!(
            exact_over.poll_action(),
            Some(PartAction::Finish(PartFinish::BodyError(err)))
                if matches!(
                    err.chunk_download(),
                    Some(ChunkDownloadError::BodyLengthMismatch {
                        expected: 4,
                        actual: None,
                    })
                )
        ));
    }

    #[test]
    fn ranged_out_of_phase_events_preserve_backoff_and_budget_reservation() {
        let spec = spec_with(ExpectedChunkRange::new(0, 3, 4).unwrap(), |s| {
            s.retry_override = Some(
                RetryConfig::default()
                    .max_retries(2)
                    .initial_backoff(Duration::from_millis(50))
                    .budget(RetryBudget::new(2, 1)),
            );
        });
        let mut m = PartStreamMachine::ranged(spec);
        let _ = m.poll_action(); // SendGet
        let h = headers_206("bytes 0-3/4", Some("4"), Some("\"v1\""), None);
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h,
            uri("http://example.com/file"),
            0,
            WALL,
        );
        let _ = m.poll_action(); // ResetSubrange
        let _ = m.poll_action(); // ReadBody

        m.on_body_error(AioductError::Timeout, T0);
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::RetryBudget(RetryBudgetEffect::Withdraw))
        ));

        // Out-of-phase events during AwaitingBudget must NOT clobber phase.
        m.on_body_eof(T0);
        m.on_frame_aborted(T0);
        m.on_sink_error(AioductError::ChunkDownload(ChunkDownloadError::Sink(
            "late sink err".into(),
        )));
        assert!(m.poll_action().is_none());

        m.on_retry_budget_withdrawn(true, T0);
        assert!(m.has_active_budget_reservation());
        let Some(PartAction::ScheduleTimer { id, deadline }) = m.poll_action() else {
            panic!("expected ScheduleTimer");
        };

        // Out-of-phase events during WaitingBackoff must NOT clobber phase or leak budget_reserved.
        m.on_body_eof(T0);
        m.on_retry_budget_withdrawn(false, T0);
        m.on_frame_aborted(T0);
        m.on_sink_error(AioductError::ChunkDownload(ChunkDownloadError::Sink(
            "stale sink err".into(),
        )));
        assert!(m.poll_action().is_none());
        assert!(m.has_active_budget_reservation());
        assert_eq!(m.next_timeout(), Some(deadline));

        // Timer still fires cleanly, consumes reservation, and retries.
        m.on_timer_fired(id, deadline);
        assert!(!m.has_active_budget_reservation());
        assert!(matches!(m.poll_action(), Some(PartAction::SendGet { .. })));
    }

    #[test]
    fn ranged_oversized_frame_abort_defers_clock_to_on_frame_aborted_and_cancel_purges_actions() {
        let spec = spec_with(ExpectedChunkRange::new(0, 3, 4).unwrap(), |s| {
            s.retry_override = Some(
                RetryConfig::default()
                    .max_retries(1)
                    .initial_backoff(Duration::from_millis(25))
                    .budget(RetryBudget::new(2, 1)),
            );
        });
        let mut m = PartStreamMachine::ranged(spec.clone());
        let _ = m.poll_action(); // SendGet
        let h = headers_206("bytes 0-3/4", Some("4"), Some("\"v1\""), None);
        m.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h,
            uri("http://example.com/file"),
            0,
            WALL,
        );
        let _ = m.poll_action(); // ResetSubrange
        let _ = m.poll_action(); // ReadBody

        // Oversized frame returns AbortBody without emitting Finish/ScheduleTimer yet.
        assert_eq!(m.on_frame(5), FrameDisposition::AbortBody);
        assert!(m.poll_action().is_none());

        // Finalizing via on_frame_aborted emits BodyLengthMismatch (non-retryable by default).
        m.on_frame_aborted(T0.plus(Duration::from_millis(10)));
        assert!(matches!(
            m.poll_action(),
            Some(PartAction::Finish(PartFinish::Error(err)))
                if matches!(
                    err.chunk_download(),
                    Some(ChunkDownloadError::BodyLengthMismatch {
                        expected: 4,
                        actual: None,
                    })
                )
        ));
        assert!(m.poll_action().is_none());

        // Cancel purges unpolled SendGet / ScheduleTimer while retaining Refund idempotently.
        let mut m2 = PartStreamMachine::ranged(spec);
        // SendGet is queued and unpolled -> cancel must purge it completely.
        m2.cancel();
        assert!(m2.poll_action().is_none());

        let spec3 = spec_with(ExpectedChunkRange::new(0, 3, 4).unwrap(), |s| {
            s.retry_override = Some(
                RetryConfig::default()
                    .max_retries(2)
                    .initial_backoff(Duration::from_millis(25))
                    .budget(RetryBudget::new(2, 1)),
            );
        });
        let mut m3 = PartStreamMachine::ranged(spec3);
        let _ = m3.poll_action(); // SendGet
        m3.on_response_headers(
            StatusCode::PARTIAL_CONTENT,
            &h,
            uri("http://example.com/file"),
            0,
            WALL,
        );
        let _ = m3.poll_action(); // ResetSubrange
        let _ = m3.poll_action(); // ReadBody
        m3.on_body_error(AioductError::Timeout, T0);
        let _ = m3.poll_action(); // Withdraw
        m3.on_retry_budget_withdrawn(true, T0);
        // ScheduleTimer is queued and unpolled! Cancel must purge ScheduleTimer and queue ONE Refund.
        m3.cancel();
        // Calling cancel a second time BEFORE polling Refund must retain the existing Refund!
        m3.cancel();
        assert!(matches!(
            m3.poll_action(),
            Some(PartAction::RetryBudget(RetryBudgetEffect::Refund))
        ));
        assert!(m3.poll_action().is_none());
    }
}
