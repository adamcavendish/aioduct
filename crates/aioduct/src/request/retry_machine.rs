use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use http::{Method, StatusCode};

use crate::body::RequestBody;
use crate::client::{
    AttemptTimeouts, BodyReplayability, FinalizedRequestState, PendingResponse, ReplayReason,
    RequestReplayPolicy,
};
use crate::core::time::UnixTime;
use crate::error::AioductError;
use crate::mode::ExecutionMode;
use crate::pool::{ProtocolHint, RejectedAlias};
use crate::retry::{
    RetryConfig, RetryDecision, is_idempotent, is_retryable_error, is_retryable_status,
    parse_retry_after_at,
};

/// Request settings after applying client defaults and per-request overrides.
#[derive(Clone, Copy, Debug)]
pub(super) struct EffectiveRequestOptions {
    pub(super) timeout: Option<Duration>,
    pub(super) connect_timeout: Option<Duration>,
    pub(super) write_timeout: Option<Duration>,
    pub(super) read_timeout: Option<Duration>,
    pub(super) protocol_hint: ProtocolHint,
    pub(super) automatic_content_digest: bool,
}

/// Backoff instruction produced by [`RetryMachine::next_backoff`] before an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RetryBackoff {
    /// Initial attempt; dispatch immediately with no backoff sleep.
    None,
    /// Sleep for `delay`, complete the backoff observation, and dispatch.
    Sleep(Duration),
    /// A coalesced 421 recovery's inherited deadline expires before `delay`.
    /// Observe backoff with `delay`, sleep until `end` (falling back to
    /// `remaining`), and fail with [`AioductError::Timeout`].
    DeadlineExceeded {
        delay: Duration,
        remaining: Duration,
        end: Option<Instant>,
    },
}

/// Opaque single-use per-attempt token returned by [`RetryMachine::begin_attempt`]
/// and linearly consumed by [`RetryMachine::on_attempt_result`].
#[derive(Debug)]
pub(super) struct ActiveAttempt {
    timeouts: AttemptTimeouts,
    recovering: bool,
}

impl ActiveAttempt {
    pub(super) fn timeouts(&self) -> AttemptTimeouts {
        self.timeouts
    }
}

/// Prepared inputs for one wire attempt produced by [`RetryMachine::begin_attempt`].
pub(super) struct RetryAttempt<M: ExecutionMode> {
    pub(super) body: Option<RequestBody<M>>,
    pub(super) attempt_timeout: Option<Duration>,
    pub(super) active: ActiveAttempt,
}

/// Decision produced by [`RetryMachine::on_attempt_result`] after one attempt completes.
pub(super) enum RetryStepOutcome<M: ExecutionMode> {
    /// Deliver the final selected response to the caller.
    ReturnResponse(PendingResponse<M>),
    /// Schedule another attempt after receiving a retryable response.
    RetryResponse {
        response: PendingResponse<M>,
        coalesced_421: bool,
    },
    /// Schedule another attempt after receiving a retryable error.
    RetryError(AioductError),
    /// Deliver the final unrecoverable error to the caller.
    ReturnError(AioductError),
}

/// Synchronous Sans-IO state machine driving configured retries, retry-budget
/// accounting, `Retry-After` backoff, and coalesced `421 Misdirected Request`
/// recovery across both [`SendMode`](crate::SendMode) and
/// [`LocalMode`](crate::LocalMode).
pub(super) struct RetryMachine<M: ExecutionMode> {
    now: fn() -> Instant,
    wall_now: fn() -> SystemTime,
    config: RetryConfig,
    connect_timeout: Option<Duration>,
    timeout: Option<Duration>,
    body: Option<RequestBody<M>>,
    retry_after_delay: Option<Duration>,
    first_attempt: u32,
    attempt: u32,
    finalized_request: Mutex<FinalizedRequestState>,
    // A coalesced 421 recovery keeps the first attempt's absolute timeout,
    // including backoff. Other configured retries retain their per-attempt timeout.
    recovery_timeouts: Option<AttemptTimeouts>,
}

impl<M: ExecutionMode> RetryMachine<M> {
    #[cfg(test)]
    fn new(
        method: &Method,
        body: Option<RequestBody<M>>,
        config: RetryConfig,
        connect_timeout: Option<Duration>,
        timeout: Option<Duration>,
        first_attempt: u32,
    ) -> Self {
        Self::with_clocks(
            Instant::now,
            SystemTime::now,
            method,
            body,
            config,
            connect_timeout,
            timeout,
            first_attempt,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn with_clocks(
        now: fn() -> Instant,
        wall_now: fn() -> SystemTime,
        method: &Method,
        body: Option<RequestBody<M>>,
        config: RetryConfig,
        connect_timeout: Option<Duration>,
        timeout: Option<Duration>,
        first_attempt: u32,
    ) -> Self {
        let body_replayability = match body.as_ref() {
            Some(RequestBody::Buffered(_)) => BodyReplayability::Replayable,
            Some(RequestBody::Streaming(_)) => BodyReplayability::OneShot,
            None => BodyReplayability::Empty,
        };
        let finalized_request = Mutex::new(
            FinalizedRequestState::new(
                method.clone(),
                body_replayability,
                config.max_retries,
                config.budget.clone(),
            )
            .with_retry_attempt(first_attempt),
        );
        Self {
            now,
            wall_now,
            config,
            connect_timeout,
            timeout,
            body,
            retry_after_delay: None,
            first_attempt,
            attempt: first_attempt,
            finalized_request,
            recovery_timeouts: None,
        }
    }

    pub(super) fn finalized_request(&self) -> &Mutex<FinalizedRequestState> {
        &self.finalized_request
    }

    pub(super) fn next_backoff(&mut self) -> RetryBackoff {
        if self.attempt <= self.first_attempt {
            return RetryBackoff::None;
        }
        let delay = self
            .retry_after_delay
            .unwrap_or_else(|| self.config.delay_for_attempt(self.attempt - 1));
        if let Some(recovery) = self.recovery_timeouts
            && let Some(remaining) = recovery.request_remaining()
            && delay >= remaining
        {
            return RetryBackoff::DeadlineExceeded {
                delay,
                remaining,
                end: recovery.request_deadline().end,
            };
        }
        self.retry_after_delay = None;
        RetryBackoff::Sleep(delay)
    }

    pub(super) fn begin_attempt(&mut self) -> Result<RetryAttempt<M>, AioductError> {
        let recovering = self.recovery_timeouts.is_some();
        let timeouts = self.recovery_timeouts.unwrap_or_else(|| {
            AttemptTimeouts::with_clock(self.now, self.connect_timeout, self.timeout)
        });
        let attempt_timeout = timeouts.request_remaining();
        if recovering && attempt_timeout == Some(Duration::ZERO) {
            return Err(AioductError::Timeout);
        }
        self.recovery_timeouts = None;
        let body = match &mut self.body {
            Some(RequestBody::Buffered(bytes)) => Some(RequestBody::Buffered(bytes.clone())),
            Some(RequestBody::Streaming(_)) => self.body.take(),
            None => None,
        };
        Ok(RetryAttempt {
            body,
            attempt_timeout,
            active: ActiveAttempt {
                timeouts,
                recovering,
            },
        })
    }

    pub(super) fn on_attempt_result(
        &mut self,
        active: ActiveAttempt,
        result: Result<PendingResponse<M>, AioductError>,
        mut part_attempt: Option<&mut u32>,
    ) -> RetryStepOutcome<M> {
        let ActiveAttempt {
            timeouts,
            recovering,
        } = active;
        // The inherited deadline ends a 421 recovery even when the queue
        // reports it before the outer timer gets polled.
        if recovering
            && result
                .as_ref()
                .is_err_and(|error| timeouts.request_timed_out(error))
        {
            return RetryStepOutcome::ReturnError(AioductError::Timeout);
        }

        let snapshot = {
            let state = self
                .finalized_request
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            AttemptSnapshot {
                wire_method: state.method().clone(),
                replay_policy: RequestReplayPolicy::new(state.method(), state.body()),
                has_replay_snapshot: state.has_replay_snapshot(),
                current_attempt: state.retry_attempt(),
                recovered_421: state.rejected_alias.is_some(),
            }
        };
        self.attempt = snapshot.current_attempt;
        if let Some(spent) = part_attempt.as_deref_mut() {
            *spent = self.attempt;
        }

        let result = result.map(|pending| pending.with_remaining_timeout(timeouts));
        match result {
            Ok(resp) => self.on_response(resp, timeouts, &snapshot, part_attempt.is_none()),
            Err(error) => self.on_error(error, &snapshot),
        }
    }

    fn on_response(
        &mut self,
        resp: PendingResponse<M>,
        timeouts: AttemptTimeouts,
        snapshot: &AttemptSnapshot,
        credit_budget: bool,
    ) -> RetryStepOutcome<M> {
        if snapshot.recovered_421 && resp.status() == StatusCode::MISDIRECTED_REQUEST {
            return RetryStepOutcome::ReturnResponse(resp);
        }
        let rejected = resp.response.extensions().get::<Arc<RejectedAlias>>();
        let coalesced_421 = rejected.is_some();
        //= references/rfc/rfc9110.txt#section-15.5.20
        //# A client that receives a 421 (Misdirected Request) response MAY retry
        //# the request, whether or not the request method is idempotent, over a
        //# different connection, such as a fresh connection specific to the
        //# target resource's origin, or via an alternative service [ALTSVC].
        let default_should_retry = self.config.retry_on_status
            && (coalesced_421
                || (is_retryable_status(resp.status()) && is_idempotent(&snapshot.wire_method)));
        let should_retry =
            match self
                .config
                .classify_status(resp.status(), &snapshot.wire_method, self.attempt)
            {
                RetryDecision::Retry => true,
                RetryDecision::DoNotRetry => false,
                RetryDecision::UseDefault => default_should_retry,
            };
        let can_retry = snapshot.has_replay_snapshot
            && snapshot.replay_policy.permits(ReplayReason::Configured {
                method_authorized: should_retry,
            });
        let next_attempt = if can_retry {
            let mut state = self
                .finalized_request
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let next = state.try_start_configured_retry();
            if let (Some(attempt), Some(alias)) = (next, rejected) {
                state.rejected_alias = Some((attempt, Arc::clone(alias)));
                self.recovery_timeouts = Some(timeouts);
            }
            next
        } else {
            None
        };
        if let Some(next_attempt) = next_attempt {
            let now = UnixTime::from_system_time_saturating((self.wall_now)());
            self.retry_after_delay = parse_retry_after_at(resp.headers(), now);
            self.attempt = next_attempt;
            return RetryStepOutcome::RetryResponse {
                response: resp,
                coalesced_421,
            };
        }
        if self
            .finalized_request
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .retry_budget_denied()
        {
            return RetryStepOutcome::ReturnResponse(resp);
        }
        if credit_budget && let Some(ref budget) = self.config.budget {
            budget.deposit();
        }
        RetryStepOutcome::ReturnResponse(resp)
    }

    fn on_error(&mut self, error: AioductError, snapshot: &AttemptSnapshot) -> RetryStepOutcome<M> {
        let default_should_retry =
            is_retryable_error(&error) && is_idempotent(&snapshot.wire_method);
        let should_retry =
            match self
                .config
                .classify_error(&error, &snapshot.wire_method, self.attempt)
            {
                RetryDecision::Retry => true,
                RetryDecision::DoNotRetry => false,
                RetryDecision::UseDefault => default_should_retry,
            };
        let can_retry = snapshot.has_replay_snapshot
            && snapshot.replay_policy.permits(ReplayReason::Configured {
                method_authorized: should_retry,
            });
        let next_attempt = if can_retry {
            self.finalized_request
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .try_start_configured_retry()
        } else {
            None
        };
        if let Some(next_attempt) = next_attempt {
            self.attempt = next_attempt;
            return RetryStepOutcome::RetryError(error);
        }
        RetryStepOutcome::ReturnError(error)
    }
}

struct AttemptSnapshot {
    wire_method: Method,
    replay_policy: RequestReplayPolicy,
    has_replay_snapshot: bool,
    current_attempt: u32,
    recovered_421: bool,
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::Cell;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use http::header::{HeaderMap, HeaderValue, RETRY_AFTER};
    use http::{Method, StatusCode, Uri, Version};

    use crate::body::{RequestBody, StreamingBody};
    use crate::client::{
        BodyReplayability, FinalizedCacheState, FinalizedRequestSnapshot, PendingResponse,
    };
    use crate::error::AioductError;
    use crate::mode::SendMode;
    use crate::mode::sealed::Sealed;
    use crate::observer::ResponseSource;
    use crate::pool::RejectedAlias;
    use crate::response::{Response, ResponseBody};
    use crate::retry::{RetryBudget, RetryConfig, RetryDecision, is_idempotent};

    use super::{RetryBackoff, RetryMachine, RetryStepOutcome};

    thread_local! {
        static FUZZ_CLOCK: Cell<Option<Instant>> = const { Cell::new(None) };
        static FUZZ_WALL_CLOCK: Cell<std::time::SystemTime> = const {
            Cell::new(std::time::SystemTime::UNIX_EPOCH)
        };
    }

    fn fuzz_now() -> Instant {
        FUZZ_CLOCK.with(|cell| {
            let current = cell.get().unwrap_or_else(Instant::now);
            cell.set(Some(current));
            current
        })
    }

    fn fuzz_wall_now() -> std::time::SystemTime {
        FUZZ_WALL_CLOCK.with(Cell::get)
    }

    fn reset_clock() {
        FUZZ_CLOCK.with(|cell| cell.set(Some(Instant::now())));
        FUZZ_WALL_CLOCK.with(|cell| {
            cell.set(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        });
    }

    fn advance_clock(delta: Duration) {
        FUZZ_CLOCK.with(|cell| {
            let base = cell.get().unwrap_or_else(Instant::now);
            if let Some(next) = base.checked_add(delta) {
                cell.set(Some(next));
            }
        });
        FUZZ_WALL_CLOCK.with(|cell| {
            if let Some(next) = cell.get().checked_add(delta) {
                cell.set(next);
            }
        });
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FuzzBodyKind {
        Empty,
        Buffered,
        StreamingOneShot,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FuzzClassifierMode {
        UseDefault,
        AlwaysRetry,
        NeverRetry,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FuzzErrorKind {
        Timeout,
        ConnectTimeout,
        ReadTimeout,
        WriteTimeout,
        IoConnectionReset,
        Tls,
        InvalidUrl,
        InvalidHeader,
        Unsupported,
    }

    impl FuzzErrorKind {
        fn into_error(self) -> AioductError {
            match self {
                Self::Timeout => AioductError::Timeout,
                Self::ConnectTimeout => AioductError::ConnectTimeout,
                Self::ReadTimeout => AioductError::ReadTimeout,
                Self::WriteTimeout => AioductError::WriteTimeout,
                Self::IoConnectionReset => AioductError::Io(crate::error::IoError::new(
                    std::io::ErrorKind::ConnectionReset,
                    "fuzz connection reset",
                )),
                Self::Tls => AioductError::Tls(crate::tls::TlsError::Handshake {
                    message: "fuzz tls".to_owned(),
                }),
                Self::InvalidUrl => AioductError::InvalidUrl("fuzz url".into()),
                Self::InvalidHeader => AioductError::InvalidHeader("fuzz header".into()),
                Self::Unsupported => AioductError::Unsupported("fuzz unsupported".into()),
            }
        }
    }

    #[derive(Clone, Debug)]
    pub enum FuzzStepOutcome {
        Response {
            status: StatusCode,
            retry_after: Option<String>,
            coalesced_421: bool,
        },
        Error(FuzzErrorKind),
    }

    #[derive(Clone, Debug)]
    pub struct FuzzRetryStep {
        pub advance_ms: u64,
        pub record_snapshot: bool,
        pub outcome: FuzzStepOutcome,
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_retry_machine_sequence(
        method: Method,
        body_kind: FuzzBodyKind,
        max_retries: u32,
        initial_backoff_ms: u64,
        max_backoff_ms: u64,
        backoff_multiplier: f64,
        retry_on_status: bool,
        use_budget: bool,
        budget_max_tokens: u32,
        budget_deposit: u32,
        classifier_mode: FuzzClassifierMode,
        connect_timeout_ms: Option<u64>,
        timeout_ms: Option<u64>,
        first_attempt: u32,
        track_part_attempt: bool,
        steps: &[FuzzRetryStep],
    ) {
        reset_clock();

        let max_retries = max_retries.min(8);
        let first_attempt = first_attempt.min(4);
        let multiplier = if backoff_multiplier.is_finite() && backoff_multiplier >= 0.0 {
            backoff_multiplier.min(8.0)
        } else {
            2.0
        };

        let mut config = RetryConfig::default()
            .max_retries(max_retries)
            .initial_backoff(Duration::from_millis(initial_backoff_ms.min(60_000)))
            .max_backoff(Duration::from_millis(max_backoff_ms.min(120_000)))
            .backoff_multiplier(multiplier)
            .retry_on_status(retry_on_status);
        if use_budget {
            let budget = RetryBudget::new(budget_max_tokens.clamp(1, 16), budget_deposit.min(4));
            config = config.budget(budget);
        }
        match classifier_mode {
            FuzzClassifierMode::UseDefault => {}
            FuzzClassifierMode::AlwaysRetry => {
                config = config.classify(|_| RetryDecision::Retry);
            }
            FuzzClassifierMode::NeverRetry => {
                config = config.classify(|_| RetryDecision::DoNotRetry);
            }
        }

        let body = match body_kind {
            FuzzBodyKind::Empty => None,
            FuzzBodyKind::Buffered => Some(RequestBody::Buffered(Bytes::from_static(b"fuzz-body"))),
            FuzzBodyKind::StreamingOneShot => Some(RequestBody::Streaming(
                StreamingBody::<SendMode>::new(http_body_util::Empty::<Bytes>::new()),
            )),
        };
        let replayability = match body_kind {
            FuzzBodyKind::Empty => BodyReplayability::Empty,
            FuzzBodyKind::Buffered => BodyReplayability::Replayable,
            FuzzBodyKind::StreamingOneShot => BodyReplayability::OneShot,
        };

        let mut machine = RetryMachine::<SendMode>::with_clocks(
            fuzz_now,
            fuzz_wall_now,
            &method,
            body,
            config,
            connect_timeout_ms.map(|ms| Duration::from_millis(ms.min(60_000))),
            timeout_ms.map(|ms| Duration::from_millis(ms.min(60_000))),
            first_attempt,
        );

        let mut part_attempt_val = first_attempt;
        let mut last_part_attempt = first_attempt;
        let mut attempts_executed: u32 = 0;
        let mut recovered_421_count: u32 = 0;
        let max_total_attempts = max_retries.saturating_add(2);

        for step in steps.iter().take(16) {
            match machine.next_backoff() {
                RetryBackoff::None => {
                    assert_eq!(
                        attempts_executed, 0,
                        "RetryBackoff::None only on first attempt"
                    );
                }
                RetryBackoff::Sleep(delay) => {
                    assert!(
                        attempts_executed > 0,
                        "backoff sleep must not precede initial attempt"
                    );
                    advance_clock(delay.min(Duration::from_secs(120)));
                }
                RetryBackoff::DeadlineExceeded {
                    delay, remaining, ..
                } => {
                    assert!(
                        delay >= remaining,
                        "DeadlineExceeded requires delay ({delay:?}) >= remaining ({remaining:?})"
                    );
                    break;
                }
            }

            let Ok(attempt) = machine.begin_attempt() else {
                break;
            };
            attempts_executed = attempts_executed.saturating_add(1);
            assert!(
                attempts_executed <= max_total_attempts,
                "retry machine exceeded max_retries bound: executed {attempts_executed}, max_retries {max_retries}"
            );

            if step.record_snapshot
                && let Ok(uri) = "https://example.com/resource".parse::<Uri>()
                && let Ok(req) = http::Request::builder()
                    .method(method.clone())
                    .uri("/resource")
                    .version(Version::HTTP_11)
                    .body(http_body_util::Full::new(Bytes::new()))
            {
                let replay_body = (replayability == BodyReplayability::Replayable)
                    .then_some(Bytes::from_static(b"fuzz-body"));
                if let Some(snapshot) = FinalizedRequestSnapshot::capture(
                    &req,
                    &uri,
                    None,
                    replay_body,
                    replayability,
                    FinalizedCacheState::new(None, None, HeaderMap::new()),
                    None,
                ) {
                    let mut state = machine
                        .finalized_request()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    state.record_finalized(method.clone(), replayability, Some(snapshot));
                }
            }

            advance_clock(Duration::from_millis(step.advance_ms.min(60_000)));

            let result = match &step.outcome {
                FuzzStepOutcome::Response {
                    status,
                    retry_after,
                    coalesced_421,
                } => {
                    let mut builder = http::Response::builder().status(*status);
                    if let Some(ra) = retry_after
                        && let Ok(val) = HeaderValue::from_str(ra)
                    {
                        builder = builder.header(RETRY_AFTER, val);
                    }
                    let Ok(mut raw) =
                        builder.body(ResponseBody::<SendMode>::from_boxed(SendMode::empty_body()))
                    else {
                        break;
                    };
                    if *coalesced_421 && *status == StatusCode::MISDIRECTED_REQUEST {
                        raw.extensions_mut()
                            .insert(Arc::new(RejectedAlias::for_test("alt.example")));
                    }
                    Ok(PendingResponse::ready(
                        Response::new(raw, Uri::from_static("https://example.com/resource")),
                        ResponseSource::Transport,
                    ))
                }
                FuzzStepOutcome::Error(kind) => Err(kind.into_error()),
            };

            let had_snapshot = machine
                .finalized_request()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .has_replay_snapshot();

            let outcome = machine.on_attempt_result(
                attempt.active,
                result,
                track_part_attempt.then_some(&mut part_attempt_val),
            );

            if track_part_attempt {
                assert!(
                    part_attempt_val >= last_part_attempt,
                    "part_attempt regressed from {last_part_attempt} to {part_attempt_val}"
                );
                last_part_attempt = part_attempt_val;
            }

            match outcome {
                RetryStepOutcome::ReturnResponse(_) | RetryStepOutcome::ReturnError(_) => break,
                RetryStepOutcome::RetryResponse { coalesced_421, .. } => {
                    assert!(
                        had_snapshot,
                        "configured retry must never proceed without a finalized replay snapshot"
                    );
                    assert_ne!(
                        body_kind,
                        FuzzBodyKind::StreamingOneShot,
                        "configured retry must never retry a one-shot streaming body"
                    );
                    assert_ne!(
                        classifier_mode,
                        FuzzClassifierMode::NeverRetry,
                        "NeverRetry classifier must never authorize RetryResponse"
                    );
                    if classifier_mode == FuzzClassifierMode::UseDefault && !coalesced_421 {
                        assert!(
                            is_idempotent(&method),
                            "default retry must not retry non-idempotent {method} without coalesced 421"
                        );
                    }
                    if coalesced_421 {
                        recovered_421_count = recovered_421_count.saturating_add(1);
                        assert!(
                            recovered_421_count <= 1,
                            "coalesced 421 recovery must happen at most once"
                        );
                    }
                    let pending = machine
                        .finalized_request()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take_pending_replay();
                    assert!(
                        pending.is_some(),
                        "RetryResponse must queue a pending replay snapshot"
                    );
                }
                RetryStepOutcome::RetryError(_) => {
                    assert!(
                        had_snapshot,
                        "configured error retry must never proceed without a finalized replay snapshot"
                    );
                    assert_ne!(
                        body_kind,
                        FuzzBodyKind::StreamingOneShot,
                        "configured error retry must never retry a one-shot streaming body"
                    );
                    assert_ne!(
                        classifier_mode,
                        FuzzClassifierMode::NeverRetry,
                        "NeverRetry classifier must never authorize RetryError"
                    );
                    if classifier_mode == FuzzClassifierMode::UseDefault {
                        assert!(
                            is_idempotent(&method),
                            "default error retry must not retry non-idempotent {method}"
                        );
                    }
                    let pending = machine
                        .finalized_request()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take_pending_replay();
                    assert!(
                        pending.is_some(),
                        "RetryError must queue a pending replay snapshot"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use bytes::Bytes;
    use http::header::{HeaderMap, HeaderValue, RETRY_AFTER};
    use http::{Uri, Version};

    use crate::body::StreamingBody;
    use crate::client::{FinalizedCacheState, FinalizedRequestSnapshot};
    use crate::mode::{LocalMode, SendMode};
    use crate::observer::ResponseSource;
    use crate::response::{Response, ResponseBody};
    use crate::retry::{RetryBudget, RetryOutcome};
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::FakeRuntime;

    use super::*;

    fn record_snapshot<M: ExecutionMode>(
        machine: &RetryMachine<M>,
        method: Method,
        replayability: BodyReplayability,
    ) {
        let uri: Uri = "https://example.com/resource".parse().unwrap();
        let req = http::Request::builder()
            .method(method.clone())
            .uri("/resource")
            .version(Version::HTTP_11)
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        let replay_body =
            (replayability == BodyReplayability::Replayable).then_some(Bytes::from_static(b"body"));
        let snapshot = FinalizedRequestSnapshot::capture(
            &req,
            &uri,
            None,
            replay_body,
            replayability,
            FinalizedCacheState::new(None, None, HeaderMap::new()),
            None,
        )
        .unwrap();
        machine
            .finalized_request()
            .lock()
            .unwrap()
            .record_finalized(method, replayability, Some(snapshot));
    }

    pub(in super::super) fn pending_response<M: ExecutionMode>(
        status: StatusCode,
        retry_after: Option<&'static str>,
        rejected_alias: Option<Arc<RejectedAlias>>,
    ) -> PendingResponse<M> {
        pending_response_with_body(status, retry_after, rejected_alias, M::empty_body())
    }

    pub(in super::super) fn pending_response_with_body<M: ExecutionMode>(
        status: StatusCode,
        retry_after: Option<&'static str>,
        rejected_alias: Option<Arc<RejectedAlias>>,
        body: M::BoxBody,
    ) -> PendingResponse<M> {
        let mut builder = http::Response::builder().status(status);
        if let Some(value) = retry_after {
            builder = builder.header(RETRY_AFTER, HeaderValue::from_static(value));
        }
        let mut raw = builder.body(ResponseBody::<M>::from_boxed(body)).unwrap();
        if let Some(alias) = rejected_alias {
            raw.extensions_mut().insert(alias);
        }
        PendingResponse::ready(
            Response::new(raw, Uri::from_static("https://example.com/resource")),
            ResponseSource::Transport,
        )
    }

    #[test]
    fn buffered_body_clones_per_attempt_and_streaming_body_is_taken_once() {
        let config = RetryConfig::default()
            .max_retries(2)
            .initial_backoff(Duration::from_millis(10));
        let mut buffered = RetryMachine::<SendMode>::new(
            &Method::PUT,
            Some(RequestBody::Buffered(Bytes::from_static(b"payload"))),
            config.clone(),
            None,
            None,
            0,
        );
        assert_eq!(buffered.next_backoff(), RetryBackoff::None);
        let first = buffered.begin_attempt().unwrap();
        assert!(matches!(
            first.body,
            Some(RequestBody::Buffered(ref bytes)) if bytes.as_ref() == b"payload"
        ));
        let second = buffered.begin_attempt().unwrap();
        assert!(matches!(
            second.body,
            Some(RequestBody::Buffered(ref bytes)) if bytes.as_ref() == b"payload"
        ));

        let stream_body = StreamingBody::<SendMode>::new(http_body_util::Empty::<Bytes>::new());
        let mut streaming = RetryMachine::<SendMode>::new(
            &Method::POST,
            Some(RequestBody::Streaming(stream_body)),
            config,
            None,
            None,
            0,
        );
        assert!(matches!(
            streaming.begin_attempt().unwrap().body,
            Some(RequestBody::Streaming(_))
        ));
        assert!(streaming.begin_attempt().unwrap().body.is_none());
    }

    #[test]
    fn retryable_status_honors_retry_after_fallback_max_retries_and_part_attempt() {
        let config = RetryConfig::default()
            .max_retries(3)
            .initial_backoff(Duration::from_millis(25))
            .backoff_multiplier(2.0);
        let mut spent = 1_u32;
        let mut machine =
            RetryMachine::<SendMode>::new(&Method::GET, None, config, None, None, spent);
        record_snapshot(&machine, Method::GET, BodyReplayability::Empty);

        // Attempt 1 (first attempt for this part): no backoff.
        assert_eq!(machine.next_backoff(), RetryBackoff::None);
        let attempt1 = machine.begin_attempt().unwrap();
        let outcome = machine.on_attempt_result(
            attempt1.active,
            Ok(pending_response(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("3"),
                None,
            )),
            Some(&mut spent),
        );
        assert!(matches!(
            outcome,
            RetryStepOutcome::RetryResponse {
                coalesced_421: false,
                ..
            }
        ));
        assert_eq!(spent, 1);

        // Commit the queued replay just like execute_machine does before attempt 2.
        assert!(
            machine
                .finalized_request()
                .lock()
                .unwrap()
                .take_pending_replay()
                .is_some()
        );
        assert_eq!(
            machine.next_backoff(),
            RetryBackoff::Sleep(Duration::from_secs(3))
        );

        // Attempt 2 returns 503 without Retry-After: next_backoff falls back to configured delay.
        let attempt2 = machine.begin_attempt().unwrap();
        let outcome = machine.on_attempt_result(
            attempt2.active,
            Ok(pending_response(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                None,
            )),
            Some(&mut spent),
        );
        assert!(matches!(
            outcome,
            RetryStepOutcome::RetryResponse {
                coalesced_421: false,
                ..
            }
        ));
        assert_eq!(spent, 2);
        assert!(
            machine
                .finalized_request()
                .lock()
                .unwrap()
                .take_pending_replay()
                .is_some()
        );
        // attempt == 3 -> delay_for_attempt(2) = 25ms * 2^2 = 100ms
        // (Retry-After was consumed once on the previous retry).
        assert_eq!(
            machine.next_backoff(),
            RetryBackoff::Sleep(Duration::from_millis(100))
        );

        // Attempt 3 hits max_retries == 3, so another 503 returns the response.
        let attempt3 = machine.begin_attempt().unwrap();
        let outcome = machine.on_attempt_result(
            attempt3.active,
            Ok(pending_response(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                None,
            )),
            Some(&mut spent),
        );
        assert!(matches!(outcome, RetryStepOutcome::ReturnResponse(_)));
        assert_eq!(spent, 3);
    }

    #[test]
    fn post_skips_503_by_default_but_retries_coalesced_421_at_most_once() {
        let config = RetryConfig::default()
            .max_retries(3)
            .initial_backoff(Duration::from_millis(5));
        let mut machine = RetryMachine::<SendMode>::new(
            &Method::POST,
            Some(RequestBody::Buffered(Bytes::from_static(b"body"))),
            config.clone(),
            None,
            None,
            0,
        );
        record_snapshot(&machine, Method::POST, BodyReplayability::Replayable);

        // Ordinary 503 on POST is not retried by default.
        let attempt = machine.begin_attempt().unwrap();
        let outcome = machine.on_attempt_result(
            attempt.active,
            Ok(pending_response(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                None,
            )),
            None,
        );
        assert!(matches!(outcome, RetryStepOutcome::ReturnResponse(_)));

        // Coalesced 421 on POST IS retried once and records rejected_alias + recovery timeout.
        let mut machine = RetryMachine::<SendMode>::new(
            &Method::POST,
            Some(RequestBody::Buffered(Bytes::from_static(b"body"))),
            config,
            None,
            Some(Duration::from_secs(5)),
            0,
        );
        record_snapshot(&machine, Method::POST, BodyReplayability::Replayable);
        let alias = Arc::new(RejectedAlias::for_test("alt.example"));

        let attempt0 = machine.begin_attempt().unwrap();
        assert!(!attempt0.active.recovering);
        let outcome0 = machine.on_attempt_result(
            attempt0.active,
            Ok(pending_response(
                StatusCode::MISDIRECTED_REQUEST,
                None,
                Some(alias.clone()),
            )),
            None,
        );
        assert!(matches!(
            outcome0,
            RetryStepOutcome::RetryResponse {
                coalesced_421: true,
                ..
            }
        ));
        assert!(
            machine
                .finalized_request()
                .lock()
                .unwrap()
                .rejected_alias
                .is_some()
        );
        assert!(
            machine
                .finalized_request()
                .lock()
                .unwrap()
                .take_pending_replay()
                .is_some()
        );
        assert_eq!(
            machine.next_backoff(),
            RetryBackoff::Sleep(Duration::from_millis(5))
        );

        // A second 421 after recovery stops immediately without another retry.
        let attempt1 = machine.begin_attempt().unwrap();
        assert!(attempt1.active.recovering);
        let outcome1 = machine.on_attempt_result(
            attempt1.active,
            Ok(pending_response(
                StatusCode::MISDIRECTED_REQUEST,
                None,
                Some(alias),
            )),
            None,
        );
        assert!(matches!(outcome1, RetryStepOutcome::ReturnResponse(_)));
    }

    #[test]
    fn coalesced_421_backoff_and_begin_attempt_fail_closed_without_mutating_state() {
        let config = RetryConfig::default()
            .max_retries(2)
            .initial_backoff(Duration::from_millis(5));
        let mut machine = RetryMachine::<SendMode>::new(
            &Method::POST,
            None,
            config,
            None,
            Some(Duration::from_millis(50)),
            0,
        );
        record_snapshot(&machine, Method::POST, BodyReplayability::Empty);

        let attempt0 = machine.begin_attempt().unwrap();
        let outcome = machine.on_attempt_result(
            attempt0.active,
            Ok(pending_response(
                StatusCode::MISDIRECTED_REQUEST,
                Some("10"),
                Some(Arc::new(RejectedAlias::for_test("alt.example"))),
            )),
            None,
        );
        assert!(matches!(
            outcome,
            RetryStepOutcome::RetryResponse {
                coalesced_421: true,
                ..
            }
        ));
        // Repeated next_backoff() stays DeadlineExceeded with Retry-After preserved.
        for _ in 0..2 {
            assert!(matches!(
                machine.next_backoff(),
                RetryBackoff::DeadlineExceeded {
                    delay,
                    remaining,
                    end: Some(_),
                } if delay == Duration::from_secs(10) && remaining <= Duration::from_millis(50)
            ));
        }

        // Equality boundary (delay == remaining == ZERO) and expired begin_attempt() fail closed
        // without clearing recovery_timeouts.
        let zero_config = RetryConfig::default()
            .max_retries(2)
            .initial_backoff(Duration::ZERO);
        let mut expired_machine = RetryMachine::<SendMode>::new(
            &Method::POST,
            None,
            zero_config,
            None,
            Some(Duration::ZERO),
            0,
        );
        record_snapshot(&expired_machine, Method::POST, BodyReplayability::Empty);
        let attempt0 = expired_machine.begin_attempt().unwrap();
        let outcome = expired_machine.on_attempt_result(
            attempt0.active,
            Ok(pending_response(
                StatusCode::MISDIRECTED_REQUEST,
                None,
                Some(Arc::new(RejectedAlias::for_test("alt.example"))),
            )),
            None,
        );
        assert!(matches!(
            outcome,
            RetryStepOutcome::RetryResponse {
                coalesced_421: true,
                ..
            }
        ));
        assert!(matches!(
            expired_machine.next_backoff(),
            RetryBackoff::DeadlineExceeded {
                delay: Duration::ZERO,
                remaining: Duration::ZERO,
                end: Some(_),
            }
        ));
        // Repeated begin_attempt() continues to fail closed with Timeout.
        for _ in 0..2 {
            assert!(matches!(
                expired_machine.begin_attempt(),
                Err(AioductError::Timeout)
            ));
        }
    }

    #[test]
    fn recovery_attempt_suppresses_retry_only_when_inherited_deadline_expired() {
        let config = RetryConfig::default()
            .max_retries(3)
            .initial_backoff(Duration::ZERO);
        let mut machine = RetryMachine::<SendMode>::new(
            &Method::GET,
            None,
            config.clone(),
            None,
            Some(Duration::ZERO),
            0,
        );
        record_snapshot(&machine, Method::GET, BodyReplayability::Empty);

        // Expired inherited deadline suppresses retry on Timeout for GET.
        let expired_active = ActiveAttempt {
            timeouts: AttemptTimeouts::new(None, Some(Duration::ZERO)),
            recovering: true,
        };
        let outcome = machine.on_attempt_result(expired_active, Err(AioductError::Timeout), None);
        assert!(matches!(
            outcome,
            RetryStepOutcome::ReturnError(AioductError::Timeout)
        ));

        // Unexpired recovery deadline still allows GET retry on both Timeout and ReadTimeout.
        let mut active_machine = RetryMachine::<SendMode>::new(
            &Method::GET,
            None,
            config,
            None,
            Some(Duration::from_secs(5)),
            0,
        );
        record_snapshot(&active_machine, Method::GET, BodyReplayability::Empty);
        let unexpired_timeout = ActiveAttempt {
            timeouts: AttemptTimeouts::new(None, Some(Duration::from_secs(5))),
            recovering: true,
        };
        let outcome =
            active_machine.on_attempt_result(unexpired_timeout, Err(AioductError::Timeout), None);
        assert!(matches!(
            outcome,
            RetryStepOutcome::RetryError(AioductError::Timeout)
        ));
        assert!(
            active_machine
                .finalized_request()
                .lock()
                .unwrap()
                .take_pending_replay()
                .is_some()
        );

        let unexpired_read_timeout = ActiveAttempt {
            timeouts: AttemptTimeouts::new(None, Some(Duration::from_secs(5))),
            recovering: true,
        };
        let outcome = active_machine.on_attempt_result(
            unexpired_read_timeout,
            Err(AioductError::ReadTimeout),
            None,
        );
        assert!(matches!(
            outcome,
            RetryStepOutcome::RetryError(AioductError::ReadTimeout)
        ));
    }

    #[test]
    fn retry_budget_credits_only_when_unbudgeted_and_refunds_on_drop() {
        // Standalone request credits the budget on success.
        let budget = RetryBudget::new(5, 1);
        assert!(budget.try_withdraw()); // 4 remaining
        let config = RetryConfig::default().max_retries(2).budget(budget.clone());
        let mut machine = RetryMachine::<SendMode>::new(&Method::GET, None, config, None, None, 0);
        let attempt = machine.begin_attempt().unwrap();
        let outcome = machine.on_attempt_result(
            attempt.active,
            Ok(pending_response(StatusCode::OK, None, None)),
            None,
        );
        assert!(matches!(outcome, RetryStepOutcome::ReturnResponse(_)));
        assert_eq!(budget.available(), 5);

        // Part-download request defers crediting to the download coordinator.
        let part_budget = RetryBudget::new(5, 1);
        assert!(part_budget.try_withdraw()); // 4 remaining
        let config = RetryConfig::default()
            .max_retries(2)
            .budget(part_budget.clone());
        let mut spent = 0_u32;
        let mut machine =
            RetryMachine::<SendMode>::new(&Method::GET, None, config, None, None, spent);
        let attempt = machine.begin_attempt().unwrap();
        let outcome = machine.on_attempt_result(
            attempt.active,
            Ok(pending_response(StatusCode::OK, None, None)),
            Some(&mut spent),
        );
        assert!(matches!(outcome, RetryStepOutcome::ReturnResponse(_)));
        assert_eq!(part_budget.available(), 4);

        // Denied retry budget (0 of 1 capacity remaining) must not deposit on returned 503.
        let exhausted_budget = RetryBudget::new(1, 1);
        assert!(exhausted_budget.try_withdraw()); // 0 of 1 remaining
        let config = RetryConfig::default()
            .max_retries(2)
            .budget(exhausted_budget.clone());
        let mut machine = RetryMachine::<SendMode>::new(&Method::GET, None, config, None, None, 0);
        record_snapshot(&machine, Method::GET, BodyReplayability::Empty);
        let attempt = machine.begin_attempt().unwrap();
        let outcome = machine.on_attempt_result(
            attempt.active,
            Ok(pending_response(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                None,
            )),
            None,
        );
        assert!(matches!(outcome, RetryStepOutcome::ReturnResponse(_)));
        assert_eq!(exhausted_budget.available(), 0);

        // Dropping RetryMachine with an uncommitted retry reservation refunds the budget token.
        let refund_budget = RetryBudget::new(1, 1);
        let config = RetryConfig::default()
            .max_retries(2)
            .budget(refund_budget.clone());
        {
            let mut machine =
                RetryMachine::<SendMode>::new(&Method::GET, None, config, None, None, 0);
            record_snapshot(&machine, Method::GET, BodyReplayability::Empty);
            let attempt = machine.begin_attempt().unwrap();
            let outcome = machine.on_attempt_result(
                attempt.active,
                Ok(pending_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    None,
                    None,
                )),
                None,
            );
            assert!(matches!(outcome, RetryStepOutcome::RetryResponse { .. }));
            assert_eq!(refund_budget.available(), 0);
        }
        assert_eq!(refund_budget.available(), 1);
    }

    #[test]
    fn retry_on_status_false_missing_snapshot_and_one_shot_suppress_retries() {
        // retry_on_status(false) suppresses both 503 and coalesced 421.
        let disabled = RetryConfig::default().max_retries(2).retry_on_status(false);
        let mut machine =
            RetryMachine::<SendMode>::new(&Method::GET, None, disabled, None, None, 0);
        record_snapshot(&machine, Method::GET, BodyReplayability::Empty);
        let attempt = machine.begin_attempt().unwrap();
        assert!(matches!(
            machine.on_attempt_result(
                attempt.active,
                Ok(pending_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    None,
                    None,
                )),
                None,
            ),
            RetryStepOutcome::ReturnResponse(_)
        ));
        let attempt = machine.begin_attempt().unwrap();
        assert!(matches!(
            machine.on_attempt_result(
                attempt.active,
                Ok(pending_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    None,
                    Some(Arc::new(RejectedAlias::for_test("alt.example"))),
                )),
                None,
            ),
            RetryStepOutcome::ReturnResponse(_)
        ));

        // Missing finalized snapshot blocks both status and error retries.
        let config = RetryConfig::default().max_retries(2);
        let mut no_snapshot =
            RetryMachine::<SendMode>::new(&Method::GET, None, config.clone(), None, None, 0);
        let attempt = no_snapshot.begin_attempt().unwrap();
        assert!(matches!(
            no_snapshot.on_attempt_result(
                attempt.active,
                Ok(pending_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    None,
                    None,
                )),
                None,
            ),
            RetryStepOutcome::ReturnResponse(_)
        ));
        let attempt = no_snapshot.begin_attempt().unwrap();
        assert!(matches!(
            no_snapshot.on_attempt_result(attempt.active, Err(AioductError::Timeout), None),
            RetryStepOutcome::ReturnError(AioductError::Timeout)
        ));

        // OneShot streaming body cannot capture a replay snapshot and blocks all retries,
        // including coalesced 421.
        let mut one_shot = RetryMachine::<SendMode>::new(
            &Method::PUT,
            Some(RequestBody::Streaming(StreamingBody::<SendMode>::new(
                http_body_util::Empty::<Bytes>::new(),
            ))),
            config,
            None,
            None,
            0,
        );
        one_shot
            .finalized_request()
            .lock()
            .unwrap()
            .record_finalized(Method::PUT, BodyReplayability::OneShot, None);
        let attempt = one_shot.begin_attempt().unwrap();
        assert!(matches!(
            one_shot.on_attempt_result(
                attempt.active,
                Ok(pending_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    None,
                    None,
                )),
                None,
            ),
            RetryStepOutcome::ReturnResponse(_)
        ));
        let attempt = one_shot.begin_attempt().unwrap();
        assert!(matches!(
            one_shot.on_attempt_result(
                attempt.active,
                Ok(pending_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    None,
                    Some(Arc::new(RejectedAlias::for_test("alt.example"))),
                )),
                None,
            ),
            RetryStepOutcome::ReturnResponse(_)
        ));
        let attempt = one_shot.begin_attempt().unwrap();
        assert!(matches!(
            one_shot.on_attempt_result(attempt.active, Err(AioductError::Timeout), None),
            RetryStepOutcome::ReturnError(AioductError::Timeout)
        ));
    }

    #[test]
    fn error_retry_and_custom_classifiers_work_identically_on_local_mode() {
        // Default: GET retries Timeout, POST does not.
        let config = RetryConfig::default()
            .max_retries(2)
            .initial_backoff(Duration::from_millis(5));
        let mut get_machine =
            RetryMachine::<LocalMode>::new(&Method::GET, None, config.clone(), None, None, 0);
        record_snapshot(&get_machine, Method::GET, BodyReplayability::Empty);
        let attempt = get_machine.begin_attempt().unwrap();
        assert!(matches!(
            get_machine.on_attempt_result(attempt.active, Err(AioductError::Timeout), None),
            RetryStepOutcome::RetryError(AioductError::Timeout)
        ));

        let mut post_machine =
            RetryMachine::<LocalMode>::new(&Method::POST, None, config, None, None, 0);
        record_snapshot(&post_machine, Method::POST, BodyReplayability::Empty);
        let attempt = post_machine.begin_attempt().unwrap();
        assert!(matches!(
            post_machine.on_attempt_result(attempt.active, Err(AioductError::Timeout), None),
            RetryStepOutcome::ReturnError(AioductError::Timeout)
        ));

        // Custom classifier returning DoNotRetry suppresses default GET retries.
        let suppress = RetryConfig::default()
            .max_retries(2)
            .classify(|_| RetryDecision::DoNotRetry);
        let mut suppressed =
            RetryMachine::<LocalMode>::new(&Method::GET, None, suppress, None, None, 0);
        record_snapshot(&suppressed, Method::GET, BodyReplayability::Empty);
        let attempt = suppressed.begin_attempt().unwrap();
        assert!(matches!(
            suppressed.on_attempt_result(
                attempt.active,
                Ok(pending_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    None,
                    None,
                )),
                None,
            ),
            RetryStepOutcome::ReturnResponse(_)
        ));
        let attempt = suppressed.begin_attempt().unwrap();
        assert!(matches!(
            suppressed.on_attempt_result(attempt.active, Err(AioductError::Timeout), None),
            RetryStepOutcome::ReturnError(AioductError::Timeout)
        ));

        // Custom classifier explicitly authorizing POST on 418 and Timeout.
        let custom = RetryConfig::default()
            .max_retries(2)
            .initial_backoff(Duration::from_millis(1))
            .classify(|ctx| match ctx.outcome() {
                RetryOutcome::Status(status) if *status == StatusCode::IM_A_TEAPOT => {
                    RetryDecision::Retry
                }
                RetryOutcome::Error(error) if error.is_timeout() => RetryDecision::Retry,
                _ => RetryDecision::DoNotRetry,
            });
        let mut custom_machine =
            RetryMachine::<LocalMode>::new(&Method::POST, None, custom, None, None, 0);
        record_snapshot(&custom_machine, Method::POST, BodyReplayability::Empty);

        let attempt0 = custom_machine.begin_attempt().unwrap();
        assert!(matches!(
            custom_machine.on_attempt_result(
                attempt0.active,
                Ok(pending_response(StatusCode::IM_A_TEAPOT, None, None)),
                None,
            ),
            RetryStepOutcome::RetryResponse {
                coalesced_421: false,
                ..
            }
        ));
        assert!(
            custom_machine
                .finalized_request()
                .lock()
                .unwrap()
                .take_pending_replay()
                .is_some()
        );
        let attempt1 = custom_machine.begin_attempt().unwrap();
        assert!(matches!(
            custom_machine.on_attempt_result(attempt1.active, Err(AioductError::Timeout), None),
            RetryStepOutcome::RetryError(AioductError::Timeout)
        ));
    }

    #[test]
    fn on_attempt_result_syncs_dispatch_advanced_attempt_and_populates_processing_timeout() {
        let config = RetryConfig::default().max_retries(3);
        let mut spent = 0_u32;
        let mut machine = RetryMachine::<SendMode>::new(
            &Method::GET,
            None,
            config,
            None,
            Some(Duration::from_secs(5)),
            spent,
        );
        record_snapshot(&machine, Method::GET, BodyReplayability::Empty);

        let attempt = machine.begin_attempt().unwrap();

        // Simulate Digest auth consuming one wire retry inside dispatch.
        {
            let mut state = machine.finalized_request().lock().unwrap();
            assert_eq!(state.try_start_retry(), Some(1));
            state.commit_retry_reservation();
        }

        let outcome = machine.on_attempt_result(
            attempt.active,
            Ok(pending_response(StatusCode::OK, None, None)),
            Some(&mut spent),
        );
        let RetryStepOutcome::ReturnResponse(pending) = outcome else {
            panic!("expected ReturnResponse");
        };
        assert_eq!(spent, 1);
        assert!(pending.processing_timeout.is_some());
        assert!(pending.processing_deadline.is_some());
    }

    #[test]
    fn with_clock_tracks_virtual_clock_across_recovery_backoff() {
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let config = RetryConfig::default()
                .max_retries(2)
                .initial_backoff(Duration::from_secs(5));
            let mut machine = RetryMachine::<SendMode>::with_clocks(
                FakeRuntime::now,
                FakeRuntime::system_time,
                &Method::POST,
                None,
                config,
                None,
                Some(Duration::from_secs(10)),
                0,
            );
            record_snapshot(&machine, Method::POST, BodyReplayability::Empty);

            let attempt0 = machine.begin_attempt().unwrap();
            let attempt0_end = attempt0.active.timeouts().request_deadline().end;
            assert_eq!(attempt0_end, Some(start + Duration::from_secs(10)));

            // Advance 6s of virtual time during attempt 0 before receiving a
            // coalesced 421; inherited recovery budget now has 4s remaining (< 5s backoff).
            rt.advance(Duration::from_secs(6));
            let outcome = machine.on_attempt_result(
                attempt0.active,
                Ok(pending_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    None,
                    Some(Arc::new(RejectedAlias::for_test("alt.example"))),
                )),
                None,
            );
            assert!(matches!(
                outcome,
                RetryStepOutcome::RetryResponse {
                    coalesced_421: true,
                    ..
                }
            ));

            let backoff = machine.next_backoff();
            assert_eq!(
                backoff,
                RetryBackoff::DeadlineExceeded {
                    delay: Duration::from_secs(5),
                    remaining: Duration::from_secs(4),
                    end: Some(start + Duration::from_secs(10)),
                }
            );
        });
    }

    #[test]
    fn retry_after_http_date_samples_virtual_wall_clock_in_send_and_local_modes() {
        use crate::runtime::fake::FakeLocalRuntime;

        fn run<R: RuntimeCompletion, M: ExecutionMode>() {
            FakeRuntime::enter(|rt| {
                // 2026-12-11T00:00:00.250Z
                let wall_anchor =
                    std::time::SystemTime::UNIX_EPOCH + Duration::new(1_796_947_200, 250_000_000);
                rt.set_system_time(wall_anchor);
                assert_eq!(rt.wall_reads(), 0);

                let config = RetryConfig::default()
                    .max_retries(3)
                    .initial_backoff(Duration::from_secs(1));
                let mut machine = RetryMachine::<M>::with_clocks(
                    R::now,
                    R::system_time,
                    &Method::GET,
                    None,
                    config,
                    None,
                    None,
                    0,
                );
                record_snapshot(&machine, Method::GET, BodyReplayability::Empty);

                let attempt0 = machine.begin_attempt().unwrap();
                let outcome0 = machine.on_attempt_result(
                    attempt0.active,
                    Ok(pending_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        Some("Fri, 11 Dec 2026 00:00:10 GMT"),
                        None,
                    )),
                    None,
                );
                assert!(matches!(outcome0, RetryStepOutcome::RetryResponse { .. }));
                assert_eq!(rt.wall_reads(), 1);
                assert_eq!(
                    machine.next_backoff(),
                    RetryBackoff::Sleep(Duration::new(9, 750_000_000))
                );
                assert!(
                    machine
                        .finalized_request()
                        .lock()
                        .unwrap()
                        .take_pending_replay()
                        .is_some()
                );

                // Jumping virtual wall clock past the Retry-After HTTP-date yields zero delay.
                rt.advance_system_time(Duration::from_secs(20));
                let attempt1 = machine.begin_attempt().unwrap();
                let outcome1 = machine.on_attempt_result(
                    attempt1.active,
                    Ok(pending_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        Some("Fri, 11 Dec 2026 00:00:10 GMT"),
                        None,
                    )),
                    None,
                );
                assert!(matches!(outcome1, RetryStepOutcome::RetryResponse { .. }));
                assert_eq!(rt.wall_reads(), 2);
                assert_eq!(machine.next_backoff(), RetryBackoff::Sleep(Duration::ZERO));
            });
        }

        run::<FakeRuntime, SendMode>();
        run::<FakeLocalRuntime, LocalMode>();
    }
}
