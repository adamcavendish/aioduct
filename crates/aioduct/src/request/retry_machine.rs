use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use http::{Method, StatusCode};

use crate::body::RequestBody;
use crate::client::{
    AltSvcMisdirected, AttemptTimeouts, BodyReplayability, FinalizedRequestState, PendingResponse,
    ReplayReason, RequestReplayPolicy,
};
use crate::clock::MonoClock;
use crate::core::time::{MonoTime, UnixTime};
use crate::error::AioductError;
use crate::mode::ExecutionMode;
use crate::pool::{ProtocolHint, RejectedAlias};
use crate::retry::{
    ParsedRetryAfter, RetryConfig, RetryDecision, is_idempotent, is_retryable_error,
    is_retryable_status, parse_retry_after_kind_with,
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
    /// Observe backoff with `delay`, sleep until `end`, complete the backoff
    /// observation, and dispatch.
    Sleep { delay: Duration, end: MonoTime },
    /// A coalesced 421 recovery's inherited deadline expires at or before the
    /// target retry instant. Observe backoff with `delay`, sleep until `end`,
    /// and fail with [`AioductError::Timeout`].
    DeadlineExceeded {
        delay: Duration,
        remaining: Duration,
        end: MonoTime,
    },
}

/// Server-requested `Retry-After` (RFC 9110 §10.2.3) anchored at monotonic
/// response receipt so cleanup elapsed time counts toward the server wait while
/// configured exponential backoff continues to start after cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RetryAfterAnchor {
    received_at: MonoTime,
    delay: Duration,
}

impl RetryAfterAnchor {
    fn retry_at(self) -> MonoTime {
        self.received_at.saturating_add(self.delay)
    }

    fn remaining_at(self, now: MonoTime) -> Duration {
        self.retry_at().saturating_duration_since(now)
    }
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
    pub(super) active: ActiveAttempt,
}

/// Decision produced by [`RetryMachine::on_attempt_result`] after one attempt completes.
pub(super) enum RetryStepOutcome<M: ExecutionMode> {
    /// Deliver the final selected response to the caller.
    ReturnResponse(PendingResponse<M>),
    /// Schedule another attempt after receiving a retryable response.
    RetryResponse {
        response: PendingResponse<M>,
        misdirected_421: bool,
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
    clock: MonoClock,
    wall_now: fn() -> SystemTime,
    config: RetryConfig,
    connect_timeout: Option<Duration>,
    timeout: Option<Duration>,
    body: Option<RequestBody<M>>,
    retry_after: Option<RetryAfterAnchor>,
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
            MonoClock::system(),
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
        clock: MonoClock,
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
            clock,
            wall_now,
            config,
            connect_timeout,
            timeout,
            body,
            retry_after: None,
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
        let now = self.clock.now();
        let (delay, retry_at) = match self.retry_after {
            Some(anchor) => (anchor.remaining_at(now), anchor.retry_at()),
            None => {
                let delay = self.config.delay_for_attempt(self.attempt - 1);
                (delay, now.saturating_add(delay))
            }
        };
        if let Some(recovery) = self.recovery_timeouts
            && let Some(deadline) = recovery.request_deadline().end()
        {
            let remaining = deadline.saturating_duration_since(now);
            if remaining.is_zero() || retry_at >= deadline {
                return RetryBackoff::DeadlineExceeded {
                    delay,
                    remaining,
                    end: deadline,
                };
            }
        }
        self.retry_after = None;
        RetryBackoff::Sleep {
            delay,
            end: retry_at,
        }
    }

    pub(super) fn begin_attempt(&mut self) -> Result<RetryAttempt<M>, AioductError> {
        let recovering = self.recovery_timeouts.is_some();
        let timeouts = self.recovery_timeouts.unwrap_or_else(|| {
            AttemptTimeouts::with_clock(self.clock, self.connect_timeout, self.timeout)
        });
        if recovering && timeouts.request_remaining() == Some(Duration::ZERO) {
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
                recovered_421: state.is_421_recovered(),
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
        mut resp: PendingResponse<M>,
        timeouts: AttemptTimeouts,
        snapshot: &AttemptSnapshot,
        credit_budget: bool,
    ) -> RetryStepOutcome<M> {
        let alt_svc_421 = resp
            .response
            .extensions_mut()
            .remove::<AltSvcMisdirected>()
            .is_some()
            && resp.status() == StatusCode::MISDIRECTED_REQUEST;
        if snapshot.recovered_421 && resp.status() == StatusCode::MISDIRECTED_REQUEST {
            return RetryStepOutcome::ReturnResponse(resp);
        }
        let rejected = resp
            .response
            .extensions()
            .get::<Arc<RejectedAlias>>()
            .cloned();
        let misdirected_421 = rejected.is_some() || alt_svc_421;
        //= references/rfc/rfc9110.txt#section-15.5.20
        //# A client that receives a 421 (Misdirected Request) response MAY retry
        //# the request, whether or not the request method is idempotent, over a
        //# different connection, such as a fresh connection specific to the
        //# target resource's origin, or via an alternative service [ALTSVC].
        //
        //= references/rfc/rfc7838.txt#section-6
        //# Regardless of the
        //# idempotency of the request method, they MAY retry the request, either
        //# at another alternative server, or at the origin.
        let default_should_retry = self.config.retry_on_status
            && (misdirected_421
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
            if let Some(attempt) = next {
                if misdirected_421 {
                    state.record_421_recovery(attempt, rejected);
                    self.recovery_timeouts = Some(timeouts);
                }
                #[cfg(all(feature = "http3", feature = "rustls"))]
                if resp.status() == StatusCode::TOO_EARLY {
                    state.record_forbid_zero_rtt();
                }
            }
            next
        } else {
            None
        };
        if let Some(next_attempt) = next_attempt {
            let mut sampled_at = None;
            self.retry_after = parse_retry_after_kind_with(resp.headers(), || {
                // Sample wall clock before monotonic clock so preemption between
                // the two reads errs on the RFC 9110 §10.2.3 minimum-wait side.
                let wall = UnixTime::from_system_time_saturating((self.wall_now)());
                sampled_at = Some(self.clock.now());
                wall
            })
            .map(|parsed| match parsed {
                ParsedRetryAfter::DelaySeconds(delay) => RetryAfterAnchor {
                    received_at: resp.received_at.unwrap_or_else(|| self.clock.now()),
                    delay,
                },
                ParsedRetryAfter::HttpDateDelay(delay) => RetryAfterAnchor {
                    received_at: sampled_at.unwrap_or_else(|| self.clock.now()),
                    delay,
                },
            });
            self.attempt = next_attempt;
            return RetryStepOutcome::RetryResponse {
                response: resp,
                misdirected_421,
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
            self.retry_after = None;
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
    use std::time::Duration;

    use bytes::Bytes;
    use http::header::{HeaderMap, HeaderValue, RETRY_AFTER};
    use http::{Method, StatusCode, Uri, Version};

    use crate::body::{RequestBody, StreamingBody};
    use crate::client::{
        BodyReplayability, FinalizedCacheState, FinalizedRequestSnapshot, PendingResponse,
    };
    use crate::clock::MonoClock;
    use crate::core::time::{MonoTime, UnixTime};
    use crate::error::AioductError;
    use crate::mode::SendMode;
    use crate::mode::sealed::Sealed;
    use crate::observer::ResponseSource;
    use crate::pool::RejectedAlias;
    use crate::response::{Response, ResponseBody};
    use crate::retry::{
        ParsedRetryAfter, RetryBudget, RetryConfig, RetryDecision, is_idempotent,
        parse_retry_after_kind_with,
    };

    use super::{RetryBackoff, RetryMachine, RetryStepOutcome};

    /// Independent `u128` nanosecond math relative to `MonoTime::ZERO` so the
    /// fuzz oracle verifies `MonoTime` deadline and remaining-delay math
    /// independently.
    fn oracle_target_ns(start: MonoTime, dur: Duration) -> u128 {
        start
            .saturating_duration_since(MonoTime::ZERO)
            .as_nanos()
            .saturating_add(dur.as_nanos())
    }

    fn oracle_remaining(start: MonoTime, dur: Duration, now: MonoTime) -> Duration {
        let target_ns = oracle_target_ns(start, dur);
        let now_ns = now.saturating_duration_since(MonoTime::ZERO).as_nanos();
        let rem_ns = target_ns.saturating_sub(now_ns);
        let secs = u64::try_from(rem_ns / 1_000_000_000).unwrap_or(u64::MAX);
        let nanos = u32::try_from(rem_ns % 1_000_000_000).unwrap_or(999_999_999);
        Duration::new(secs, nanos)
    }

    thread_local! {
        static FUZZ_CLOCK: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
        static FUZZ_WALL_CLOCK: Cell<std::time::SystemTime> = const {
            Cell::new(std::time::SystemTime::UNIX_EPOCH)
        };
    }

    fn fuzz_now() -> MonoTime {
        FUZZ_CLOCK.with(Cell::get)
    }

    fn fuzz_wall_now() -> std::time::SystemTime {
        FUZZ_WALL_CLOCK.with(Cell::get)
    }

    fn reset_clock() {
        FUZZ_CLOCK.with(|cell| cell.set(MonoTime::ZERO));
        FUZZ_WALL_CLOCK.with(|cell| {
            cell.set(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        });
    }

    fn advance_clock(delta: Duration) {
        FUZZ_CLOCK.with(|cell| {
            cell.set(cell.get().saturating_add(delta));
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
        pub pre_decision_advance_ms: u64,
        pub cleanup_advance_ms: u64,
        pub stamp_received_at: bool,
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

        let timeout_dur = timeout_ms.map(|ms| Duration::from_millis(ms.min(60_000)));
        let oracle_config = config.clone();
        let mut machine = RetryMachine::<SendMode>::with_clocks(
            MonoClock::from_mono_fn(fuzz_now),
            fuzz_wall_now,
            &method,
            body,
            config,
            connect_timeout_ms.map(|ms| Duration::from_millis(ms.min(60_000))),
            timeout_dur,
            first_attempt,
        );

        let mut part_attempt_val = first_attempt;
        let mut last_part_attempt = first_attempt;
        let mut attempts_executed: u32 = 0;
        let mut recovered_421_count: u32 = 0;
        let max_total_attempts = max_retries.saturating_add(2);
        let mut expected_anchor: Option<(MonoTime, Duration)> = None;
        let mut expected_421_deadline: Option<(MonoTime, Duration)> = None;
        let mut expected_attempt = first_attempt;

        for step in steps.iter().take(16) {
            let now_before_backoff = fuzz_now();
            let backoff = machine.next_backoff();
            if attempts_executed == 0 {
                assert_eq!(
                    backoff,
                    RetryBackoff::None,
                    "first attempt must return RetryBackoff::None"
                );
            } else {
                let (retry_origin, retry_dur) = expected_anchor.take().unwrap_or_else(|| {
                    (
                        now_before_backoff,
                        oracle_config.delay_for_attempt(expected_attempt - 1),
                    )
                });
                let expected_delay = oracle_remaining(retry_origin, retry_dur, now_before_backoff);
                let expected_end = retry_origin.saturating_add(retry_dur);
                if let Some((req_start, req_limit)) = expected_421_deadline {
                    let expected_remaining =
                        oracle_remaining(req_start, req_limit, now_before_backoff);
                    let retry_at_or_after_deadline = oracle_target_ns(retry_origin, retry_dur)
                        >= oracle_target_ns(req_start, req_limit);
                    if expected_remaining.is_zero() || retry_at_or_after_deadline {
                        let expected = RetryBackoff::DeadlineExceeded {
                            delay: expected_delay,
                            remaining: expected_remaining,
                            end: req_start.saturating_add(req_limit),
                        };
                        assert_eq!(
                            backoff, expected,
                            "coalesced 421 backoff must fail closed on [max(now, retry_at), deadline)"
                        );
                        // Repeated next_backoff() must remain fail-closed without mutating state.
                        assert_eq!(machine.next_backoff(), expected);
                        break;
                    }
                }
                assert_eq!(
                    backoff,
                    RetryBackoff::Sleep {
                        delay: expected_delay,
                        end: expected_end,
                    },
                    "RetryBackoff::Sleep must match independent anchor/backoff oracle"
                );
                advance_clock(expected_delay.min(Duration::from_secs(120)));
            }

            let attempt_start = fuzz_now();
            let attempt_res = machine.begin_attempt();
            assert!(
                attempt_res.is_ok(),
                "begin_attempt must succeed after RetryBackoff::None/Sleep"
            );
            let Ok(attempt) = attempt_res else {
                return;
            };
            let active_budget = expected_421_deadline
                .take()
                .or_else(|| timeout_dur.map(|limit| (attempt_start, limit)));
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
            let receipt_now = fuzz_now();
            if step.stamp_received_at {
                advance_clock(Duration::from_millis(
                    step.pre_decision_advance_ms.min(60_000),
                ));
            }
            let parse_wall = UnixTime::from_system_time_saturating(fuzz_wall_now());
            let parse_mono = fuzz_now();

            let mut resp_headers_for_oracle = None;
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
                    resp_headers_for_oracle = Some(raw.headers().clone());
                    let pending = PendingResponse::ready(
                        Response::new(raw, Uri::from_static("https://example.com/resource")),
                        ResponseSource::Transport,
                    );
                    Ok(if step.stamp_received_at {
                        pending.with_received_at(receipt_now)
                    } else {
                        pending
                    })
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
                RetryStepOutcome::RetryResponse {
                    misdirected_421, ..
                } => {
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
                    if classifier_mode == FuzzClassifierMode::UseDefault && !misdirected_421 {
                        assert!(
                            is_idempotent(&method),
                            "default retry must not retry non-idempotent {method} without misdirected 421"
                        );
                    }
                    if misdirected_421 {
                        recovered_421_count = recovered_421_count.saturating_add(1);
                        assert!(
                            recovered_421_count <= 1,
                            "misdirected 421 recovery must happen at most once"
                        );
                        expected_421_deadline = active_budget;
                    }
                    let mut state = machine
                        .finalized_request()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    expected_attempt = state.retry_attempt();
                    let pending = state.take_pending_replay();
                    assert!(
                        pending.is_some(),
                        "RetryResponse must queue a pending replay snapshot"
                    );
                    expected_anchor = resp_headers_for_oracle.as_ref().and_then(|headers| {
                        parse_retry_after_kind_with(headers, || parse_wall).map(|parsed| {
                            match parsed {
                                ParsedRetryAfter::DelaySeconds(delay) => (
                                    if step.stamp_received_at {
                                        receipt_now
                                    } else {
                                        parse_mono
                                    },
                                    delay,
                                ),
                                ParsedRetryAfter::HttpDateDelay(delay) => (parse_mono, delay),
                            }
                        })
                    });
                    advance_clock(Duration::from_millis(step.cleanup_advance_ms.min(60_000)));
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
                    let mut state = machine
                        .finalized_request()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    expected_attempt = state.retry_attempt();
                    let pending = state.take_pending_replay();
                    assert!(
                        pending.is_some(),
                        "RetryError must queue a pending replay snapshot"
                    );
                    expected_anchor = None;
                    advance_clock(Duration::from_millis(step.cleanup_advance_ms.min(60_000)));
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
    use crate::runtime::fake::{FakeHandle, FakeLocalRuntime, FakeRuntime};

    use super::*;

    type EnterFakeContext = fn(Box<dyn FnOnce(&FakeHandle)>);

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
        FakeRuntime::enter(|_rt| {
            let clock = MonoClock::for_runtime::<FakeRuntime>();
            let config = RetryConfig::default()
                .max_retries(3)
                .initial_backoff(Duration::from_millis(25))
                .backoff_multiplier(2.0);
            let mut spent = 1_u32;
            let mut machine = RetryMachine::<SendMode>::with_clocks(
                clock,
                FakeRuntime::system_time,
                &Method::GET,
                None,
                config,
                None,
                None,
                spent,
            );
            record_snapshot(&machine, Method::GET, BodyReplayability::Empty);

            // Attempt 1 (first attempt for this part): no backoff.
            assert_eq!(machine.next_backoff(), RetryBackoff::None);
            let attempt1 = machine.begin_attempt().unwrap();
            let t_recv = clock.now();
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
                    misdirected_421: false,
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
                RetryBackoff::Sleep {
                    delay: Duration::from_secs(3),
                    end: t_recv.plus(Duration::from_secs(3)),
                }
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
                    misdirected_421: false,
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
            let t_backoff = clock.now();
            assert_eq!(
                machine.next_backoff(),
                RetryBackoff::Sleep {
                    delay: Duration::from_millis(100),
                    end: t_backoff.plus(Duration::from_millis(100)),
                }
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
        });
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
                misdirected_421: true,
                ..
            }
        ));
        assert!(
            machine
                .finalized_request()
                .lock()
                .unwrap()
                .rejected_alias()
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
        assert!(matches!(
            machine.next_backoff(),
            RetryBackoff::Sleep { delay, .. } if delay == Duration::from_millis(5)
        ));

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

    //= references/rfc/rfc7838.txt#section-6
    //= type=test
    //# Regardless of the
    //# idempotency of the request method, they MAY retry the request, either
    //# at another alternative server, or at the origin.
    #[test]
    fn non_coalesced_alt_svc_421_retries_once_even_for_post_and_strips_marker() {
        let config = RetryConfig::default()
            .max_retries(3)
            .initial_backoff(Duration::from_millis(5));
        let mut machine = RetryMachine::<SendMode>::new(
            &Method::POST,
            Some(RequestBody::Buffered(Bytes::from_static(b"body"))),
            config,
            None,
            Some(Duration::from_secs(5)),
            0,
        );
        record_snapshot(&machine, Method::POST, BodyReplayability::Replayable);

        let mut first_resp = pending_response(StatusCode::MISDIRECTED_REQUEST, None, None);
        first_resp
            .response
            .extensions_mut()
            .insert(AltSvcMisdirected);

        let attempt0 = machine.begin_attempt().unwrap();
        assert!(!attempt0.active.recovering);
        let outcome0 = machine.on_attempt_result(attempt0.active, Ok(first_resp), None);
        match outcome0 {
            RetryStepOutcome::RetryResponse {
                response,
                misdirected_421,
            } => {
                assert!(misdirected_421);
                assert!(
                    response
                        .response
                        .extensions()
                        .get::<AltSvcMisdirected>()
                        .is_none(),
                    "internal AltSvcMisdirected marker must be stripped"
                );
            }
            _ => panic!("expected Alt-Svc 421 retry"),
        }
        {
            let mut state = machine.finalized_request().lock().unwrap();
            assert!(state.rejected_alias().is_none());
            assert_eq!(state.recovered_421_attempt(), Some(1));
            assert!(state.take_pending_replay().is_some());
        }

        // A second 421 after Alt-Svc recovery stops immediately without looping.
        let mut second_resp = pending_response(StatusCode::MISDIRECTED_REQUEST, None, None);
        second_resp
            .response
            .extensions_mut()
            .insert(AltSvcMisdirected);
        let attempt1 = machine.begin_attempt().unwrap();
        assert!(attempt1.active.recovering);
        let outcome1 = machine.on_attempt_result(attempt1.active, Ok(second_resp), None);
        match outcome1 {
            RetryStepOutcome::ReturnResponse(resp) => {
                assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
                assert!(
                    resp.response
                        .extensions()
                        .get::<AltSvcMisdirected>()
                        .is_none()
                );
            }
            _ => panic!("expected second 421 to stop retrying"),
        }
    }

    #[test]
    fn coalesced_421_backoff_and_begin_attempt_fail_closed_without_mutating_state() {
        FakeRuntime::enter(|_rt| {
            let clock = MonoClock::for_runtime::<FakeRuntime>();
            let config = RetryConfig::default()
                .max_retries(2)
                .initial_backoff(Duration::from_millis(5));
            let mut machine = RetryMachine::<SendMode>::with_clocks(
                clock,
                FakeRuntime::system_time,
                &Method::POST,
                None,
                config,
                None,
                Some(Duration::from_millis(50)),
                0,
            );
            record_snapshot(&machine, Method::POST, BodyReplayability::Empty);

            let start = clock.now();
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
                    misdirected_421: true,
                    ..
                }
            ));
            // Repeated next_backoff() stays DeadlineExceeded with Retry-After preserved.
            for _ in 0..2 {
                assert_eq!(
                    machine.next_backoff(),
                    RetryBackoff::DeadlineExceeded {
                        delay: Duration::from_secs(10),
                        remaining: Duration::from_millis(50),
                        end: start.plus(Duration::from_millis(50)),
                    }
                );
            }

            // Equality boundary (delay == remaining == ZERO) and expired begin_attempt() fail closed
            // without clearing recovery_timeouts.
            let zero_config = RetryConfig::default()
                .max_retries(2)
                .initial_backoff(Duration::ZERO);
            let mut expired_machine = RetryMachine::<SendMode>::with_clocks(
                clock,
                FakeRuntime::system_time,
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
                    misdirected_421: true,
                    ..
                }
            ));
            assert_eq!(
                expired_machine.next_backoff(),
                RetryBackoff::DeadlineExceeded {
                    delay: Duration::ZERO,
                    remaining: Duration::ZERO,
                    end: start,
                }
            );
            // Repeated begin_attempt() continues to fail closed with Timeout.
            for _ in 0..2 {
                assert!(matches!(
                    expired_machine.begin_attempt(),
                    Err(AioductError::Timeout)
                ));
            }
        });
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
                misdirected_421: false,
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
    fn on_attempt_result_syncs_dispatch_advanced_attempt_and_populates_processing_deadline() {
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
        assert!(pending.processing_deadline.is_some());
    }

    #[test]
    fn with_clock_tracks_virtual_clock_across_recovery_backoff() {
        FakeRuntime::enter(|rt| {
            let clock = MonoClock::for_runtime::<FakeRuntime>();
            let start = clock.now();
            let config = RetryConfig::default()
                .max_retries(2)
                .initial_backoff(Duration::from_secs(5));
            let mut machine = RetryMachine::<SendMode>::with_clocks(
                clock,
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
            let attempt0_end = attempt0.active.timeouts().request_deadline().end();
            assert_eq!(attempt0_end, Some(start.plus(Duration::from_secs(10))));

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
                    misdirected_421: true,
                    ..
                }
            ));

            let backoff = machine.next_backoff();
            assert_eq!(
                backoff,
                RetryBackoff::DeadlineExceeded {
                    delay: Duration::from_secs(5),
                    remaining: Duration::from_secs(4),
                    end: start.plus(Duration::from_secs(10)),
                }
            );
        });
    }

    #[test]
    fn retry_after_http_date_samples_virtual_wall_clock_in_send_and_local_modes() {
        fn run<R: RuntimeCompletion, M: ExecutionMode>() {
            FakeRuntime::enter(|rt| {
                // 2026-12-11T00:00:00.250Z
                let wall_anchor =
                    std::time::SystemTime::UNIX_EPOCH + Duration::new(1_796_947_200, 250_000_000);
                rt.set_system_time(wall_anchor);
                assert_eq!(rt.wall_reads(), 0);

                let clock = MonoClock::for_runtime::<R>();
                let config = RetryConfig::default()
                    .max_retries(3)
                    .initial_backoff(Duration::from_secs(1));
                let mut machine = RetryMachine::<M>::with_clocks(
                    clock,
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
                let t0 = clock.now();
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
                    RetryBackoff::Sleep {
                        delay: Duration::new(9, 750_000_000),
                        end: t0.plus(Duration::new(9, 750_000_000)),
                    }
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
                let t1 = clock.now();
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
                assert_eq!(
                    machine.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::ZERO,
                        end: t1,
                    }
                );
            });
        }

        run::<FakeRuntime, SendMode>();
        run::<FakeLocalRuntime, LocalMode>();
    }

    #[test]
    fn retry_after_anchors_at_received_at_across_cleanup_and_keeps_backoff_after_cleanup() {
        fn run<R: RuntimeCompletion, M: ExecutionMode>(enter: EnterFakeContext) {
            enter(Box::new(|rt| {
                // 2026-12-11T00:00:00.000Z
                let wall_anchor =
                    std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_947_200);
                rt.set_system_time(wall_anchor);

                let clock = MonoClock::for_runtime::<R>();
                let config = RetryConfig::default()
                    .max_retries(6)
                    .initial_backoff(Duration::from_secs(4))
                    .backoff_multiplier(1.0);
                let mut machine = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::GET,
                    None,
                    config,
                    None,
                    None,
                    0,
                );
                record_snapshot(&machine, Method::GET, BodyReplayability::Empty);

                // 1. delay-seconds anchored at explicit `PendingResponse::received_at` across
                //    both pre-decision delay and post-decision cleanup delay.
                let attempt0 = machine.begin_attempt().unwrap();
                let t_recv = clock.now();
                rt.advance(Duration::from_millis(500)); // pre-decision handoff
                let resp0 = pending_response(StatusCode::SERVICE_UNAVAILABLE, Some("5"), None)
                    .with_received_at(t_recv);
                let outcome0 = machine.on_attempt_result(attempt0.active, Ok(resp0), None);
                assert!(matches!(outcome0, RetryStepOutcome::RetryResponse { .. }));
                assert_eq!(rt.wall_reads(), 0);
                rt.advance(Duration::from_millis(1_500)); // cleanup + observer callbacks
                assert_eq!(
                    machine.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::from_secs(3),
                        end: t_recv.plus(Duration::from_secs(5)),
                    }
                );
                assert!(
                    machine
                        .finalized_request()
                        .lock()
                        .unwrap()
                        .take_pending_replay()
                        .is_some()
                );

                // 2. delay-seconds completely elapsed during cleanup -> zero remaining delay.
                let attempt1 = machine.begin_attempt().unwrap();
                let t_recv1 = clock.now();
                let resp1 = pending_response(StatusCode::TOO_MANY_REQUESTS, Some("2"), None)
                    .with_received_at(t_recv1);
                assert!(matches!(
                    machine.on_attempt_result(attempt1.active, Ok(resp1), None),
                    RetryStepOutcome::RetryResponse { .. }
                ));
                rt.advance(Duration::from_secs(3));
                assert_eq!(
                    machine.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::ZERO,
                        end: t_recv1.plus(Duration::from_secs(2)),
                    }
                );
                assert!(
                    machine
                        .finalized_request()
                        .lock()
                        .unwrap()
                        .take_pending_replay()
                        .is_some()
                );

                // 3. HTTP-date anchored monotonically at receipt; cleanup time is deducted and
                //    a wall-clock jump during cleanup does not perturb the monotonic target.
                let attempt2 = machine.begin_attempt().unwrap();
                let t_recv2 = clock.now();
                rt.set_system_time(wall_anchor);
                // Even if `received_at` was earlier, HTTP-date pairs with wall_now at parse
                // so pre-decision advance is never double-subtracted.
                let resp2 = pending_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some("Fri, 11 Dec 2026 00:00:10 GMT"),
                    None,
                )
                .with_received_at(t_recv2);
                rt.advance(Duration::from_secs(2)); // both mono & wall advance 2s before parse
                let t_parse2 = clock.now();
                assert!(matches!(
                    machine.on_attempt_result(attempt2.active, Ok(resp2), None),
                    RetryStepOutcome::RetryResponse { .. }
                ));
                assert_eq!(rt.wall_reads(), 1);
                rt.advance(Duration::from_secs(3)); // cleanup takes 3s -> 5s left to target
                rt.advance_system_time(Duration::from_secs(999)); // NTP jump during cleanup
                assert_eq!(
                    machine.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::from_secs(5),
                        end: t_parse2.plus(Duration::from_secs(8)),
                    }
                );
                assert_eq!(
                    t_parse2.plus(Duration::from_secs(8)),
                    t_recv2.plus(Duration::from_secs(10))
                );
                assert!(
                    machine
                        .finalized_request()
                        .lock()
                        .unwrap()
                        .take_pending_replay()
                        .is_some()
                );

                // 4. Configured exponential backoff (no Retry-After) starts AFTER cleanup.
                let attempt3 = machine.begin_attempt().unwrap();
                assert!(matches!(
                    machine.on_attempt_result(
                        attempt3.active,
                        Ok(pending_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            None,
                            None,
                        )),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse { .. }
                ));
                rt.advance(Duration::from_secs(2)); // cleanup does NOT reduce configured backoff
                let t_after_cleanup = clock.now();
                assert_eq!(
                    machine.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::from_secs(4),
                        end: t_after_cleanup.plus(Duration::from_secs(4)),
                    }
                );
                assert!(
                    machine
                        .finalized_request()
                        .lock()
                        .unwrap()
                        .take_pending_replay()
                        .is_some()
                );

                // 5. Transport error retry explicitly clears a still-populated Retry-After
                //    anchor and starts configured exponential backoff AFTER cleanup.
                let attempt4 = machine.begin_attempt().unwrap();
                assert!(matches!(
                    machine.on_attempt_result(
                        attempt4.active,
                        Ok(pending_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            Some("99"),
                            None,
                        )),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse { .. }
                ));
                assert!(machine.retry_after.is_some());
                assert!(
                    machine
                        .finalized_request()
                        .lock()
                        .unwrap()
                        .take_pending_replay()
                        .is_some()
                );
                // Deliberately skip next_backoff() so `retry_after` is still `Some(99s)`
                // when the next attempt fails with a transport error.
                let attempt5 = machine.begin_attempt().unwrap();
                assert!(matches!(
                    machine.on_attempt_result(attempt5.active, Err(AioductError::Timeout), None),
                    RetryStepOutcome::RetryError(AioductError::Timeout)
                ));
                assert!(machine.retry_after.is_none());
                rt.advance(Duration::from_secs(1));
                let t_err_after_cleanup = clock.now();
                assert_eq!(
                    machine.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::from_secs(4),
                        end: t_err_after_cleanup.plus(Duration::from_secs(4)),
                    }
                );
            }));
        }

        run::<FakeRuntime, SendMode>(|f| FakeRuntime::enter(f));
        run::<FakeLocalRuntime, LocalMode>(|f| FakeLocalRuntime::enter(f));
    }

    #[test]
    fn retry_after_with_inherited_421_deadline_uses_half_open_interval_and_handles_overflow() {
        fn run<R: RuntimeCompletion, M: ExecutionMode>(enter: EnterFakeContext) {
            enter(Box::new(|rt| {
                let clock = MonoClock::for_runtime::<R>();
                let alias = Arc::new(RejectedAlias::for_test("alt.example"));

                // 1. retry_at < deadline AFTER cleanup:
                //    timeout = 10s (deadline = T0 + 10s), 421 at T0 + 2s with Retry-After: 6
                //    (retry_at = T0 + 8s), cleanup takes 3s (now = T0 + 5s, req_remaining = 5s).
                //    Because retry_at (T0 + 8s) < deadline (T0 + 10s), remaining delay is 3s < 5s
                //    so recovery sleeps 3s to T0 + 8s instead of falsely timing out.
                let config = RetryConfig::default()
                    .max_retries(2)
                    .initial_backoff(Duration::from_secs(6));
                let mut machine = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::POST,
                    None,
                    config.clone(),
                    None,
                    Some(Duration::from_secs(10)),
                    0,
                );
                record_snapshot(&machine, Method::POST, BodyReplayability::Empty);
                let t0 = clock.now();
                let deadline = t0.plus(Duration::from_secs(10));
                let attempt0 = machine.begin_attempt().unwrap();
                rt.advance(Duration::from_secs(2));
                let t_recv = clock.now();
                assert!(matches!(
                    machine.on_attempt_result(
                        attempt0.active,
                        Ok(pending_response(
                            StatusCode::MISDIRECTED_REQUEST,
                            Some("6"),
                            Some(Arc::clone(&alias)),
                        )
                        .with_received_at(t_recv)),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse {
                        misdirected_421: true,
                        ..
                    }
                ));
                rt.advance(Duration::from_secs(3)); // now = T0 + 5s
                assert_eq!(
                    machine.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::from_secs(3),
                        end: t0.plus(Duration::from_secs(8)),
                    }
                );
                rt.advance(Duration::from_secs(3)); // now = T0 + 8s
                let recovery = machine.begin_attempt().unwrap();
                assert_eq!(
                    recovery.active.timeouts().request_remaining(),
                    Some(Duration::from_secs(2))
                );
                assert_eq!(
                    recovery.active.timeouts().request_deadline().end(),
                    Some(deadline)
                );

                // 2. Exact half-open boundary retry_at == deadline fails closed as DeadlineExceeded:
                //    421 at T0 + 2s with Retry-After: 8 -> retry_at = T0 + 10s == deadline.
                let mut exact_eq = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::POST,
                    None,
                    config.clone(),
                    None,
                    Some(Duration::from_secs(10)),
                    0,
                );
                record_snapshot(&exact_eq, Method::POST, BodyReplayability::Empty);
                let t0 = clock.now();
                let deadline = t0.plus(Duration::from_secs(10));
                let attempt0 = exact_eq.begin_attempt().unwrap();
                rt.advance(Duration::from_secs(2));
                let t_recv = clock.now();
                assert!(matches!(
                    exact_eq.on_attempt_result(
                        attempt0.active,
                        Ok(pending_response(
                            StatusCode::MISDIRECTED_REQUEST,
                            Some("8"),
                            Some(Arc::clone(&alias)),
                        )
                        .with_received_at(t_recv)),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse {
                        misdirected_421: true,
                        ..
                    }
                ));
                rt.advance(Duration::from_secs(3)); // now = T0 + 5s -> 5s left to both retry_at & deadline
                assert_eq!(
                    exact_eq.next_backoff(),
                    RetryBackoff::DeadlineExceeded {
                        delay: Duration::from_secs(5),
                        remaining: Duration::from_secs(5),
                        end: deadline,
                    }
                );

                // 3. Sub-nanosecond strictly before deadline (retry_at = deadline - 1ns) succeeds:
                let mut just_before = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::POST,
                    None,
                    config.clone(),
                    None,
                    Some(Duration::from_secs(10)),
                    0,
                );
                record_snapshot(&just_before, Method::POST, BodyReplayability::Empty);
                let t0 = clock.now();
                let deadline = t0.plus(Duration::from_secs(10));
                let attempt0 = just_before.begin_attempt().unwrap();
                rt.advance(Duration::new(1, 999_999_999)); // T0 + 2s - 1ns
                let t_recv = clock.now();
                assert!(matches!(
                    just_before.on_attempt_result(
                        attempt0.active,
                        Ok(pending_response(
                            StatusCode::MISDIRECTED_REQUEST,
                            Some("8"),
                            Some(Arc::clone(&alias)),
                        )
                        .with_received_at(t_recv)),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse {
                        misdirected_421: true,
                        ..
                    }
                ));
                rt.advance(Duration::from_secs(3));
                assert_eq!(
                    just_before.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::from_secs(5),
                        end: deadline.minus(Duration::from_nanos(1)),
                    }
                );

                // 4. Cleanup outlasts retry_at while now < deadline -> Sleep(ZERO).
                let mut elapsed_before_deadline = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::POST,
                    None,
                    config.clone(),
                    None,
                    Some(Duration::from_secs(10)),
                    0,
                );
                record_snapshot(
                    &elapsed_before_deadline,
                    Method::POST,
                    BodyReplayability::Empty,
                );
                let t0 = clock.now();
                let attempt0 = elapsed_before_deadline.begin_attempt().unwrap();
                rt.advance(Duration::from_secs(2));
                let t_recv = clock.now();
                assert!(matches!(
                    elapsed_before_deadline.on_attempt_result(
                        attempt0.active,
                        Ok(pending_response(
                            StatusCode::MISDIRECTED_REQUEST,
                            Some("2"),
                            Some(Arc::clone(&alias)),
                        )
                        .with_received_at(t_recv)),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse {
                        misdirected_421: true,
                        ..
                    }
                ));
                rt.advance(Duration::from_secs(5)); // now = T0 + 7s > retry_at (T0 + 4s), < deadline (T0 + 10s)
                assert_eq!(
                    elapsed_before_deadline.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::ZERO,
                        end: t0.plus(Duration::from_secs(4)),
                    }
                );

                // 5. Cleanup outlasts BOTH retry_at and deadline -> DeadlineExceeded(ZERO, ZERO).
                let mut elapsed_past_deadline = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::POST,
                    None,
                    config.clone(),
                    None,
                    Some(Duration::from_secs(10)),
                    0,
                );
                record_snapshot(
                    &elapsed_past_deadline,
                    Method::POST,
                    BodyReplayability::Empty,
                );
                let t0 = clock.now();
                let deadline = t0.plus(Duration::from_secs(10));
                let attempt0 = elapsed_past_deadline.begin_attempt().unwrap();
                rt.advance(Duration::from_secs(2));
                let t_recv = clock.now();
                assert!(matches!(
                    elapsed_past_deadline.on_attempt_result(
                        attempt0.active,
                        Ok(pending_response(
                            StatusCode::MISDIRECTED_REQUEST,
                            Some("2"),
                            Some(Arc::clone(&alias)),
                        )
                        .with_received_at(t_recv)),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse {
                        misdirected_421: true,
                        ..
                    }
                ));
                rt.advance(Duration::from_secs(9)); // now = T0 + 11s > deadline (T0 + 10s)
                assert_eq!(
                    elapsed_past_deadline.next_backoff(),
                    RetryBackoff::DeadlineExceeded {
                        delay: Duration::ZERO,
                        remaining: Duration::ZERO,
                        end: deadline,
                    }
                );

                // 6. Coalesced 421 WITHOUT Retry-After keeps configured backoff AFTER cleanup:
                //    initial_backoff = 6s, 2s attempt + 3s cleanup leaves 5s remaining -> 6s >= 5s -> DeadlineExceeded.
                let mut cfg_backoff = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::POST,
                    None,
                    config.clone(),
                    None,
                    Some(Duration::from_secs(10)),
                    0,
                );
                record_snapshot(&cfg_backoff, Method::POST, BodyReplayability::Empty);
                let t0 = clock.now();
                let deadline = t0.plus(Duration::from_secs(10));
                let attempt0 = cfg_backoff.begin_attempt().unwrap();
                rt.advance(Duration::from_secs(2));
                assert!(matches!(
                    cfg_backoff.on_attempt_result(
                        attempt0.active,
                        Ok(pending_response(
                            StatusCode::MISDIRECTED_REQUEST,
                            None,
                            Some(Arc::clone(&alias)),
                        )),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse {
                        misdirected_421: true,
                        ..
                    }
                ));
                rt.advance(Duration::from_secs(3));
                assert_eq!(
                    cfg_backoff.next_backoff(),
                    RetryBackoff::DeadlineExceeded {
                        delay: Duration::from_secs(6),
                        remaining: Duration::from_secs(5),
                        end: deadline,
                    }
                );

                // 7. Huge Retry-After (u64::MAX seconds):
                //    - Without deadline: Sleep { delay: u64::MAX - elapsed, end } stays exact in MonoTime.
                //    - With inherited deadline: DeadlineExceeded at deadline.
                let mut overflow_no_deadline = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::GET,
                    None,
                    config.clone(),
                    None,
                    None,
                    0,
                );
                record_snapshot(&overflow_no_deadline, Method::GET, BodyReplayability::Empty);
                let attempt0 = overflow_no_deadline.begin_attempt().unwrap();
                let t_recv = clock.now();
                assert!(matches!(
                    overflow_no_deadline.on_attempt_result(
                        attempt0.active,
                        Ok(pending_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            Some("99999999999999999999999999"),
                            None,
                        )
                        .with_received_at(t_recv)),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse { .. }
                ));
                rt.advance(Duration::from_secs(4));
                assert_eq!(
                    overflow_no_deadline.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::from_secs(u64::MAX - 4),
                        end: t_recv.saturating_add(Duration::from_secs(u64::MAX)),
                    }
                );

                let mut overflow_with_deadline = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::POST,
                    None,
                    config,
                    None,
                    Some(Duration::from_secs(10)),
                    0,
                );
                record_snapshot(
                    &overflow_with_deadline,
                    Method::POST,
                    BodyReplayability::Empty,
                );
                let t0 = clock.now();
                let deadline = t0.plus(Duration::from_secs(10));
                let attempt0 = overflow_with_deadline.begin_attempt().unwrap();
                rt.advance(Duration::from_secs(2));
                let t_recv = clock.now();
                assert!(matches!(
                    overflow_with_deadline.on_attempt_result(
                        attempt0.active,
                        Ok(pending_response(
                            StatusCode::MISDIRECTED_REQUEST,
                            Some("18446744073709551615"),
                            Some(alias),
                        )
                        .with_received_at(t_recv)),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse {
                        misdirected_421: true,
                        ..
                    }
                ));
                rt.advance(Duration::from_secs(3));
                assert_eq!(
                    overflow_with_deadline.next_backoff(),
                    RetryBackoff::DeadlineExceeded {
                        delay: Duration::from_secs(u64::MAX - 3),
                        remaining: Duration::from_secs(5),
                        end: deadline,
                    }
                );

                // 8. Exercise `RetryMachine::next_backoff` directly with `received_at > now`
                //    (`req_start = t0`, `deadline = t0 + 10s`, `received_at = t0 + 5s`,
                //    `Retry-After: 6` -> `retry_at = t0 + 11s > deadline`, `now = t0 + 3s`).
                let mut backward_machine = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::POST,
                    None,
                    RetryConfig::default().max_retries(2),
                    None,
                    Some(Duration::from_secs(10)),
                    0,
                );
                record_snapshot(&backward_machine, Method::POST, BodyReplayability::Empty);
                let t0 = clock.now();
                let attempt0 = backward_machine.begin_attempt().unwrap();
                rt.advance(Duration::from_secs(3));
                assert!(matches!(
                    backward_machine.on_attempt_result(
                        attempt0.active,
                        Ok(pending_response(
                            StatusCode::MISDIRECTED_REQUEST,
                            Some("6"),
                            Some(Arc::new(RejectedAlias::for_test("alt.example"))),
                        )
                        .with_received_at(t0.plus(Duration::from_secs(5)))),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse {
                        misdirected_421: true,
                        ..
                    }
                ));
                assert_eq!(
                    backward_machine.next_backoff(),
                    RetryBackoff::DeadlineExceeded {
                        delay: Duration::from_secs(8),
                        remaining: Duration::from_secs(7),
                        end: t0.plus(Duration::from_secs(10)),
                    }
                );

                // 9. Inherited `Duration::MAX` request timeout preserves the deadline
                //    in `MonoTime` without overflowing or dropping backoff.
                let mut max_machine = RetryMachine::<M>::with_clocks(
                    clock,
                    R::system_time,
                    &Method::POST,
                    None,
                    RetryConfig::default().max_retries(2),
                    None,
                    Some(Duration::MAX),
                    0,
                );
                record_snapshot(&max_machine, Method::POST, BodyReplayability::Empty);
                let attempt_max = max_machine.begin_attempt().unwrap();
                let t_recv = clock.now();
                assert!(matches!(
                    max_machine.on_attempt_result(
                        attempt_max.active,
                        Ok(pending_response(
                            StatusCode::MISDIRECTED_REQUEST,
                            Some("6"),
                            Some(Arc::new(RejectedAlias::for_test("alt.example"))),
                        )
                        .with_received_at(t_recv)),
                        None,
                    ),
                    RetryStepOutcome::RetryResponse {
                        misdirected_421: true,
                        ..
                    }
                ));
                assert_eq!(
                    max_machine.next_backoff(),
                    RetryBackoff::Sleep {
                        delay: Duration::from_secs(6),
                        end: t_recv.plus(Duration::from_secs(6)),
                    }
                );
            }));
        }

        run::<FakeRuntime, SendMode>(|f| FakeRuntime::enter(f));
        run::<FakeLocalRuntime, LocalMode>(|f| FakeLocalRuntime::enter(f));
    }
}
