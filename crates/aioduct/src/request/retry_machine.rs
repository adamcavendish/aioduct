use std::future::Future;
use std::ops::ControlFlow;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use http::{Method, StatusCode};
use http_body::Body;

use crate::body::RequestBody;
use crate::client::{
    AttemptTimeouts, BodyReplayability, FinalizedRequestState, HttpEngineCore, PendingResponse,
    ReplayReason, RequestReplayPolicy, ResponseProcessing,
};
use crate::error::AioductError;
use crate::mode::{BoxRuntimeBody, ExecutionMode};
use crate::observer::{
    AttemptRetryObserver, CleanupState, RequestAttemptCounter, ResponseDisposition, RetryReason,
};
use crate::pool::RejectedAlias;
use crate::response::{Response, ResponseBody};
use crate::retry::{
    RetryConfig, RetryDecision, is_idempotent, is_retryable_error, is_retryable_status,
    parse_retry_after,
};
use crate::runtime::RuntimeCompletion;
use crate::runtime::time::DeadlineSleep;
use crate::timeout::Timeout;

/// Resolved per-request timeout and Content-Digest settings after applying
/// client defaults and explicit per-request overrides.
#[derive(Clone, Copy, Debug)]
pub(super) struct EffectiveRequestOptions {
    pub(super) timeout: Option<Duration>,
    pub(super) connect_timeout: Option<Duration>,
    pub(super) write_timeout: Option<Duration>,
    pub(super) read_timeout: Option<Duration>,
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
    pub(super) fn for_runtime<R: RuntimeCompletion>(
        method: &Method,
        body: Option<RequestBody<M>>,
        config: RetryConfig,
        connect_timeout: Option<Duration>,
        timeout: Option<Duration>,
        first_attempt: u32,
    ) -> Self {
        Self::with_clock(
            R::now,
            method,
            body,
            config,
            connect_timeout,
            timeout,
            first_attempt,
        )
    }

    #[cfg(test)]
    pub(super) fn new(
        method: &Method,
        body: Option<RequestBody<M>>,
        config: RetryConfig,
        connect_timeout: Option<Duration>,
        timeout: Option<Duration>,
        first_attempt: u32,
    ) -> Self {
        Self::with_clock(
            Instant::now,
            method,
            body,
            config,
            connect_timeout,
            timeout,
            first_attempt,
        )
    }

    fn with_clock(
        now: fn() -> Instant,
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
            self.retry_after_delay = parse_retry_after(resp.headers());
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

pub(super) fn with_optional_timeout<R: RuntimeCompletion, F>(
    future: F,
    deadline: Option<Instant>,
    timeout: Option<Duration>,
) -> Timeout<F, DeadlineSleep<R>> {
    match timeout {
        Some(duration) => Timeout::WithTimeout {
            future,
            sleep: DeadlineSleep::<R>::new(deadline, duration),
        },
        None => Timeout::NoTimeout { future },
    }
}

pub(super) async fn sleep_backoff<R: RuntimeCompletion, O: AttemptRetryObserver>(
    backoff: RetryBackoff,
    attempt_observer: Option<&O>,
) -> Result<(), AioductError> {
    match backoff {
        RetryBackoff::None => Ok(()),
        RetryBackoff::Sleep(delay) => {
            let guard = attempt_observer.and_then(|observer| observer.backoff(delay));
            DeadlineSleep::<R>::new(R::now().checked_add(delay), delay).await;
            if let Some(guard) = guard {
                guard.complete();
            }
            Ok(())
        }
        RetryBackoff::DeadlineExceeded {
            delay,
            remaining,
            end,
        } => {
            let _guard = attempt_observer.and_then(|observer| observer.backoff(delay));
            DeadlineSleep::<R>::new(end, remaining).await;
            Err(AioductError::Timeout)
        }
    }
}

pub(super) fn handle_retry_outcome<M: ExecutionMode, O: AttemptRetryObserver>(
    outcome: RetryStepOutcome<M>,
    counter: Option<&RequestAttemptCounter>,
    attempt_observer: Option<&O>,
) -> ControlFlow<Result<PendingResponse<M>, AioductError>> {
    let current_attempt = counter.map_or(0, RequestAttemptCounter::current);
    match outcome {
        RetryStepOutcome::ReturnResponse(resp) => ControlFlow::Break(Ok(resp)),
        RetryStepOutcome::RetryResponse {
            mut response,
            coalesced_421,
        } => {
            if let Some(observer) = attempt_observer {
                observer.response_disposition(
                    current_attempt,
                    response.info(),
                    ResponseDisposition::Retry,
                );
                observer.retry_scheduled(
                    current_attempt,
                    current_attempt.saturating_add(1),
                    RetryReason::ResponseStatus(response.status()),
                );
            }
            let cleanup = attempt_observer.and_then(|observer| observer.cleanup(current_attempt));
            if coalesced_421 {
                let (result, bytes) = discard_ready_frames(&mut response.response);
                if let Some(cleanup) = cleanup {
                    let state = match &result {
                        Ok(true) => CleanupState::Drained,
                        Ok(false) => CleanupState::Stopped,
                        Err(error) => CleanupState::Failed { error },
                    };
                    cleanup.finish(state, Some(bytes));
                }
            } else if let Some(cleanup) = cleanup {
                cleanup.finish(CleanupState::Stopped, None);
            }
            drop(response);
            ControlFlow::Continue(())
        }
        RetryStepOutcome::RetryError(error) => {
            if let Some(observer) = attempt_observer {
                observer.failed(current_attempt, &error);
                observer.retry_scheduled(
                    current_attempt,
                    current_attempt.saturating_add(1),
                    RetryReason::Error { error: &error },
                );
            }
            ControlFlow::Continue(())
        }
        RetryStepOutcome::ReturnError(error) => {
            if let Some(observer) = attempt_observer {
                observer.failed(current_attempt, &error);
            }
            ControlFlow::Break(Err(error))
        }
    }
}

pub(super) fn finalize_pending_response<'a, R: RuntimeCompletion, M: BoxRuntimeBody<R>>(
    core: &'a HttpEngineCore<M::BoxBody>,
    response: Response<ResponseBody<M>>,
    processing: ResponseProcessing,
    processing_deadline: Option<Instant>,
    processing_timeout: Option<Duration>,
    max_download_bytes: Option<u64>,
) -> impl Future<Output = Result<(Response<ResponseBody<M>>, bool), AioductError>> + 'a {
    with_optional_timeout::<R, _>(
        core.finalize_response::<R, M>(response, processing, max_download_bytes),
        processing_deadline,
        processing_timeout,
    )
}

// Consume only immediately available wire frames when discarding a coalesced
// 421. Reaching EOF preserves reuse of the healthy multiplexed connection.
// A streaming error response must neither delay recovery nor monopolize a poll.
fn discard_ready_frames<M: ExecutionMode>(
    response: &mut Response<ResponseBody<M>>,
) -> (Result<bool, AioductError>, u64) {
    let body = response.body_mut();
    let mut bytes: u64 = 0;
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..16 {
        match Pin::new(&mut *body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    bytes = bytes.saturating_add(data.len() as u64);
                }
            }
            Poll::Ready(None) => return (Ok(true), bytes),
            Poll::Ready(Some(Err(error))) => return (Err(error), bytes),
            Poll::Pending => return (Ok(false), bytes),
        }
    }
    (Ok(body.is_end_stream()), bytes)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use http::header::{HeaderMap, HeaderValue, RETRY_AFTER};
    use http::{Uri, Version};
    use http_body::Frame;

    use crate::body::StreamingBody;
    use crate::client::{FinalizedCacheState, FinalizedRequestSnapshot};
    use crate::mode::{LocalMode, SendMode};
    use crate::observer::{
        AttemptEvent, BackoffState, Interest, LocalRequestObservationHandle,
        NoopConnectionObservation, Observer, RequestInfo, RequestObservation, ResponseSource,
        SendAttemptObserver, SendRequestObservationHandle,
    };
    use crate::retry::{RetryBudget, RetryOutcome};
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

    fn pending_response<M: ExecutionMode>(
        status: StatusCode,
        retry_after: Option<&'static str>,
        rejected_alias: Option<Arc<RejectedAlias>>,
    ) -> PendingResponse<M> {
        pending_response_with_body(status, retry_after, rejected_alias, M::empty_body())
    }

    fn pending_response_with_body<M: ExecutionMode>(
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

    type BodyPollStep = Poll<Option<Result<Frame<Bytes>, AioductError>>>;

    struct ScriptedBody {
        steps: VecDeque<BodyPollStep>,
        end_stream: bool,
        polls: Option<Arc<AtomicUsize>>,
    }

    impl ScriptedBody {
        fn new(steps: impl IntoIterator<Item = BodyPollStep>, end_stream: bool) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                end_stream,
                polls: None,
            }
        }

        fn with_poll_counter(mut self, polls: Arc<AtomicUsize>) -> Self {
            self.polls = Some(polls);
            self
        }
    }

    impl Body for ScriptedBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if let Some(polls) = &self.polls {
                polls.fetch_add(1, Ordering::Relaxed);
            }
            self.steps.pop_front().unwrap_or(Poll::Ready(None))
        }

        fn is_end_stream(&self) -> bool {
            self.end_stream
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum RecordedAttemptEvent {
        Backoff {
            delay: Duration,
            state: &'static str,
        },
        ResponseDisposition(u64, StatusCode, &'static str),
        RetryScheduledStatus(u64, u64, StatusCode),
        RetryScheduledError(u64, u64),
        CleanupStarted(u64),
        Cleanup(u64, &'static str, Option<u64>),
        Failed(u64),
    }

    struct AttemptRecorder {
        events: Arc<Mutex<Vec<RecordedAttemptEvent>>>,
    }

    struct AttemptObservation(Arc<Mutex<Vec<RecordedAttemptEvent>>>);

    impl Observer for AttemptRecorder {
        type Context = ();
        type Observation = AttemptObservation;
        type ConnectionObservation = NoopConnectionObservation;

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (Interest::ATTEMPT, AttemptObservation(self.events.clone()))
        }
    }

    impl RequestObservation for AttemptObservation {
        fn on_attempt(&self, event: &AttemptEvent<'_>) {
            let recorded = match event {
                AttemptEvent::Backoff { delay, state, .. } => RecordedAttemptEvent::Backoff {
                    delay: *delay,
                    state: match state {
                        BackoffState::Started => "started",
                        BackoffState::Completed => "completed",
                        BackoffState::Cancelled => "cancelled",
                    },
                },
                AttemptEvent::ResponseDisposition {
                    attempt,
                    response,
                    disposition,
                    ..
                } => RecordedAttemptEvent::ResponseDisposition(
                    *attempt,
                    response.status,
                    match disposition {
                        ResponseDisposition::Retry => "retry",
                        ResponseDisposition::Redirect => "redirect",
                        ResponseDisposition::AuthenticationReplay => "auth-replay",
                        ResponseDisposition::CacheRevalidation => "cache-revalidation",
                        ResponseDisposition::StaleIfError => "stale-if-error",
                    },
                ),
                AttemptEvent::RetryScheduled {
                    attempt,
                    next_attempt,
                    reason,
                    ..
                } => match reason {
                    RetryReason::ResponseStatus(status) => {
                        RecordedAttemptEvent::RetryScheduledStatus(*attempt, *next_attempt, *status)
                    }
                    RetryReason::Error { .. } => {
                        RecordedAttemptEvent::RetryScheduledError(*attempt, *next_attempt)
                    }
                    _ => panic!("unexpected retry reason: {reason:?}"),
                },
                AttemptEvent::CleanupStarted { attempt, .. } => {
                    RecordedAttemptEvent::CleanupStarted(*attempt)
                }
                AttemptEvent::Cleanup {
                    attempt,
                    state,
                    bytes,
                    ..
                } => RecordedAttemptEvent::Cleanup(
                    *attempt,
                    match state {
                        CleanupState::Drained => "drained",
                        CleanupState::Stopped => "stopped",
                        CleanupState::Failed { .. } => "failed",
                    },
                    *bytes,
                ),
                AttemptEvent::Failed { attempt, .. } => RecordedAttemptEvent::Failed(*attempt),
                _ => return,
            };
            self.0.lock().unwrap().push(recorded);
        }
    }

    fn test_send_observation_handle() -> (
        SendRequestObservationHandle,
        Arc<Mutex<Vec<RecordedAttemptEvent>>>,
    ) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let recorder = AttemptRecorder {
            events: events.clone(),
        };
        let uri = Uri::from_static("https://example.com/resource");
        let handle = SendRequestObservationHandle::new(
            &recorder,
            RequestInfo {
                method: &Method::GET,
                initial_uri: &uri,
            },
            None,
        )
        .unwrap();
        (handle, events)
    }

    fn test_local_observation_handle() -> (
        LocalRequestObservationHandle,
        Arc<Mutex<Vec<RecordedAttemptEvent>>>,
    ) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let recorder = AttemptRecorder {
            events: events.clone(),
        };
        let uri = Uri::from_static("https://example.com/resource");
        let handle = LocalRequestObservationHandle::new(
            &recorder,
            RequestInfo {
                method: &Method::GET,
                initial_uri: &uri,
            },
            None,
        )
        .unwrap();
        (handle, events)
    }

    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        let mut cx = Context::from_waker(Waker::noop());
        future.poll(&mut cx)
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
    fn discard_ready_frames_handles_eof_trailers_errors_pending_and_poll_cap() {
        // Multi-frame data + trailer frame reaching EOF -> Ok(true), sum of data bytes.
        let mut trailers = HeaderMap::new();
        trailers.insert("x-trailer", HeaderValue::from_static("1"));
        let body = ScriptedBody::new(
            [
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"abc"))))),
                Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"defg"))))),
                Poll::Ready(None),
            ],
            false,
        );
        let mut pending = pending_response_with_body::<SendMode>(
            StatusCode::MISDIRECTED_REQUEST,
            None,
            None,
            Box::pin(body),
        );
        let (result, bytes) = discard_ready_frames(&mut pending.response);
        assert!(result.unwrap());
        assert_eq!(bytes, 7);

        // Error after partial data -> Err(_), bytes read so far.
        let body = ScriptedBody::new(
            [
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"hi"))))),
                Poll::Ready(Some(Err(AioductError::ReadTimeout))),
            ],
            false,
        );
        let mut pending = pending_response_with_body::<SendMode>(
            StatusCode::MISDIRECTED_REQUEST,
            None,
            None,
            Box::pin(body),
        );
        let (result, bytes) = discard_ready_frames(&mut pending.response);
        assert!(matches!(result, Err(AioductError::ReadTimeout)));
        assert_eq!(bytes, 2);

        // Poll::Pending -> Ok(false), bytes read so far.
        let body = ScriptedBody::new(
            [
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"xy"))))),
                Poll::Pending,
            ],
            false,
        );
        let mut pending = pending_response_with_body::<SendMode>(
            StatusCode::MISDIRECTED_REQUEST,
            None,
            None,
            Box::pin(body),
        );
        let (result, bytes) = discard_ready_frames(&mut pending.response);
        assert!(!result.unwrap());
        assert_eq!(bytes, 2);

        // 16-frame cap respects is_end_stream() == false and true.
        for end_stream in [false, true] {
            let frames =
                (0..20).map(|_| Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"a"))))));
            let mut pending = pending_response_with_body::<SendMode>(
                StatusCode::MISDIRECTED_REQUEST,
                None,
                None,
                Box::pin(ScriptedBody::new(frames, end_stream)),
            );
            let (result, bytes) = discard_ready_frames(&mut pending.response);
            assert_eq!(result.unwrap(), end_stream);
            assert_eq!(bytes, 16);
        }
    }

    #[test]
    fn sleep_backoff_observes_completion_cancellation_and_deadline_exceeded() {
        FakeRuntime::enter(|rt| {
            let (handle, events) = test_send_observation_handle();
            let observer = handle.attempt_observer().unwrap();

            let t0 = FakeRuntime::now();
            {
                let mut fut = std::pin::pin!(sleep_backoff::<FakeRuntime, _>(
                    RetryBackoff::None,
                    Some(&observer),
                ));
                assert!(matches!(poll_once(fut.as_mut()), Poll::Ready(Ok(()))));
            }
            assert!(events.lock().unwrap().is_empty());
            assert_eq!(FakeRuntime::now(), t0);
            assert_eq!(rt.pending_timers(), 0);

            // Sleep completes normally -> Started + Completed at exact virtual deadline.
            {
                let mut fut = std::pin::pin!(sleep_backoff::<FakeRuntime, _>(
                    RetryBackoff::Sleep(Duration::from_millis(30)),
                    Some(&observer),
                ));
                assert!(matches!(poll_once(fut.as_mut()), Poll::Pending));
                assert_eq!(rt.pending_timers(), 1);
                rt.advance(Duration::from_millis(29));
                assert!(matches!(poll_once(fut.as_mut()), Poll::Pending));
                rt.advance(Duration::from_millis(1));
                assert!(matches!(poll_once(fut.as_mut()), Poll::Ready(Ok(()))));
            }
            assert_eq!(
                *events.lock().unwrap(),
                vec![
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_millis(30),
                        state: "started",
                    },
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_millis(30),
                        state: "completed",
                    },
                ]
            );
            assert_eq!(FakeRuntime::now(), t0 + Duration::from_millis(30));
            assert_eq!(rt.pending_timers(), 0);
            events.lock().unwrap().clear();

            // Dropped mid-sleep -> Started + Cancelled, timer cleaned up.
            {
                let mut fut = std::pin::pin!(sleep_backoff::<FakeRuntime, _>(
                    RetryBackoff::Sleep(Duration::from_millis(45)),
                    Some(&observer),
                ));
                assert!(matches!(poll_once(fut.as_mut()), Poll::Pending));
                assert_eq!(rt.pending_timers(), 1);
            }
            assert_eq!(
                *events.lock().unwrap(),
                vec![
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_millis(45),
                        state: "started",
                    },
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_millis(45),
                        state: "cancelled",
                    },
                ]
            );
            assert_eq!(rt.pending_timers(), 0);
            events.lock().unwrap().clear();

            // DeadlineExceeded observes `delay`, sleeps until absolute `end`, drops
            // guard as Cancelled, and returns Timeout.
            let t_deadline_start = FakeRuntime::now();
            let deadline_end = t_deadline_start + Duration::from_millis(12);
            {
                let mut fut = std::pin::pin!(sleep_backoff::<FakeRuntime, _>(
                    RetryBackoff::DeadlineExceeded {
                        delay: Duration::from_secs(10),
                        remaining: Duration::from_millis(12),
                        end: Some(deadline_end),
                    },
                    Some(&observer),
                ));
                assert!(matches!(poll_once(fut.as_mut()), Poll::Pending));
                assert_eq!(rt.pending_timers(), 1);
                rt.advance(Duration::from_millis(12));
                assert!(matches!(
                    poll_once(fut.as_mut()),
                    Poll::Ready(Err(AioductError::Timeout))
                ));
            }
            assert_eq!(
                *events.lock().unwrap(),
                vec![
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_secs(10),
                        state: "started",
                    },
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_secs(10),
                        state: "cancelled",
                    },
                ]
            );
            assert_eq!(FakeRuntime::now(), deadline_end);
            assert_eq!(rt.pending_timers(), 0);

            // LocalAttemptObserver exercises the same AttemptRetryObserver backoff path.
            let (local_handle, local_events) = test_local_observation_handle();
            let local_observer = local_handle.attempt_observer().unwrap();
            let t_local = FakeRuntime::now();
            rt.block_on(sleep_backoff::<FakeRuntime, _>(
                RetryBackoff::Sleep(Duration::from_millis(7)),
                Some(&local_observer),
            ))
            .unwrap();
            assert_eq!(
                *local_events.lock().unwrap(),
                vec![
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_millis(7),
                        state: "started",
                    },
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_millis(7),
                        state: "completed",
                    },
                ]
            );
            assert_eq!(FakeRuntime::now(), t_local + Duration::from_millis(7));

            // No observer still sleeps for the requested virtual duration.
            let t_unobserved = FakeRuntime::now();
            rt.block_on(sleep_backoff::<FakeRuntime, _>(
                RetryBackoff::Sleep(Duration::from_millis(1)),
                None::<&SendAttemptObserver>,
            ))
            .unwrap();
            assert_eq!(FakeRuntime::now(), t_unobserved + Duration::from_millis(1));
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn for_runtime_tracks_virtual_clock_across_recovery_backoff_and_attempt_timeout() {
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let config = RetryConfig::default()
                .max_retries(2)
                .initial_backoff(Duration::from_secs(5));
            let mut machine = RetryMachine::<SendMode>::for_runtime::<FakeRuntime>(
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
            let err = rt
                .block_on(sleep_backoff::<FakeRuntime, SendAttemptObserver>(
                    backoff, None,
                ))
                .unwrap_err();
            assert!(matches!(err, AioductError::Timeout));
            assert_eq!(FakeRuntime::now(), start + Duration::from_secs(10));

            // `with_optional_timeout` honors absolute virtual deadlines on `FakeRuntime`.
            let t1 = FakeRuntime::now();
            let end = t1 + Duration::from_secs(3);
            let timed_out = rt.block_on(with_optional_timeout::<FakeRuntime, _>(
                std::future::pending::<Result<(), AioductError>>(),
                Some(end),
                Some(Duration::from_secs(3)),
            ));
            assert!(matches!(timed_out, Err(AioductError::Timeout)));
            assert_eq!(FakeRuntime::now(), end);
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn handle_retry_outcome_emits_expected_observer_and_cleanup_events() {
        let (handle, events) = test_send_observation_handle();
        let observer = handle.attempt_observer().unwrap();
        let counter = handle.attempt_counter().unwrap();
        assert_eq!(counter.started(), 1);

        // ReturnResponse: no attempt events.
        let flow = handle_retry_outcome(
            RetryStepOutcome::ReturnResponse(pending_response::<SendMode>(
                StatusCode::OK,
                None,
                None,
            )),
            Some(&counter),
            Some(&observer),
        );
        assert!(matches!(flow, ControlFlow::Break(Ok(_))));
        assert!(events.lock().unwrap().is_empty());

        // Non-421 RetryResponse: disposition -> retry_scheduled -> cleanup Stopped (None bytes).
        let flow = handle_retry_outcome(
            RetryStepOutcome::RetryResponse {
                response: pending_response::<SendMode>(StatusCode::SERVICE_UNAVAILABLE, None, None),
                coalesced_421: false,
            },
            Some(&counter),
            Some(&observer),
        );
        assert!(matches!(flow, ControlFlow::Continue(())));
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::ResponseDisposition(
                    1,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "retry",
                ),
                RecordedAttemptEvent::RetryScheduledStatus(1, 2, StatusCode::SERVICE_UNAVAILABLE),
                RecordedAttemptEvent::CleanupStarted(1),
                RecordedAttemptEvent::Cleanup(1, "stopped", None),
            ]
        );
        events.lock().unwrap().clear();

        // Coalesced 421 RetryResponse: Drained, Stopped, Failed with Some(bytes).
        let drained = pending_response_with_body::<SendMode>(
            StatusCode::MISDIRECTED_REQUEST,
            None,
            None,
            Box::pin(ScriptedBody::new(
                [
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"1234"))))),
                    Poll::Ready(None),
                ],
                false,
            )),
        );
        assert!(matches!(
            handle_retry_outcome(
                RetryStepOutcome::RetryResponse {
                    response: drained,
                    coalesced_421: true,
                },
                Some(&counter),
                Some(&observer),
            ),
            ControlFlow::Continue(())
        ));
        assert_eq!(
            events.lock().unwrap().last(),
            Some(&RecordedAttemptEvent::Cleanup(1, "drained", Some(4)))
        );
        events.lock().unwrap().clear();

        let pending_body = pending_response_with_body::<SendMode>(
            StatusCode::MISDIRECTED_REQUEST,
            None,
            None,
            Box::pin(ScriptedBody::new([Poll::Pending], false)),
        );
        assert!(matches!(
            handle_retry_outcome(
                RetryStepOutcome::RetryResponse {
                    response: pending_body,
                    coalesced_421: true,
                },
                Some(&counter),
                Some(&observer),
            ),
            ControlFlow::Continue(())
        ));
        assert_eq!(
            events.lock().unwrap().last(),
            Some(&RecordedAttemptEvent::Cleanup(1, "stopped", Some(0)))
        );
        events.lock().unwrap().clear();

        let failed_body = pending_response_with_body::<SendMode>(
            StatusCode::MISDIRECTED_REQUEST,
            None,
            None,
            Box::pin(ScriptedBody::new(
                [Poll::Ready(Some(Err(AioductError::ReadTimeout)))],
                false,
            )),
        );
        assert!(matches!(
            handle_retry_outcome(
                RetryStepOutcome::RetryResponse {
                    response: failed_body,
                    coalesced_421: true,
                },
                Some(&counter),
                Some(&observer),
            ),
            ControlFlow::Continue(())
        ));
        assert_eq!(
            events.lock().unwrap().last(),
            Some(&RecordedAttemptEvent::Cleanup(1, "failed", Some(0)))
        );
        events.lock().unwrap().clear();

        // RetryError: failed + retry_scheduled.
        assert!(matches!(
            handle_retry_outcome::<SendMode, _>(
                RetryStepOutcome::RetryError(AioductError::Timeout),
                Some(&counter),
                Some(&observer),
            ),
            ControlFlow::Continue(())
        ));
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Failed(1),
                RecordedAttemptEvent::RetryScheduledError(1, 2),
            ]
        );
        events.lock().unwrap().clear();

        // ReturnError with an active attempt emits failed only (no retry_scheduled).
        assert_eq!(counter.started(), 2);
        assert!(matches!(
            handle_retry_outcome::<SendMode, _>(
                RetryStepOutcome::ReturnError(AioductError::Timeout),
                Some(&counter),
                Some(&observer),
            ),
            ControlFlow::Break(Err(AioductError::Timeout))
        ));
        assert_eq!(
            *events.lock().unwrap(),
            vec![RecordedAttemptEvent::Failed(2)]
        );
        events.lock().unwrap().clear();

        // ReturnError with None counter maps to attempt 0 (suppressed by observer).
        assert!(matches!(
            handle_retry_outcome::<SendMode, _>(
                RetryStepOutcome::ReturnError(AioductError::Timeout),
                None,
                Some(&observer),
            ),
            ControlFlow::Break(Err(AioductError::Timeout))
        ));
        assert!(events.lock().unwrap().is_empty());

        // LocalAttemptObserver parity on RetryResponse and RetryError.
        let (local_handle, local_events) = test_local_observation_handle();
        let local_observer = local_handle.attempt_observer().unwrap();
        let local_counter = local_handle.attempt_counter().unwrap();
        assert_eq!(local_counter.started(), 1);
        assert!(matches!(
            handle_retry_outcome(
                RetryStepOutcome::RetryResponse {
                    response: pending_response::<LocalMode>(
                        StatusCode::SERVICE_UNAVAILABLE,
                        None,
                        None,
                    ),
                    coalesced_421: false,
                },
                Some(&local_counter),
                Some(&local_observer),
            ),
            ControlFlow::Continue(())
        ));
        assert_eq!(
            *local_events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::ResponseDisposition(
                    1,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "retry",
                ),
                RecordedAttemptEvent::RetryScheduledStatus(1, 2, StatusCode::SERVICE_UNAVAILABLE),
                RecordedAttemptEvent::CleanupStarted(1),
                RecordedAttemptEvent::Cleanup(1, "stopped", None),
            ]
        );
        local_events.lock().unwrap().clear();

        assert_eq!(local_counter.started(), 2);
        assert!(matches!(
            handle_retry_outcome::<LocalMode, _>(
                RetryStepOutcome::RetryError(AioductError::Timeout),
                Some(&local_counter),
                Some(&local_observer),
            ),
            ControlFlow::Continue(())
        ));
        assert_eq!(
            *local_events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Failed(2),
                RecordedAttemptEvent::RetryScheduledError(2, 3),
            ]
        );

        // None observer still drains ready frames on coalesced 421 and returns expected flow.
        let polls = Arc::new(AtomicUsize::new(0));
        let unobserved_421 = pending_response_with_body::<SendMode>(
            StatusCode::MISDIRECTED_REQUEST,
            None,
            None,
            Box::pin(
                ScriptedBody::new(
                    [
                        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"ok"))))),
                        Poll::Ready(None),
                    ],
                    false,
                )
                .with_poll_counter(polls.clone()),
            ),
        );
        assert!(matches!(
            handle_retry_outcome::<SendMode, SendAttemptObserver>(
                RetryStepOutcome::RetryResponse {
                    response: unobserved_421,
                    coalesced_421: true,
                },
                None,
                None,
            ),
            ControlFlow::Continue(())
        ));
        assert_eq!(polls.load(Ordering::Relaxed), 2);
        assert!(matches!(
            handle_retry_outcome::<SendMode, SendAttemptObserver>(
                RetryStepOutcome::ReturnError(AioductError::Timeout),
                None,
                None,
            ),
            ControlFlow::Break(Err(AioductError::Timeout))
        ));
    }
}
