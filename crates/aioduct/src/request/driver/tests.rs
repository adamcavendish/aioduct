use std::collections::VecDeque;
use std::future::{Future, pending};
use std::ops::ControlFlow;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use http::header::{HeaderMap, HeaderValue};
use http::{Method, StatusCode, Uri};
use http_body::{Body, Frame};

use crate::error::AioductError;
use crate::mode::{LocalMode, SendMode};
use crate::observer::{
    AttemptEvent, BackoffState, CleanupState, Interest, NoopConnectionObservation, Observer,
    RequestInfo, RequestObservation, RequestObservationHandle, ResponseDisposition, RetryReason,
};
use crate::runtime::RuntimeCompletion;
use crate::runtime::fake::FakeRuntime;

use super::super::retry_machine::tests::{pending_response, pending_response_with_body};
use super::super::retry_machine::{RetryBackoff, RetryStepOutcome};
use super::{discard_ready_frames, handle_retry_outcome, sleep_backoff, with_optional_timeout};

type BodyPollStep = Poll<Option<Result<Frame<Bytes>, AioductError>>>;

struct ScriptedBody {
    steps: VecDeque<BodyPollStep>,
    end_stream: bool,
    polls: Option<Arc<AtomicUsize>>,
    drop_recorder: Option<Arc<Mutex<Vec<RecordedAttemptEvent>>>>,
}

impl ScriptedBody {
    fn new(steps: impl IntoIterator<Item = BodyPollStep>, end_stream: bool) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            end_stream,
            polls: None,
            drop_recorder: None,
        }
    }

    fn with_poll_counter(mut self, polls: Arc<AtomicUsize>) -> Self {
        self.polls = Some(polls);
        self
    }

    fn with_drop_recorder(mut self, events: Arc<Mutex<Vec<RecordedAttemptEvent>>>) -> Self {
        self.drop_recorder = Some(events);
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

impl Drop for ScriptedBody {
    fn drop(&mut self) {
        if let Some(events) = &self.drop_recorder {
            events
                .lock()
                .unwrap()
                .push(RecordedAttemptEvent::ResponseDropped);
        }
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
    ResponseDropped,
    Failed(u64),
}

struct AttemptRecorder {
    interest: Interest,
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
        (self.interest, AttemptObservation(self.events.clone()))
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

fn test_observation_handle_with(
    interest: Interest,
) -> (
    RequestObservationHandle,
    Arc<Mutex<Vec<RecordedAttemptEvent>>>,
) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let recorder = AttemptRecorder {
        interest,
        events: events.clone(),
    };
    let uri = Uri::from_static("https://example.com/resource");
    let handle = RequestObservationHandle::new(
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

fn test_observation_handle() -> (
    RequestObservationHandle,
    Arc<Mutex<Vec<RecordedAttemptEvent>>>,
) {
    test_observation_handle_with(Interest::ATTEMPT)
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    future.poll(&mut cx)
}

#[test]
fn discard_ready_frames_handles_eof_trailers_errors_pending_poll_cap_and_local_mode() {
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
        let frames = (0..20).map(|_| Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"a"))))));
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

    // LocalMode parity.
    let local_body = ScriptedBody::new(
        [
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"local"))))),
            Poll::Ready(None),
        ],
        false,
    );
    let mut local_pending = pending_response_with_body::<LocalMode>(
        StatusCode::MISDIRECTED_REQUEST,
        None,
        None,
        Box::pin(local_body),
    );
    let (result, bytes) = discard_ready_frames(&mut local_pending.response);
    assert!(result.unwrap());
    assert_eq!(bytes, 5);
}

#[test]
fn sleep_backoff_observes_completion_cancellation_and_deadline_exceeded() {
    FakeRuntime::enter(|rt| {
        let (handle, events) = test_observation_handle();
        let observer = handle.attempt_observer().unwrap();

        let t0 = FakeRuntime::now();
        {
            let mut fut = pin!(sleep_backoff::<FakeRuntime>(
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
            let mut fut = pin!(sleep_backoff::<FakeRuntime>(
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
            let mut fut = pin!(sleep_backoff::<FakeRuntime>(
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
            let mut fut = pin!(sleep_backoff::<FakeRuntime>(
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
        events.lock().unwrap().clear();

        // DeadlineExceeded with `end: None` falls back to sleeping `remaining`.
        let t_fallback_start = FakeRuntime::now();
        let err = rt
            .block_on(sleep_backoff::<FakeRuntime>(
                RetryBackoff::DeadlineExceeded {
                    delay: Duration::from_secs(8),
                    remaining: Duration::from_millis(7),
                    end: None,
                },
                Some(&observer),
            ))
            .unwrap_err();
        assert!(matches!(err, AioductError::Timeout));
        assert_eq!(
            FakeRuntime::now(),
            t_fallback_start + Duration::from_millis(7)
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Backoff {
                    delay: Duration::from_secs(8),
                    state: "started",
                },
                RecordedAttemptEvent::Backoff {
                    delay: Duration::from_secs(8),
                    state: "cancelled",
                },
            ]
        );
        assert_eq!(rt.pending_timers(), 0);

        // Non-ATTEMPT interest still sleeps for the requested virtual duration without events.
        let (acq_handle, acq_events) =
            test_observation_handle_with(Interest::CONNECTION_ACQUISITION);
        let acq_observer = acq_handle.attempt_observer().unwrap();
        let t_non_attempt = FakeRuntime::now();
        rt.block_on(sleep_backoff::<FakeRuntime>(
            RetryBackoff::Sleep(Duration::from_millis(2)),
            Some(&acq_observer),
        ))
        .unwrap();
        assert_eq!(FakeRuntime::now(), t_non_attempt + Duration::from_millis(2));
        assert!(acq_events.lock().unwrap().is_empty());
        assert_eq!(rt.pending_timers(), 0);

        // No observer still sleeps for the requested virtual duration.
        let t_unobserved = FakeRuntime::now();
        rt.block_on(sleep_backoff::<FakeRuntime>(
            RetryBackoff::Sleep(Duration::from_millis(1)),
            None,
        ))
        .unwrap();
        assert_eq!(FakeRuntime::now(), t_unobserved + Duration::from_millis(1));
        assert_eq!(rt.pending_timers(), 0);
    });
}

#[test]
fn with_optional_timeout_and_sleep_backoff_honor_virtual_deadlines() {
    FakeRuntime::enter(|rt| {
        let start = FakeRuntime::now();
        let backoff_end = start + Duration::from_secs(4);
        let err = rt
            .block_on(sleep_backoff::<FakeRuntime>(
                RetryBackoff::DeadlineExceeded {
                    delay: Duration::from_secs(5),
                    remaining: Duration::from_secs(4),
                    end: Some(backoff_end),
                },
                None,
            ))
            .unwrap_err();
        assert!(matches!(err, AioductError::Timeout));
        assert_eq!(FakeRuntime::now(), backoff_end);

        // `with_optional_timeout` honors absolute virtual deadlines on `FakeRuntime`.
        let t1 = FakeRuntime::now();
        let end = t1 + Duration::from_secs(3);
        let timed_out = rt.block_on(with_optional_timeout::<FakeRuntime, _>(
            pending::<Result<(), AioductError>>(),
            Some(end),
            Some(Duration::from_secs(3)),
        ));
        assert!(matches!(timed_out, Err(AioductError::Timeout)));
        assert_eq!(FakeRuntime::now(), end);
        assert_eq!(rt.pending_timers(), 0);

        // `with_optional_timeout` returns inner value and cleans up timer when completing early.
        let t2 = FakeRuntime::now();
        let early = rt.block_on(with_optional_timeout::<FakeRuntime, _>(
            async { Ok::<_, AioductError>(7_u8) },
            Some(t2 + Duration::from_secs(5)),
            Some(Duration::from_secs(5)),
        ));
        assert_eq!(early.unwrap(), 7);
        assert_eq!(FakeRuntime::now(), t2);
        assert_eq!(rt.pending_timers(), 0);

        // `with_optional_timeout(..., None)` runs the future without arming a timer.
        let ready = rt.block_on(with_optional_timeout::<FakeRuntime, _>(
            async { Ok::<_, AioductError>(42_u8) },
            None,
            None,
        ));
        assert_eq!(ready.unwrap(), 42);
        assert_eq!(rt.pending_timers(), 0);
    });
}

#[test]
fn handle_retry_outcome_emits_expected_observer_and_cleanup_events() {
    let (handle, events) = test_observation_handle();
    let observer = handle.attempt_observer().unwrap();
    let counter = handle.attempt_counter().unwrap();
    assert_eq!(counter.started(), 1);

    // ReturnResponse: no attempt events.
    let flow = handle_retry_outcome(
        RetryStepOutcome::ReturnResponse(pending_response::<SendMode>(StatusCode::OK, None, None)),
        Some(&counter),
        Some(&observer),
    );
    assert!(matches!(flow, ControlFlow::Break(Ok(_))));
    assert!(events.lock().unwrap().is_empty());

    // Non-421 RetryResponse: disposition -> retry_scheduled -> cleanup Stopped -> response dropped.
    let non_421 = pending_response_with_body::<SendMode>(
        StatusCode::SERVICE_UNAVAILABLE,
        None,
        None,
        Box::pin(ScriptedBody::new([], false).with_drop_recorder(events.clone())),
    );
    let flow = handle_retry_outcome(
        RetryStepOutcome::RetryResponse {
            response: non_421,
            coalesced_421: false,
        },
        Some(&counter),
        Some(&observer),
    );
    assert!(matches!(flow, ControlFlow::Continue(())));
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            RecordedAttemptEvent::ResponseDisposition(1, StatusCode::SERVICE_UNAVAILABLE, "retry"),
            RecordedAttemptEvent::RetryScheduledStatus(1, 2, StatusCode::SERVICE_UNAVAILABLE),
            RecordedAttemptEvent::CleanupStarted(1),
            RecordedAttemptEvent::Cleanup(1, "stopped", None),
            RecordedAttemptEvent::ResponseDropped,
        ]
    );
    events.lock().unwrap().clear();

    // Coalesced 421 RetryResponse: Drained, Stopped, Failed with full ordered events
    // and cleanup finishing strictly before response drop.
    let drained = pending_response_with_body::<SendMode>(
        StatusCode::MISDIRECTED_REQUEST,
        None,
        None,
        Box::pin(
            ScriptedBody::new(
                [
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"1234"))))),
                    Poll::Ready(None),
                ],
                false,
            )
            .with_drop_recorder(events.clone()),
        ),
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
        *events.lock().unwrap(),
        vec![
            RecordedAttemptEvent::ResponseDisposition(1, StatusCode::MISDIRECTED_REQUEST, "retry"),
            RecordedAttemptEvent::RetryScheduledStatus(1, 2, StatusCode::MISDIRECTED_REQUEST),
            RecordedAttemptEvent::CleanupStarted(1),
            RecordedAttemptEvent::Cleanup(1, "drained", Some(4)),
            RecordedAttemptEvent::ResponseDropped,
        ]
    );
    events.lock().unwrap().clear();

    let pending_body = pending_response_with_body::<SendMode>(
        StatusCode::MISDIRECTED_REQUEST,
        None,
        None,
        Box::pin(ScriptedBody::new([Poll::Pending], false).with_drop_recorder(events.clone())),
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
        *events.lock().unwrap(),
        vec![
            RecordedAttemptEvent::ResponseDisposition(1, StatusCode::MISDIRECTED_REQUEST, "retry"),
            RecordedAttemptEvent::RetryScheduledStatus(1, 2, StatusCode::MISDIRECTED_REQUEST),
            RecordedAttemptEvent::CleanupStarted(1),
            RecordedAttemptEvent::Cleanup(1, "stopped", Some(0)),
            RecordedAttemptEvent::ResponseDropped,
        ]
    );
    events.lock().unwrap().clear();

    let failed_body = pending_response_with_body::<SendMode>(
        StatusCode::MISDIRECTED_REQUEST,
        None,
        None,
        Box::pin(
            ScriptedBody::new([Poll::Ready(Some(Err(AioductError::ReadTimeout)))], false)
                .with_drop_recorder(events.clone()),
        ),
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
        *events.lock().unwrap(),
        vec![
            RecordedAttemptEvent::ResponseDisposition(1, StatusCode::MISDIRECTED_REQUEST, "retry"),
            RecordedAttemptEvent::RetryScheduledStatus(1, 2, StatusCode::MISDIRECTED_REQUEST),
            RecordedAttemptEvent::CleanupStarted(1),
            RecordedAttemptEvent::Cleanup(1, "failed", Some(0)),
            RecordedAttemptEvent::ResponseDropped,
        ]
    );
    events.lock().unwrap().clear();

    // RetryError: failed + retry_scheduled.
    assert!(matches!(
        handle_retry_outcome::<SendMode>(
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
        handle_retry_outcome::<SendMode>(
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
        handle_retry_outcome::<SendMode>(
            RetryStepOutcome::ReturnError(AioductError::Timeout),
            None,
            Some(&observer),
        ),
        ControlFlow::Break(Err(AioductError::Timeout))
    ));
    assert!(events.lock().unwrap().is_empty());

    // LocalMode parity on RetryResponse (non-421 and coalesced 421) and RetryError.
    let (local_handle, local_events) = test_observation_handle();
    let local_observer = local_handle.attempt_observer().unwrap();
    let local_counter = local_handle.attempt_counter().unwrap();
    assert_eq!(local_counter.started(), 1);
    assert!(matches!(
        handle_retry_outcome(
            RetryStepOutcome::RetryResponse {
                response: pending_response::<LocalMode>(
                    StatusCode::SERVICE_UNAVAILABLE,
                    None,
                    None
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
            RecordedAttemptEvent::ResponseDisposition(1, StatusCode::SERVICE_UNAVAILABLE, "retry"),
            RecordedAttemptEvent::RetryScheduledStatus(1, 2, StatusCode::SERVICE_UNAVAILABLE),
            RecordedAttemptEvent::CleanupStarted(1),
            RecordedAttemptEvent::Cleanup(1, "stopped", None),
        ]
    );
    local_events.lock().unwrap().clear();

    let local_421 = pending_response_with_body::<LocalMode>(
        StatusCode::MISDIRECTED_REQUEST,
        None,
        None,
        Box::pin(
            ScriptedBody::new(
                [
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"abcd"))))),
                    Poll::Ready(None),
                ],
                false,
            )
            .with_drop_recorder(local_events.clone()),
        ),
    );
    assert!(matches!(
        handle_retry_outcome(
            RetryStepOutcome::RetryResponse {
                response: local_421,
                coalesced_421: true,
            },
            Some(&local_counter),
            Some(&local_observer),
        ),
        ControlFlow::Continue(())
    ));
    assert_eq!(
        *local_events.lock().unwrap(),
        vec![
            RecordedAttemptEvent::ResponseDisposition(1, StatusCode::MISDIRECTED_REQUEST, "retry"),
            RecordedAttemptEvent::RetryScheduledStatus(1, 2, StatusCode::MISDIRECTED_REQUEST),
            RecordedAttemptEvent::CleanupStarted(1),
            RecordedAttemptEvent::Cleanup(1, "drained", Some(4)),
            RecordedAttemptEvent::ResponseDropped,
        ]
    );
    local_events.lock().unwrap().clear();

    assert_eq!(local_counter.started(), 2);
    assert!(matches!(
        handle_retry_outcome::<LocalMode>(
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

    // Non-ATTEMPT interest still drains ready frames on coalesced 421 without emitting events.
    let (acq_handle, acq_events) = test_observation_handle_with(Interest::CONNECTION_ACQUISITION);
    let acq_observer = acq_handle.attempt_observer().unwrap();
    let acq_polls = Arc::new(AtomicUsize::new(0));
    let acq_421 = pending_response_with_body::<SendMode>(
        StatusCode::MISDIRECTED_REQUEST,
        None,
        None,
        Box::pin(
            ScriptedBody::new(
                [
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"hi"))))),
                    Poll::Ready(None),
                ],
                false,
            )
            .with_poll_counter(acq_polls.clone()),
        ),
    );
    assert!(matches!(
        handle_retry_outcome::<SendMode>(
            RetryStepOutcome::RetryResponse {
                response: acq_421,
                coalesced_421: true,
            },
            Some(&counter),
            Some(&acq_observer),
        ),
        ControlFlow::Continue(())
    ));
    assert_eq!(acq_polls.load(Ordering::Relaxed), 2);
    assert!(acq_events.lock().unwrap().is_empty());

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
        handle_retry_outcome::<SendMode>(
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
        handle_retry_outcome::<SendMode>(
            RetryStepOutcome::ReturnError(AioductError::Timeout),
            None,
            None,
        ),
        ControlFlow::Break(Err(AioductError::Timeout))
    ));
}
