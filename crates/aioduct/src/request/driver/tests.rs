use std::collections::VecDeque;
use std::future::{Future, pending};
use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CACHE_CONTROL, HeaderMap, HeaderValue};
use http::{Method, StatusCode, Uri};
use http_body::{Body, Frame};
use hyper::rt::{Read, ReadBufCursor, Write};

use crate::cache::HttpCache;
use crate::client::{
    BodyReplayability, FinalizedCacheState, FinalizedRequestSnapshot, HttpEngine,
    HttpEngineBuilder, PendingResponse,
};
use crate::error::AioductError;
use crate::mode::{EngineMode, ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AttemptEvent, AttemptObserver, BackoffState, CleanupState, Interest, NoopConnectionObservation,
    Observer, RequestAttemptCounter, RequestFinish, RequestFinishReason, RequestInfo,
    RequestObservation, RequestObservationHandle, ResponseDisposition, ResponseHeaders,
    ResponseSource, RetryReason,
};
use crate::pool::RejectedAlias;
use crate::request::RequestBuilder;
use crate::retry::RetryConfig;
use crate::runtime::fake::{FakeClock, FakeHandle, FakeLocalRuntime, FakeRuntime};
use crate::runtime::tcp_transport::TcpTransport;
use crate::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
    TransportLifetime,
};

use super::super::retry_machine::tests::{pending_response, pending_response_with_body};
use super::super::retry_machine::{RetryBackoff, RetryMachine, RetryStepOutcome};
use super::{
    RequestMode, discard_ready_frames, handle_retry_outcome, sleep_backoff, with_optional_timeout,
};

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
    ResponseHeaders {
        status: StatusCode,
        source: ResponseSource,
    },
    RequestFinish {
        reason: &'static str,
        has_response: bool,
        attempt_count: u64,
        original_data_bytes: Option<u64>,
    },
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
    fn on_response_headers(&self, event: &ResponseHeaders) {
        self.0
            .lock()
            .unwrap()
            .push(RecordedAttemptEvent::ResponseHeaders {
                status: event.response.status,
                source: event.response.source,
            });
    }

    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        let reason = match event.reason {
            RequestFinishReason::Ended => "ended",
            RequestFinishReason::Failed { .. } => "failed",
            RequestFinishReason::ConsumerAbandoned => "consumer-abandoned",
            RequestFinishReason::ExecutionAbandoned => "execution-abandoned",
            RequestFinishReason::HandedOff => "handed-off",
        };
        self.0
            .lock()
            .unwrap()
            .push(RecordedAttemptEvent::RequestFinish {
                reason,
                has_response: event.response.is_some(),
                attempt_count: event.attempt_count,
                original_data_bytes: event.original_data_bytes,
            });
    }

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
                RetryBackoff::Sleep {
                    delay: Duration::from_millis(30),
                    end: Some(t0 + Duration::from_millis(30)),
                },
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

        // Sleep with `end: None` (overflow fallback) falls back to relative `delay`.
        let t_rel_start = FakeRuntime::now();
        rt.block_on(sleep_backoff::<FakeRuntime>(
            RetryBackoff::Sleep {
                delay: Duration::from_millis(15),
                end: None,
            },
            Some(&observer),
        ))
        .unwrap();
        assert_eq!(FakeRuntime::now(), t_rel_start + Duration::from_millis(15));
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Backoff {
                    delay: Duration::from_millis(15),
                    state: "started",
                },
                RecordedAttemptEvent::Backoff {
                    delay: Duration::from_millis(15),
                    state: "completed",
                },
            ]
        );
        assert_eq!(rt.pending_timers(), 0);
        events.lock().unwrap().clear();

        // Zero-delay Sleep (e.g. Retry-After already elapsed during cleanup) observes
        // Started + Completed immediately without arming a timer or reading the clock
        // (even with a future `end`, proving `if !delay.is_zero()` skips `DeadlineSleep`).
        let t_zero_start = FakeRuntime::now();
        let future_end = t_zero_start + Duration::from_secs(10);
        let reads_before = rt.mono_reads();
        {
            let mut fut = pin!(sleep_backoff::<FakeRuntime>(
                RetryBackoff::Sleep {
                    delay: Duration::ZERO,
                    end: Some(future_end),
                },
                Some(&observer),
            ));
            assert!(matches!(poll_once(fut.as_mut()), Poll::Ready(Ok(()))));
        }
        assert_eq!(rt.mono_reads(), reads_before);
        assert_eq!(FakeRuntime::now(), t_zero_start);
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Backoff {
                    delay: Duration::ZERO,
                    state: "started",
                },
                RecordedAttemptEvent::Backoff {
                    delay: Duration::ZERO,
                    state: "completed",
                },
            ]
        );
        assert_eq!(rt.pending_timers(), 0);
        events.lock().unwrap().clear();

        // Dropped mid-sleep -> Started + Cancelled, timer cleaned up.
        let t_drop_start = FakeRuntime::now();
        {
            let mut fut = pin!(sleep_backoff::<FakeRuntime>(
                RetryBackoff::Sleep {
                    delay: Duration::from_millis(45),
                    end: Some(t_drop_start + Duration::from_millis(45)),
                },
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
        events.lock().unwrap().clear();

        // DeadlineExceeded with zero remaining and zero delay fails immediately without
        // arming a timer or reading the clock (even with a future `end`).
        let t_zero_deadline = FakeRuntime::now();
        let future_zero_end = t_zero_deadline + Duration::from_secs(10);
        let reads_before = rt.mono_reads();
        {
            let mut fut = pin!(sleep_backoff::<FakeRuntime>(
                RetryBackoff::DeadlineExceeded {
                    delay: Duration::ZERO,
                    remaining: Duration::ZERO,
                    end: Some(future_zero_end),
                },
                Some(&observer),
            ));
            assert!(matches!(
                poll_once(fut.as_mut()),
                Poll::Ready(Err(AioductError::Timeout))
            ));
        }
        assert_eq!(rt.mono_reads(), reads_before);
        assert_eq!(FakeRuntime::now(), t_zero_deadline);
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Backoff {
                    delay: Duration::ZERO,
                    state: "started",
                },
                RecordedAttemptEvent::Backoff {
                    delay: Duration::ZERO,
                    state: "cancelled",
                },
            ]
        );
        assert_eq!(rt.pending_timers(), 0);
        events.lock().unwrap().clear();

        // DeadlineExceeded with non-zero delay and zero remaining (cleanup outlasted deadline
        // while Retry-After is still in the future) reports `delay`, cancels immediately, and
        // arms zero timers without reading the clock (even with a future `end`).
        let t_nonzero_zero_rem = FakeRuntime::now();
        let future_nonzero_end = t_nonzero_zero_rem + Duration::from_secs(10);
        let reads_before = rt.mono_reads();
        {
            let mut fut = pin!(sleep_backoff::<FakeRuntime>(
                RetryBackoff::DeadlineExceeded {
                    delay: Duration::from_secs(5),
                    remaining: Duration::ZERO,
                    end: Some(future_nonzero_end),
                },
                Some(&observer),
            ));
            assert!(matches!(
                poll_once(fut.as_mut()),
                Poll::Ready(Err(AioductError::Timeout))
            ));
        }
        assert_eq!(rt.mono_reads(), reads_before);
        assert_eq!(FakeRuntime::now(), t_nonzero_zero_rem);
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Backoff {
                    delay: Duration::from_secs(5),
                    state: "started",
                },
                RecordedAttemptEvent::Backoff {
                    delay: Duration::from_secs(5),
                    state: "cancelled",
                },
            ]
        );
        assert_eq!(rt.pending_timers(), 0);
        events.lock().unwrap().clear();

        // Non-ATTEMPT interest still sleeps for the requested virtual duration without events.
        let (acq_handle, acq_events) =
            test_observation_handle_with(Interest::CONNECTION_ACQUISITION);
        let acq_observer = acq_handle.attempt_observer().unwrap();
        let t_non_attempt = FakeRuntime::now();
        rt.block_on(sleep_backoff::<FakeRuntime>(
            RetryBackoff::Sleep {
                delay: Duration::from_millis(2),
                end: Some(t_non_attempt + Duration::from_millis(2)),
            },
            Some(&acq_observer),
        ))
        .unwrap();
        assert_eq!(FakeRuntime::now(), t_non_attempt + Duration::from_millis(2));
        assert!(acq_events.lock().unwrap().is_empty());
        assert_eq!(rt.pending_timers(), 0);

        // No observer still sleeps for the requested virtual duration.
        let t_unobserved = FakeRuntime::now();
        rt.block_on(sleep_backoff::<FakeRuntime>(
            RetryBackoff::Sleep {
                delay: Duration::from_millis(1),
                end: Some(t_unobserved + Duration::from_millis(1)),
            },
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

struct StubStream {
    response: &'static [u8],
    offset: usize,
    request_written: bool,
    read_waker: Option<Waker>,
}

impl StubStream {
    fn new(response: &'static [u8]) -> Self {
        Self {
            response,
            offset: 0,
            request_written: false,
            read_waker: None,
        }
    }
}

impl Read for StubStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.request_written {
            self.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let remaining = &self.response[self.offset..];
        if remaining.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let n = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..n]);
        self.offset += n;
        Poll::Ready(Ok(()))
    }
}

impl Write for StubStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.request_written = true;
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl SocketConfig for StubStream {
    fn set_keepalive(
        &self,
        _time: Duration,
        _interval: Option<Duration>,
        _retries: Option<u32>,
    ) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum StubConnectMode {
    Refused,
    Pending,
    Http1Response(&'static [u8]),
}

#[derive(Clone)]
struct StubConnector {
    mode: StubConnectMode,
    dials: Arc<Mutex<Vec<SocketAddr>>>,
}

impl StubConnector {
    fn new(mode: StubConnectMode) -> (Self, Arc<Mutex<Vec<SocketAddr>>>) {
        let dials = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                mode,
                dials: dials.clone(),
            },
            dials,
        )
    }

    async fn connect_impl(
        &self,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<TcpTransport<StubStream>> {
        self.dials.lock().unwrap().push(addr);
        match self.mode {
            StubConnectMode::Refused => TcpTransport::connected(
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "stub refused",
                )),
                lifetime,
            ),
            StubConnectMode::Pending => {
                lifetime.close_requested().await;
                TcpTransport::connected(
                    Err(io::Error::new(io::ErrorKind::Interrupted, "stub cancelled")),
                    lifetime,
                )
            }
            StubConnectMode::Http1Response(bytes) => {
                TcpTransport::connected(Ok(StubStream::new(bytes)), lifetime)
            }
        }
    }
}

impl ConnectorSend for StubConnector {
    type Stream = TcpTransport<StubStream>;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.connect_impl(addr, lifetime).await
    }
}

impl ConnectorLocal for StubConnector {
    type Stream = TcpTransport<StubStream>;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.connect_impl(addr, lifetime).await
    }
}

struct CountingObserver {
    begins: Arc<AtomicUsize>,
    events: Arc<Mutex<Vec<RecordedAttemptEvent>>>,
}

impl Observer for CountingObserver {
    type Context = ();
    type Observation = AttemptObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }

    fn begin(&self, _info: RequestInfo<'_>, _context: Option<()>) -> (Interest, Self::Observation) {
        self.begins.fetch_add(1, Ordering::Relaxed);
        (
            Interest::ATTEMPT
                | Interest::RESPONSE_HEADERS
                | Interest::REQUEST_FINISH
                | Interest::RESPONSE_BODY_BYTES,
            AttemptObservation(self.events.clone()),
        )
    }
}

struct StubEngineHarness<R, M: ExecutionMode> {
    engine: HttpEngine<R, StubConnector, CountingObserver, M>,
    dials: Arc<Mutex<Vec<SocketAddr>>>,
    begins: Arc<AtomicUsize>,
    events: Arc<Mutex<Vec<RecordedAttemptEvent>>>,
}

fn build_stub_engine<R, M>(
    mode: StubConnectMode,
    cache: Option<HttpCache>,
) -> StubEngineHarness<R, M>
where
    M: EngineMode<R, StubConnector, CountingObserver>,
{
    let (connector, dials) = StubConnector::new(mode);
    let begins = Arc::new(AtomicUsize::new(0));
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut builder = HttpEngineBuilder::<R, _, _, M>::new(connector).observer(CountingObserver {
        begins: begins.clone(),
        events: events.clone(),
    });
    if let Some(cache) = cache {
        builder = builder.system_cache(cache);
    }
    #[cfg(feature = "rustls")]
    let builder = builder.danger_accept_invalid_certs();
    StubEngineHarness {
        engine: builder.build().unwrap(),
        dials,
        begins,
        events,
    }
}

#[test]
fn unified_request_driver_preserves_send_and_accepts_local_modes() {
    fn assert_send<F: Future + Send>(_fut: F) {}
    fn assert_future<F: Future>(_fut: F) {}
    fn assert_same_type<T>(_value: T) {}

    #[allow(dead_code)]
    fn check_send_mode<'a, 'b, 'f, R: RuntimePoll, C: ConnectorSend, O: Observer>(
        requests: [RequestBuilder<'a, R, C, O, SendMode>; 5],
        engine: &HttpEngine<R, C, O, SendMode>,
        config: RetryConfig,
        counter: Option<RequestAttemptCounter>,
        observer: Option<AttemptObserver>,
        attempts: [&'b mut u32; 4],
    ) where
        'a: 'f,
        'b: 'f,
    {
        let [request, request2, request3, request4, request5] = requests;
        let [attempt1, attempt2, attempt3, attempt4] = attempts;
        assert_send(request.send());
        assert_send(request2.send_inner(Some(attempt1)));
        assert_send(request3.send_once(counter.clone(), observer.clone()));
        assert_send(request4.send_with_retry(
            config.clone(),
            counter.clone(),
            observer.clone(),
            Some(attempt2),
        ));
        // Pin exact dyn Future + Send type erasure for SendMode (recursion-limit firewall).
        let erased: Pin<
            Box<dyn Future<Output = Result<PendingResponse<SendMode>, AioductError>> + Send + 'f>,
        > = <SendMode as RequestMode<R, C, O>>::dispatch(
            request5,
            Some(config),
            counter,
            observer,
            Some(attempt3),
        );
        assert_same_type::<<SendMode as RequestMode<R, C, O>>::DispatchFuture<'f>>(erased);
        // Literally exercise `'b: 'local` (local engine borrow outlived by `attempt4`).
        let local_engine = engine.clone();
        let local_request = local_engine.get("http://example.test/").unwrap();
        assert_send(local_request.send_inner(Some(attempt4)));
    }

    #[allow(dead_code)]
    fn check_local_mode<'a, 'b, 'f, R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer>(
        requests: [RequestBuilder<'a, R, C, O, LocalMode>; 5],
        engine: &HttpEngine<R, C, O, LocalMode>,
        config: RetryConfig,
        counter: Option<RequestAttemptCounter>,
        observer: Option<AttemptObserver>,
        attempts: [&'b mut u32; 4],
    ) where
        'a: 'f,
        'b: 'f,
    {
        let [request, request2, request3, request4, request5] = requests;
        let [attempt1, attempt2, attempt3, attempt4] = attempts;
        assert_future(request.send());
        assert_future(request2.send_inner(Some(attempt1)));
        assert_future(request3.send_once(counter.clone(), observer.clone()));
        assert_future(request4.send_with_retry(
            config.clone(),
            counter.clone(),
            observer.clone(),
            Some(attempt2),
        ));
        let erased: Pin<
            Box<dyn Future<Output = Result<PendingResponse<LocalMode>, AioductError>> + 'f>,
        > = <LocalMode as RequestMode<R, C, O>>::dispatch(
            request5,
            Some(config),
            counter,
            observer,
            Some(attempt3),
        );
        assert_same_type::<<LocalMode as RequestMode<R, C, O>>::DispatchFuture<'f>>(erased);
        let local_engine = engine.clone();
        let local_request = local_engine.get("http://example.test/").unwrap();
        assert_future(local_request.send_inner(Some(attempt4)));
    }
}

#[test]
fn send_inner_short_circuits_builder_error_without_observing_or_dialing() {
    let url = "http://example.test/invalid-header";

    async fn run<R, M>(url: &str)
    where
        R: RuntimeCompletion,
        M: RequestMode<R, StubConnector, CountingObserver>
            + EngineMode<R, StubConnector, CountingObserver>,
    {
        let h = build_stub_engine::<R, M>(StubConnectMode::Refused, None);
        let err = h
            .engine
            .get(url)
            .unwrap()
            .bearer_auth("bad\nval")
            .send_inner(None)
            .await
            .unwrap_err();
        assert!(
            matches!(err.inner(), Some(AioductError::InvalidHeader(_))),
            "expected InvalidHeader, got {err:?}"
        );
        assert_eq!(err.url().map(Uri::to_string).as_deref(), Some(url));
        assert_eq!(h.begins.load(Ordering::Relaxed), 0);
        assert!(h.dials.lock().unwrap().is_empty());
        assert!(h.events.lock().unwrap().is_empty());
    }

    FakeRuntime::enter(|rt| rt.block_on(run::<FakeRuntime, SendMode>(url)));
    FakeLocalRuntime::enter(|rt| rt.block_on(run::<FakeLocalRuntime, LocalMode>(url)));
}

#[test]
fn send_inner_without_retry_applies_virtual_timeout_and_wraps_url_in_both_modes() {
    let forced: SocketAddr = "192.0.2.77:80".parse().unwrap();
    let url = "http://example.test/timeout";

    fn run<R, M>(rt: &FakeHandle, url: &str, forced: SocketAddr)
    where
        R: RuntimeCompletion,
        M: RequestMode<R, StubConnector, CountingObserver>
            + EngineMode<R, StubConnector, CountingObserver>,
    {
        let h = build_stub_engine::<R, M>(StubConnectMode::Pending, None);
        let err = {
            let mut fut = pin!(
                h.engine
                    .get(url)
                    .unwrap()
                    .force_addr(forced)
                    .timeout(Duration::from_millis(50))
                    .send_inner(None)
            );
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert_eq!(*h.dials.lock().unwrap(), vec![forced]);
            rt.advance(Duration::from_millis(50));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected timeout error");
            };
            err
        };
        rt.run_until_stalled();
        assert!(err.is_timeout());
        assert_eq!(err.url().map(Uri::to_string).as_deref(), Some(url));
        assert_eq!(h.begins.load(Ordering::Relaxed), 1);
        assert_eq!(
            *h.events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Failed(1),
                RecordedAttemptEvent::RequestFinish {
                    reason: "failed",
                    has_response: false,
                    attempt_count: 1,
                    original_data_bytes: None,
                },
            ]
        );
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(|rt| run::<FakeRuntime, SendMode>(rt, url, forced));
    FakeLocalRuntime::enter(|rt| run::<FakeLocalRuntime, LocalMode>(rt, url, forced));
}

#[test]
fn send_inner_with_retry_advances_part_attempt_and_backoff_in_both_modes() {
    const BACKOFF: Duration = Duration::from_millis(20);
    let forced: SocketAddr = "192.0.2.88:80".parse().unwrap();
    let url = "http://example.test/retry";
    let retry = RetryConfig::default()
        .max_retries(2)
        .initial_backoff(BACKOFF)
        .max_backoff(BACKOFF);

    fn run<R, M>(rt: &FakeHandle, url: &str, forced: SocketAddr, retry: RetryConfig)
    where
        R: RuntimeCompletion,
        M: RequestMode<R, StubConnector, CountingObserver>
            + EngineMode<R, StubConnector, CountingObserver>,
    {
        let h = build_stub_engine::<R, M>(StubConnectMode::Refused, None);
        let mut part_attempt = 0_u32;
        let err = {
            let mut fut = pin!(
                h.engine
                    .get(url)
                    .unwrap()
                    .force_addr(forced)
                    .retry(retry.clone())
                    .send_inner(Some(&mut part_attempt))
            );
            // Attempt 1 fails immediately -> schedules backoff 1.
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert_eq!(h.dials.lock().unwrap().len(), 1);
            // Backoff 1 expires -> attempt 2 fails -> schedules backoff 2.
            assert_eq!(rt.advance_to_next_timer(), Some(BACKOFF));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert_eq!(h.dials.lock().unwrap().len(), 2);
            // Backoff 2 expires -> attempt 3 exhausts retries.
            assert_eq!(rt.advance_to_next_timer(), Some(BACKOFF));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected exhausted retry error");
            };
            err
        };
        assert!(err.is_connect(), "expected connect error, got {err:?}");
        assert_eq!(err.url().map(Uri::to_string).as_deref(), Some(url));
        assert_eq!(part_attempt, 2);
        assert_eq!(rt.elapsed(), Duration::from_millis(40));
        assert_eq!(h.begins.load(Ordering::Relaxed), 1);
        assert_eq!(h.dials.lock().unwrap().len(), 3);
        assert_eq!(
            *h.events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Failed(1),
                RecordedAttemptEvent::RetryScheduledError(1, 2),
                RecordedAttemptEvent::Backoff {
                    delay: BACKOFF,
                    state: "started",
                },
                RecordedAttemptEvent::Backoff {
                    delay: BACKOFF,
                    state: "completed",
                },
                RecordedAttemptEvent::Failed(2),
                RecordedAttemptEvent::RetryScheduledError(2, 3),
                RecordedAttemptEvent::Backoff {
                    delay: BACKOFF,
                    state: "started",
                },
                RecordedAttemptEvent::Backoff {
                    delay: BACKOFF,
                    state: "completed",
                },
                RecordedAttemptEvent::Failed(3),
                RecordedAttemptEvent::RequestFinish {
                    reason: "failed",
                    has_response: false,
                    attempt_count: 3,
                    original_data_bytes: None,
                },
            ]
        );
        assert_eq!(rt.pending_timers(), 0);

        // Non-zero incoming `part_attempt = 1` with `max_retries(2)` shares the budget:
        // runs only 2 dials and 1 backoff before stopping at `part_attempt == 2`.
        h.dials.lock().unwrap().clear();
        h.events.lock().unwrap().clear();
        let mut resumed_attempt = 1_u32;
        let err = {
            let mut fut = pin!(
                h.engine
                    .get(url)
                    .unwrap()
                    .force_addr(forced)
                    .retry(retry)
                    .send_inner(Some(&mut resumed_attempt))
            );
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert_eq!(h.dials.lock().unwrap().len(), 1);
            assert_eq!(rt.advance_to_next_timer(), Some(BACKOFF));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected exhausted resumed retry error");
            };
            err
        };
        assert!(err.is_connect(), "expected connect error, got {err:?}");
        assert_eq!(resumed_attempt, 2);
        assert_eq!(h.dials.lock().unwrap().len(), 2);
        assert_eq!(
            *h.events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Failed(1),
                RecordedAttemptEvent::RetryScheduledError(1, 2),
                RecordedAttemptEvent::Backoff {
                    delay: BACKOFF,
                    state: "started",
                },
                RecordedAttemptEvent::Backoff {
                    delay: BACKOFF,
                    state: "completed",
                },
                RecordedAttemptEvent::Failed(2),
                RecordedAttemptEvent::RequestFinish {
                    reason: "failed",
                    has_response: false,
                    attempt_count: 2,
                    original_data_bytes: None,
                },
            ]
        );
        assert_eq!(rt.pending_timers(), 0);
    }

    FakeRuntime::enter(|rt| run::<FakeRuntime, SendMode>(rt, url, forced, retry.clone()));
    FakeLocalRuntime::enter(|rt| run::<FakeLocalRuntime, LocalMode>(rt, url, forced, retry));
}

#[test]
fn send_inner_serves_fresh_cache_hit_and_finalizes_cached_wire_response_in_both_modes() {
    let forced: SocketAddr = "192.0.2.91:80".parse().unwrap();
    let cache_url = "http://example.test/fresh-cache";
    let wire_url = "http://example.test/wire-cache";
    let no_store_url = "http://example.test/no-store";
    const WIRE_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nCache-Control: max-age=60\r\nConnection: close\r\n\r\ncached-wire";
    const NO_STORE_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nno-store";

    fn run<R, M>(
        rt: &FakeHandle,
        cache_url: &str,
        wire_url: &str,
        no_store_url: &str,
        forced: SocketAddr,
    ) where
        R: RuntimeCompletion,
        M: RequestMode<R, StubConnector, CountingObserver>
            + EngineMode<R, StubConnector, CountingObserver>,
    {
        // 1. Fresh HttpCache hit (`pending.processing == None`, `buffered == false`):
        // RequestFinish is deferred until the caller consumes the response body.
        let cache = HttpCache::new();
        let mut stored_headers = HeaderMap::new();
        stored_headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
        cache.store(
            &Method::GET,
            &cache_url.parse().unwrap(),
            StatusCode::OK,
            &stored_headers,
            &Bytes::from_static(b"fresh-cached"),
            &HeaderMap::new(),
        );
        let h =
            build_stub_engine::<R, M>(StubConnectMode::Http1Response(WIRE_RESPONSE), Some(cache));
        let resp = rt
            .block_on(h.engine.get(cache_url).unwrap().send_inner(None))
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(h.dials.lock().unwrap().is_empty());
        assert_eq!(
            *h.events.lock().unwrap(),
            vec![RecordedAttemptEvent::ResponseHeaders {
                status: StatusCode::OK,
                source: ResponseSource::CacheHit,
            }]
        );
        let body = rt.block_on(resp.bytes()).unwrap();
        assert_eq!(body, Bytes::from_static(b"fresh-cached"));
        assert_eq!(
            *h.events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::ResponseHeaders {
                    status: StatusCode::OK,
                    source: ResponseSource::CacheHit,
                },
                RecordedAttemptEvent::RequestFinish {
                    reason: "ended",
                    has_response: true,
                    attempt_count: 0,
                    original_data_bytes: Some(12),
                },
            ]
        );

        // 2. Cacheable wire response (`pending.processing == Some(...)`, `buffered == true`):
        // `finish_ended()` fires eagerly inside `send_inner` BEFORE `resp.bytes()`, and
        // consuming `resp.bytes()` must not emit a duplicate `RequestFinish`.
        h.events.lock().unwrap().clear();
        let resp = rt
            .block_on(
                h.engine
                    .get(wire_url)
                    .unwrap()
                    .force_addr(forced)
                    .send_inner(None),
            )
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(*h.dials.lock().unwrap(), vec![forced]);
        assert_eq!(
            *h.events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::ResponseHeaders {
                    status: StatusCode::OK,
                    source: ResponseSource::Transport,
                },
                RecordedAttemptEvent::RequestFinish {
                    reason: "ended",
                    has_response: true,
                    attempt_count: 1,
                    original_data_bytes: Some(11),
                },
            ]
        );
        let body = rt.block_on(resp.bytes()).unwrap();
        assert_eq!(body, Bytes::from_static(b"cached-wire"));
        assert_eq!(h.events.lock().unwrap().len(), 2);

        // 3. Follow-up GET to `wire_url` via public `RequestBuilder::send()` hits `HttpCache`
        // with zero additional dials, exercising `EngineModeSealed::send_request` in both modes.
        h.events.lock().unwrap().clear();
        let cached_resp = rt
            .block_on(h.engine.get(wire_url).unwrap().force_addr(forced).send())
            .unwrap();
        let cached_body = rt.block_on(cached_resp.bytes()).unwrap();
        assert_eq!(cached_body, Bytes::from_static(b"cached-wire"));
        assert_eq!(h.dials.lock().unwrap().len(), 1);
        assert_eq!(
            *h.events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::ResponseHeaders {
                    status: StatusCode::OK,
                    source: ResponseSource::CacheHit,
                },
                RecordedAttemptEvent::RequestFinish {
                    reason: "ended",
                    has_response: true,
                    attempt_count: 0,
                    original_data_bytes: Some(11),
                },
            ]
        );

        // 4. Non-cacheable wire response with `HttpCache` present (`pending.processing == Some(...)`,
        // `buffered == false`): `RequestFinish` stays deferred until `resp.bytes()` reaches EOF.
        let no_store_harness = build_stub_engine::<R, M>(
            StubConnectMode::Http1Response(NO_STORE_RESPONSE),
            Some(HttpCache::new()),
        );
        let resp = rt
            .block_on(
                no_store_harness
                    .engine
                    .get(no_store_url)
                    .unwrap()
                    .force_addr(forced)
                    .send_inner(None),
            )
            .unwrap();
        assert_eq!(
            *no_store_harness.events.lock().unwrap(),
            vec![RecordedAttemptEvent::ResponseHeaders {
                status: StatusCode::OK,
                source: ResponseSource::Transport,
            }]
        );
        let body = rt.block_on(resp.bytes()).unwrap();
        assert_eq!(body, Bytes::from_static(b"no-store"));
        assert_eq!(
            *no_store_harness.events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::ResponseHeaders {
                    status: StatusCode::OK,
                    source: ResponseSource::Transport,
                },
                RecordedAttemptEvent::RequestFinish {
                    reason: "ended",
                    has_response: true,
                    attempt_count: 1,
                    original_data_bytes: Some(8),
                },
            ]
        );
        drop(no_store_harness);
        drop(h);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(|rt| {
        run::<FakeRuntime, SendMode>(rt, cache_url, wire_url, no_store_url, forced)
    });
    FakeLocalRuntime::enter(|rt| {
        run::<FakeLocalRuntime, LocalMode>(rt, cache_url, wire_url, no_store_url, forced)
    });
}

#[test]
fn send_inner_reports_failure_on_truncated_cacheable_response_in_both_modes() {
    let forced: SocketAddr = "192.0.2.93:80".parse().unwrap();
    let url = "http://example.test/truncated";
    const TRUNCATED_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nCache-Control: max-age=60\r\nConnection: close\r\n\r\nshort";

    fn run<R, M>(rt: &FakeHandle, url: &str, forced: SocketAddr)
    where
        R: RuntimeCompletion,
        M: RequestMode<R, StubConnector, CountingObserver>
            + EngineMode<R, StubConnector, CountingObserver>,
    {
        let cache = HttpCache::new();
        let h = build_stub_engine::<R, M>(
            StubConnectMode::Http1Response(TRUNCATED_RESPONSE),
            Some(cache.clone()),
        );
        let err = rt
            .block_on(
                h.engine
                    .get(url)
                    .unwrap()
                    .force_addr(forced)
                    .send_inner(None),
            )
            .unwrap_err();
        rt.run_until_stalled();
        assert!(
            matches!(
                err.http_protocol(),
                Some(crate::HttpProtocolError::Io {
                    kind: io::ErrorKind::UnexpectedEof,
                    ..
                })
            ),
            "expected truncated HTTP body UnexpectedEof error, got {err:?}"
        );
        assert_eq!(err.url().map(Uri::to_string).as_deref(), Some(url));
        assert_eq!(*h.dials.lock().unwrap(), vec![forced]);
        assert_eq!(
            *h.events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::ResponseHeaders {
                    status: StatusCode::OK,
                    source: ResponseSource::Transport,
                },
                RecordedAttemptEvent::RequestFinish {
                    reason: "failed",
                    has_response: true,
                    attempt_count: 1,
                    original_data_bytes: Some(5),
                },
            ]
        );
        // A failed cache buffering attempt must not populate the cache.
        assert!(cache.is_empty());
        // Drop the engine so the pool's idle reaper exits cleanly as well.
        drop(h);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(|rt| run::<FakeRuntime, SendMode>(rt, url, forced));
    FakeLocalRuntime::enter(|rt| run::<FakeLocalRuntime, LocalMode>(rt, url, forced));
}

#[test]
fn send_inner_drop_mid_backoff_and_mid_dispatch_preserve_cancellation_order_in_both_modes() {
    const BACKOFF: Duration = Duration::from_millis(20);
    let forced: SocketAddr = "192.0.2.92:80".parse().unwrap();
    let backoff_url = "http://example.test/cancel-backoff";
    let dispatch_url = "http://example.test/cancel-dispatch";
    let retry = RetryConfig::default()
        .max_retries(2)
        .initial_backoff(BACKOFF)
        .max_backoff(BACKOFF);

    fn run<R, M>(
        rt: &FakeHandle,
        backoff_url: &str,
        dispatch_url: &str,
        forced: SocketAddr,
        retry: RetryConfig,
    ) where
        R: RuntimeCompletion,
        M: RequestMode<R, StubConnector, CountingObserver>
            + EngineMode<R, StubConnector, CountingObserver>,
    {
        // 1. Dropping mid-backoff cancels backoff strictly before RequestFinish(ExecutionAbandoned).
        let h = build_stub_engine::<R, M>(StubConnectMode::Refused, None);
        {
            let mut fut = pin!(
                h.engine
                    .get(backoff_url)
                    .unwrap()
                    .force_addr(forced)
                    .retry(retry)
                    .send_inner(None)
            );
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert_eq!(h.dials.lock().unwrap().len(), 1);
            assert_eq!(rt.pending_timers(), 1);
        }
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
        assert_eq!(
            *h.events.lock().unwrap(),
            vec![
                RecordedAttemptEvent::Failed(1),
                RecordedAttemptEvent::RetryScheduledError(1, 2),
                RecordedAttemptEvent::Backoff {
                    delay: BACKOFF,
                    state: "started",
                },
                RecordedAttemptEvent::Backoff {
                    delay: BACKOFF,
                    state: "cancelled",
                },
                RecordedAttemptEvent::RequestFinish {
                    reason: "execution-abandoned",
                    has_response: false,
                    attempt_count: 1,
                    original_data_bytes: None,
                },
            ]
        );

        // 2. Dropping mid-dispatch cancels the supervised connect cleanly without AttemptEvent::Failed.
        let h = build_stub_engine::<R, M>(StubConnectMode::Pending, None);
        {
            let mut fut = pin!(
                h.engine
                    .get(dispatch_url)
                    .unwrap()
                    .force_addr(forced)
                    .send_inner(None)
            );
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert_eq!(*h.dials.lock().unwrap(), vec![forced]);
        }
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
        assert_eq!(
            *h.events.lock().unwrap(),
            vec![RecordedAttemptEvent::RequestFinish {
                reason: "execution-abandoned",
                has_response: false,
                attempt_count: 1,
                original_data_bytes: None,
            }]
        );
    }

    FakeRuntime::enter(|rt| {
        run::<FakeRuntime, SendMode>(rt, backoff_url, dispatch_url, forced, retry.clone())
    });
    FakeLocalRuntime::enter(|rt| {
        run::<FakeLocalRuntime, LocalMode>(rt, backoff_url, dispatch_url, forced, retry)
    });
}

#[test]
fn send_inner_anchors_retry_after_at_received_at_and_keeps_backoff_after_cleanup_in_both_modes() {
    struct SequenceStream {
        responses: Arc<Mutex<VecDeque<&'static [u8]>>>,
        request_times: Arc<Mutex<Vec<Instant>>>,
        clock: FakeClock,
        keep_alive: bool,
        sent_response: bool,
        current: Bytes,
        write_buf: Vec<u8>,
        read_waker: Option<Waker>,
    }

    impl Read for SequenceStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            mut buf: ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            if self.current.is_empty() {
                if !self.keep_alive && self.sent_response {
                    return Poll::Ready(Ok(()));
                }
                self.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = self.current.len().min(buf.remaining());
            let chunk = self.current.split_to(n);
            buf.put_slice(&chunk);
            Poll::Ready(Ok(()))
        }
    }

    impl Write for SequenceStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_buf.extend_from_slice(buf);
            if let Some(pos) = self.write_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                self.write_buf.drain(..pos + 4);
                self.request_times.lock().unwrap().push(self.clock.now());
                let next = self
                    .responses
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("scripted response");
                self.current = Bytes::from_static(next);
                self.sent_response = true;
                if let Some(waker) = self.read_waker.take() {
                    waker.wake();
                }
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SocketConfig for SequenceStream {
        fn set_keepalive(
            &self,
            _time: Duration,
            _interval: Option<Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct ScriptedSequenceConnector {
        responses: Arc<Mutex<VecDeque<&'static [u8]>>>,
        dial_times: Arc<Mutex<Vec<Instant>>>,
        request_times: Arc<Mutex<Vec<Instant>>>,
        clock: FakeClock,
        keep_alive: bool,
    }

    impl ScriptedSequenceConnector {
        async fn connect_impl(
            &self,
            _addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<TcpTransport<SequenceStream>> {
            self.dial_times.lock().unwrap().push(self.clock.now());
            TcpTransport::connected(
                Ok(SequenceStream {
                    responses: Arc::clone(&self.responses),
                    request_times: Arc::clone(&self.request_times),
                    clock: self.clock.clone(),
                    keep_alive: self.keep_alive,
                    sent_response: false,
                    current: Bytes::new(),
                    write_buf: Vec::new(),
                    read_waker: None,
                }),
                lifetime,
            )
        }
    }

    impl ConnectorSend for ScriptedSequenceConnector {
        type Stream = TcpTransport<SequenceStream>;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.connect_impl(addr, lifetime).await
        }
    }

    impl ConnectorLocal for ScriptedSequenceConnector {
        type Stream = TcpTransport<SequenceStream>;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.connect_impl(addr, lifetime).await
        }
    }

    struct AdvancingObserver {
        clock: FakeClock,
        cleanup_advance: Duration,
        cleanup_wall_jump: Duration,
        backoff_start_advance: Duration,
        events: Arc<Mutex<Vec<RecordedAttemptEvent>>>,
    }

    struct AdvancingObservation {
        clock: FakeClock,
        cleanup_advance: Duration,
        cleanup_wall_jump: Duration,
        backoff_start_advance: Duration,
        inner: AttemptObservation,
    }

    impl Observer for AdvancingObserver {
        type Context = ();
        type Observation = AdvancingObservation;
        type ConnectionObservation = NoopConnectionObservation;

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (
                Interest::ATTEMPT | Interest::RESPONSE_HEADERS | Interest::REQUEST_FINISH,
                AdvancingObservation {
                    clock: self.clock.clone(),
                    cleanup_advance: self.cleanup_advance,
                    cleanup_wall_jump: self.cleanup_wall_jump,
                    backoff_start_advance: self.backoff_start_advance,
                    inner: AttemptObservation(Arc::clone(&self.events)),
                },
            )
        }
    }

    impl RequestObservation for AdvancingObservation {
        fn on_response_headers(&self, event: &ResponseHeaders) {
            self.inner.on_response_headers(event);
        }

        fn on_request_finish(&self, event: &RequestFinish<'_>) {
            self.inner.on_request_finish(event);
        }

        fn on_attempt(&self, event: &AttemptEvent<'_>) {
            self.inner.on_attempt(event);
            match event {
                AttemptEvent::Cleanup { .. } => {
                    if !self.cleanup_advance.is_zero() {
                        self.clock.advance(self.cleanup_advance);
                    }
                    if !self.cleanup_wall_jump.is_zero() {
                        self.clock.advance_system_time(self.cleanup_wall_jump);
                    }
                }
                AttemptEvent::Backoff {
                    state: BackoffState::Started,
                    ..
                } if !self.backoff_start_advance.is_zero() => {
                    self.clock.advance(self.backoff_start_advance);
                }
                _ => {}
            }
        }
    }

    fn run_case<R, M>(
        rt: &FakeHandle,
        responses: [&'static [u8]; 2],
        retry: RetryConfig,
        cleanup_advance: Duration,
        cleanup_wall_jump: Duration,
        backoff_start_advance: Duration,
        reuse_connections: bool,
    ) -> (Vec<Instant>, Vec<Instant>, Vec<RecordedAttemptEvent>)
    where
        R: RuntimeCompletion,
        M: RequestMode<R, ScriptedSequenceConnector, AdvancingObserver>
            + EngineMode<R, ScriptedSequenceConnector, AdvancingObserver>,
    {
        let dial_times = Arc::new(Mutex::new(Vec::new()));
        let request_times = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let connector = ScriptedSequenceConnector {
            responses: Arc::new(Mutex::new(responses.into_iter().collect())),
            dial_times: Arc::clone(&dial_times),
            request_times: Arc::clone(&request_times),
            clock: rt.clock(),
            keep_alive: reuse_connections,
        };
        let observer = AdvancingObserver {
            clock: rt.clock(),
            cleanup_advance,
            cleanup_wall_jump,
            backoff_start_advance,
            events: Arc::clone(&events),
        };
        let mut builder = HttpEngineBuilder::<R, _, _, M>::new(connector).observer(observer);
        if !reuse_connections {
            builder = builder.no_connection_reuse();
        }
        let engine = builder.build().unwrap();
        let forced: SocketAddr = "192.0.2.95:80".parse().unwrap();

        let resp = rt
            .block_on(
                engine
                    .get("http://example.test/retry-after-anchor")
                    .unwrap()
                    .force_addr(forced)
                    .retry(retry)
                    .send_inner(None),
            )
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            rt.block_on(resp.bytes()).unwrap(),
            Bytes::from_static(b"ok")
        );
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);

        let dials = dial_times.lock().unwrap().clone();
        let reqs = request_times.lock().unwrap().clone();
        let recorded = events.lock().unwrap().clone();
        (dials, reqs, recorded)
    }

    fn expected_retry_sequence(backoff_delay: Duration) -> Vec<RecordedAttemptEvent> {
        vec![
            RecordedAttemptEvent::ResponseDisposition(1, StatusCode::SERVICE_UNAVAILABLE, "retry"),
            RecordedAttemptEvent::RetryScheduledStatus(1, 2, StatusCode::SERVICE_UNAVAILABLE),
            RecordedAttemptEvent::CleanupStarted(1),
            RecordedAttemptEvent::Cleanup(1, "stopped", None),
            RecordedAttemptEvent::Backoff {
                delay: backoff_delay,
                state: "started",
            },
            RecordedAttemptEvent::Backoff {
                delay: backoff_delay,
                state: "completed",
            },
            RecordedAttemptEvent::ResponseHeaders {
                status: StatusCode::OK,
                source: ResponseSource::Transport,
            },
            RecordedAttemptEvent::RequestFinish {
                reason: "ended",
                has_response: true,
                attempt_count: 2,
                original_data_bytes: None,
            },
        ]
    }

    fn run_all<R, M>(rt: &FakeHandle)
    where
        R: RuntimeCompletion,
        M: RequestMode<R, ScriptedSequenceConnector, AdvancingObserver>
            + EngineMode<R, ScriptedSequenceConnector, AdvancingObserver>,
    {
        let retry_503_ra_5 = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let retry_503_ra_2 = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let retry_503_ra_date = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: Fri, 11 Dec 2026 00:00:10 GMT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let retry_503_plain =
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let retry_503_keepalive = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
        let ok_200 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let ok_200_keepalive =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";

        // 1. Retry-After: 5 with 2s cleanup + 1s Backoff(Started) callback:
        //    - Observer sees exact sequence with remaining wait = 3s after cleanup.
        //    - Attempt 2 dials at exact received_at + 5s (not 7s or 8s).
        let (dials, reqs, events) = run_case::<R, M>(
            rt,
            [retry_503_ra_5, ok_200],
            RetryConfig::default()
                .max_retries(1)
                .initial_backoff(Duration::from_secs(60)),
            Duration::from_secs(2),
            Duration::ZERO,
            Duration::from_secs(1),
            false,
        );
        assert_eq!(dials.len(), 2);
        assert_eq!(reqs.len(), 2);
        assert_eq!(dials[1].duration_since(dials[0]), Duration::from_secs(5));
        assert_eq!(events, expected_retry_sequence(Duration::from_secs(3)));

        // 2. Retry-After: 2 with 3s cleanup (already elapsed):
        //    - Observer sees remaining wait = 0s, completes immediately without sleeping.
        //    - Attempt 2 dials at received_at + 3s (exact end of cleanup).
        let (dials, reqs, events) = run_case::<R, M>(
            rt,
            [retry_503_ra_2, ok_200],
            RetryConfig::default()
                .max_retries(1)
                .initial_backoff(Duration::from_secs(60)),
            Duration::from_secs(3),
            Duration::ZERO,
            Duration::ZERO,
            false,
        );
        assert_eq!(dials.len(), 2);
        assert_eq!(reqs.len(), 2);
        assert_eq!(dials[1].duration_since(dials[0]), Duration::from_secs(3));
        assert_eq!(events, expected_retry_sequence(Duration::ZERO));

        // 3. HTTP-date Retry-After with 3s cleanup + NTP wall jump during cleanup + 1s Backoff(Started):
        //    - Wall anchor 2026-12-11T00:00:00Z -> target 00:00:10Z (10s).
        //    - Cleanup takes 3s + wall jumps +500s -> observer sees remaining wait = 7s,
        //      and attempt 2 dials at exact received_at + 10s (immune to wall jump during cleanup).
        rt.set_system_time(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_947_200));
        let (dials, reqs, events) = run_case::<R, M>(
            rt,
            [retry_503_ra_date, ok_200],
            RetryConfig::default()
                .max_retries(1)
                .initial_backoff(Duration::from_secs(60)),
            Duration::from_secs(3),
            Duration::from_secs(500),
            Duration::from_secs(1),
            false,
        );
        assert_eq!(dials.len(), 2);
        assert_eq!(reqs.len(), 2);
        assert_eq!(dials[1].duration_since(dials[0]), Duration::from_secs(10));
        assert_eq!(events, expected_retry_sequence(Duration::from_secs(7)));

        // 4. Configured exponential backoff (no Retry-After) with 2s cleanup:
        //    - Configured backoff starts AFTER cleanup: observer sees full 5s,
        //      and attempt 2 dials at received_at + 2s + 5s = 7s.
        let (dials, reqs, events) = run_case::<R, M>(
            rt,
            [retry_503_plain, ok_200],
            RetryConfig::default()
                .max_retries(1)
                .initial_backoff(Duration::from_secs(5)),
            Duration::from_secs(2),
            Duration::ZERO,
            Duration::ZERO,
            false,
        );
        assert_eq!(dials.len(), 2);
        assert_eq!(reqs.len(), 2);
        assert_eq!(dials[1].duration_since(dials[0]), Duration::from_secs(7));
        assert_eq!(events, expected_retry_sequence(Duration::from_secs(5)));

        // 5. Default HTTP/1.1 keep-alive empty-body 503 with Retry-After: 5 reuses the
        //    same H1 connection across retry (`dials.len() == 1`, `reqs.len() == 2`):
        //    - Observer sees remaining wait = 3s after 2s cleanup, and attempt 2 writes
        //      on the reused connection at exact received_at + 5s.
        let (dials, reqs, events) = run_case::<R, M>(
            rt,
            [retry_503_keepalive, ok_200_keepalive],
            RetryConfig::default()
                .max_retries(1)
                .initial_backoff(Duration::from_secs(60)),
            Duration::from_secs(2),
            Duration::ZERO,
            Duration::ZERO,
            true,
        );
        assert_eq!(
            dials.len(),
            1,
            "keep-alive retry must reuse the H1 connection"
        );
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[1].duration_since(reqs[0]), Duration::from_secs(5));
        assert_eq!(events, expected_retry_sequence(Duration::from_secs(3)));

        // 6. Coalesced 421 recovery through RetryMachine + sleep_backoff:
        //    6a) retry_at (T0 + 8s) < deadline (T0 + 10s) after 3s cleanup succeeds at T0 + 8s
        //        and emits Backoff(3s, Started -> Completed).
        //    6b) retry_at (T0 + 10s) == deadline (T0 + 10s) after 3s cleanup times out at T0 + 10s
        //        and emits Backoff(5s, Started -> Cancelled).
        {
            let alias = Arc::new(RejectedAlias::for_test("alt.example"));
            let record_snapshot = |machine: &RetryMachine<M>| {
                let uri: Uri = "https://example.test/421".parse().unwrap();
                let req = http::Request::builder()
                    .method(Method::POST)
                    .uri("/421")
                    .version(http::Version::HTTP_11)
                    .body(http_body_util::Full::new(Bytes::new()))
                    .unwrap();
                let snapshot = FinalizedRequestSnapshot::capture(
                    &req,
                    &uri,
                    None,
                    None,
                    BodyReplayability::Empty,
                    FinalizedCacheState::new(None, None, HeaderMap::new()),
                    None,
                )
                .unwrap();
                machine
                    .finalized_request()
                    .lock()
                    .unwrap()
                    .record_finalized(Method::POST, BodyReplayability::Empty, Some(snapshot));
            };

            // 6a: succeeds before deadline.
            let (handle_ok, ok_events) = test_observation_handle();
            let obs_ok = handle_ok.attempt_observer().unwrap();
            let mut machine_ok = RetryMachine::<M>::with_clocks(
                R::now,
                R::system_time,
                &Method::POST,
                None,
                RetryConfig::default().max_retries(2),
                None,
                Some(Duration::from_secs(10)),
                0,
            );
            record_snapshot(&machine_ok);
            let t0 = R::now();
            let attempt0 = machine_ok.begin_attempt().unwrap();
            rt.advance(Duration::from_secs(2));
            let t_recv = R::now();
            assert!(matches!(
                machine_ok.on_attempt_result(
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
                    coalesced_421: true,
                    ..
                }
            ));
            rt.advance(Duration::from_secs(3)); // cleanup -> T0 + 5s
            rt.block_on(sleep_backoff::<R>(machine_ok.next_backoff(), Some(&obs_ok)))
                .unwrap();
            assert_eq!(R::now(), t0 + Duration::from_secs(8));
            let attempt1 = machine_ok.begin_attempt().unwrap();
            assert_eq!(attempt1.attempt_timeout, Some(Duration::from_secs(2)));
            assert_eq!(
                *ok_events.lock().unwrap(),
                vec![
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_secs(3),
                        state: "started",
                    },
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_secs(3),
                        state: "completed",
                    },
                ]
            );

            // 6b: exact equality retry_at == deadline times out at deadline.
            let (handle_to, to_events) = test_observation_handle();
            let obs_to = handle_to.attempt_observer().unwrap();
            let mut machine_to = RetryMachine::<M>::with_clocks(
                R::now,
                R::system_time,
                &Method::POST,
                None,
                RetryConfig::default().max_retries(2),
                None,
                Some(Duration::from_secs(10)),
                0,
            );
            record_snapshot(&machine_to);
            let t0 = R::now();
            let attempt0 = machine_to.begin_attempt().unwrap();
            rt.advance(Duration::from_secs(2));
            let t_recv = R::now();
            assert!(matches!(
                machine_to.on_attempt_result(
                    attempt0.active,
                    Ok(
                        pending_response(StatusCode::MISDIRECTED_REQUEST, Some("8"), Some(alias),)
                            .with_received_at(t_recv)
                    ),
                    None,
                ),
                RetryStepOutcome::RetryResponse {
                    coalesced_421: true,
                    ..
                }
            ));
            rt.advance(Duration::from_secs(3)); // cleanup -> T0 + 5s
            let err = rt
                .block_on(sleep_backoff::<R>(machine_to.next_backoff(), Some(&obs_to)))
                .unwrap_err();
            assert!(matches!(err, AioductError::Timeout));
            assert_eq!(R::now(), t0 + Duration::from_secs(10));
            assert_eq!(
                *to_events.lock().unwrap(),
                vec![
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_secs(5),
                        state: "started",
                    },
                    RecordedAttemptEvent::Backoff {
                        delay: Duration::from_secs(5),
                        state: "cancelled",
                    },
                ]
            );
            assert_eq!(rt.pending_timers(), 0);
        }
    }

    FakeRuntime::enter(run_all::<FakeRuntime, SendMode>);
    FakeLocalRuntime::enter(run_all::<FakeLocalRuntime, LocalMode>);
}
