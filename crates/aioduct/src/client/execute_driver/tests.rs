use std::cell::Cell;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, ETAG, HeaderMap};
use http::{Method, Request, StatusCode, Uri};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Full};

use crate::body::{BoxBodyLocal, BoxBodySend, RequestBody, StreamingBody, box_send_body};
use crate::cache::{CacheReceipt, HttpCache};
use crate::client::replay::FinalizedRequestState;
use crate::client::{
    BodyReplayability, ExecuteInput, HttpEngineBuilder, HttpEngineInner, RetryAfterReceivedAt,
};
use crate::error::AioductError;
use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
use crate::message_signatures::{
    MessageSignatureBase, MessageSignatureComponent, MessageSignatureConfig,
};
use crate::mode::{EngineMode, ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AttemptEvent, AttemptObserver, CleanupState, ConnectionAcquisitionEvent, Interest,
    NoopConnectionObservation, NoopObserver, Observer, PoolLookupResult, RateLimitState,
    RequestAttemptCounter, RequestBodyEvent, RequestInfo, RequestObservation,
    RequestObservationHandle, ResponseDisposition, ResponseSource, RetryReason,
};
use crate::pool::{PoolKey, ProtocolHint, ProxyRoute};
use crate::response::{Response, ResponseBody};
use crate::runtime::fake::{FakeHandle, FakeLocalRuntime, FakeRuntime};
use crate::runtime::task_group::TaskGroup;
use crate::runtime::tcp_transport::TcpTransport;
use crate::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
    TransportLifetime,
};
use crate::throttle::RateLimiter;

use super::super::connect_protocol::ConnectProtocolMode;
use super::{
    AttemptTimeouts, DiscardBodyAction, DispatchDeadline, DispatchRequestContext,
    ExecuteDriverMode, ExecuteSingleContext, FinishObservation, PendingResponse, PreparedBody,
    ReplayableRequestHead, StaleReplayBudget, attach_attempt_extensions, box_prepared_body,
    discard_body_observed, emit_finish_observation,
};

struct ExecuteRecorder {
    interest: Interest,
    events: Arc<Mutex<Vec<String>>>,
}

struct ExecuteObservation(Arc<Mutex<Vec<String>>>);

impl Observer for ExecuteRecorder {
    type Context = ();
    type Observation = ExecuteObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
        (self.interest, ExecuteObservation(self.events.clone()))
    }
}

impl RequestObservation for ExecuteObservation {
    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        let entry = match event {
            AttemptEvent::ResponseDisposition {
                attempt,
                response,
                disposition,
                ..
            } => format!(
                "disposition:{attempt}:{}:{disposition:?}",
                response.status.as_u16()
            ),
            AttemptEvent::CleanupStarted { attempt, .. } => {
                format!("cleanup_started:{attempt}")
            }
            AttemptEvent::Cleanup {
                attempt,
                state,
                bytes,
                ..
            } => {
                let state = match state {
                    CleanupState::Drained => "drained",
                    CleanupState::Stopped => "stopped",
                    CleanupState::Failed { .. } => "failed",
                };
                format!("cleanup:{attempt}:{state}:{bytes:?}")
            }
            AttemptEvent::Failed { attempt, .. } => format!("failed:{attempt}"),
            AttemptEvent::RetryScheduled {
                attempt,
                next_attempt,
                reason,
                ..
            } => {
                let kind = match reason {
                    RetryReason::StaleConnection => "stale",
                    RetryReason::Error { .. } => "error",
                    RetryReason::ResponseStatus(_) => "status",
                    RetryReason::Policy => "policy",
                };
                format!("retry:{attempt}->{next_attempt}:{kind}")
            }
            AttemptEvent::RateLimit { attempt, state, .. } => {
                let state = match state {
                    RateLimitState::Started => "started",
                    RateLimitState::Admitted => "admitted",
                    RateLimitState::Cancelled => "cancelled",
                };
                format!("rate_limit:{attempt}:{state}")
            }
            _ => return,
        };
        self.0.lock().unwrap().push(entry);
    }

    fn on_request_body(&self, event: &RequestBodyEvent<'_>) {
        let entry = match event {
            RequestBodyEvent::Ended { attempt, bytes, .. } => {
                format!("request_body_ended:{attempt}:{bytes:?}")
            }
            RequestBodyEvent::Failed { attempt, .. } => {
                format!("request_body_failed:{attempt}")
            }
        };
        self.0.lock().unwrap().push(entry);
    }
}

type BodyPollStep = Poll<Option<Result<Frame<Bytes>, AioductError>>>;

struct ScriptedBody {
    steps: VecDeque<BodyPollStep>,
    drop_recorder: Option<(Arc<Mutex<Vec<String>>>, &'static str)>,
}

impl ScriptedBody {
    fn new(steps: impl IntoIterator<Item = BodyPollStep>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            drop_recorder: None,
        }
    }

    fn with_drop_label(mut self, events: Arc<Mutex<Vec<String>>>, label: &'static str) -> Self {
        self.drop_recorder = Some((events, label));
        self
    }

    fn with_drop_recorder(self, events: Arc<Mutex<Vec<String>>>) -> Self {
        self.with_drop_label(events, "body_dropped")
    }
}

impl Body for ScriptedBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.steps.pop_front().unwrap_or(Poll::Ready(None))
    }
}

impl Drop for ScriptedBody {
    fn drop(&mut self) {
        if let Some((events, label)) = &self.drop_recorder {
            events.lock().unwrap().push((*label).to_owned());
        }
    }
}

fn make_observation_with(
    interest: Interest,
) -> (RequestObservationHandle, Arc<Mutex<Vec<String>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let recorder = ExecuteRecorder {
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

fn make_observation() -> (RequestObservationHandle, Arc<Mutex<Vec<String>>>) {
    make_observation_with(Interest::ATTEMPT)
}

fn ok_pending<M: ExecutionMode>() -> PendingResponse<M> {
    let raw = http::Response::builder()
        .status(StatusCode::OK)
        .body(ResponseBody::<M>::from_boxed(M::empty_body()))
        .unwrap();
    PendingResponse::ready(
        Response::new(raw, Uri::from_static("https://example.com/resource")),
        ResponseSource::CacheStaleIfError,
    )
}

fn make_response_with_body<M: ExecutionMode>(
    status: StatusCode,
    body: M::BoxBody,
) -> Response<ResponseBody<M>> {
    let raw = http::Response::builder()
        .status(status)
        .body(ResponseBody::<M>::from_boxed(body))
        .unwrap();
    Response::new(raw, Uri::from_static("https://example.com/resource"))
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    future.poll(&mut cx)
}

#[test]
fn attach_attempt_extensions_inserts_counter_and_observer_only_when_present() {
    let (handle, _events) = make_observation();
    let counter = handle.attempt_counter().unwrap();
    let observer = handle.attempt_observer().unwrap();

    let mut req = Request::builder().uri("/").body(()).unwrap();
    attach_attempt_extensions(&mut req, None, None);
    assert!(req.extensions().get::<RequestAttemptCounter>().is_none());
    assert!(req.extensions().get::<AttemptObserver>().is_none());

    attach_attempt_extensions(&mut req, Some(&counter), Some(&observer));
    assert!(req.extensions().get::<RequestAttemptCounter>().is_some());
    assert!(req.extensions().get::<AttemptObserver>().is_some());
}

#[test]
fn emit_finish_observation_covers_attempt_failed_recovered_revalidation_and_local_mode() {
    let (handle, events) = make_observation();
    let counter = handle.attempt_counter().unwrap();
    let observer = handle.attempt_observer().unwrap();

    // 1. RecoveredAfterError emits Failed even when result is Ok (stale-if-error).
    let ok_res: Result<PendingResponse<SendMode>, AioductError> = Ok(ok_pending());
    assert_eq!(counter.started(), 1);
    emit_finish_observation(
        &ok_res,
        FinishObservation::RecoveredAfterError(Box::new(AioductError::Timeout)),
        Some(&counter),
        Some(&observer),
    );
    assert_eq!(*events.lock().unwrap(), vec!["failed:1"]);
    events.lock().unwrap().clear();

    // 2. AttemptFailed borrows error from Err(result).
    assert_eq!(counter.started(), 2);
    let err_res: Result<PendingResponse<SendMode>, AioductError> = Err(AioductError::Timeout);
    emit_finish_observation(
        &err_res,
        FinishObservation::AttemptFailed,
        Some(&counter),
        Some(&observer),
    );
    assert_eq!(*events.lock().unwrap(), vec!["failed:2"]);
    events.lock().unwrap().clear();

    // 3. None counter suppresses attempt-0 failure; None observer is a no-op.
    emit_finish_observation(
        &err_res,
        FinishObservation::AttemptFailed,
        None,
        Some(&observer),
    );
    emit_finish_observation(
        &err_res,
        FinishObservation::AttemptFailed,
        Some(&counter),
        None,
    );
    emit_finish_observation(
        &ok_res,
        FinishObservation::RecoveredAfterError(Box::new(AioductError::Timeout)),
        Some(&counter),
        None,
    );
    assert!(events.lock().unwrap().is_empty());

    // 4. CacheRevalidated emits disposition and Stopped cleanup BEFORE dropping superseded.
    assert_eq!(counter.started(), 3);
    let superseded = make_response_with_body::<SendMode>(
        StatusCode::NOT_MODIFIED,
        box_send_body(ScriptedBody::new([]).with_drop_label(events.clone(), "superseded_dropped")),
    );
    emit_finish_observation(
        &ok_res,
        FinishObservation::CacheRevalidated {
            superseded: Box::new(superseded),
        },
        Some(&counter),
        Some(&observer),
    );
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "disposition:3:304:CacheRevalidation",
            "cleanup_started:3",
            "cleanup:3:stopped:None",
            "superseded_dropped",
        ]
    );
    events.lock().unwrap().clear();

    // 5. Non-ATTEMPT interest (cleanup() == None) and None observer still drop superseded.
    let (acq_handle, acq_events) = make_observation_with(Interest::CONNECTION_ACQUISITION);
    let acq_observer = acq_handle.attempt_observer().unwrap();
    let superseded = make_response_with_body::<SendMode>(
        StatusCode::NOT_MODIFIED,
        box_send_body(
            ScriptedBody::new([]).with_drop_label(acq_events.clone(), "superseded_dropped"),
        ),
    );
    emit_finish_observation(
        &ok_res,
        FinishObservation::CacheRevalidated {
            superseded: Box::new(superseded),
        },
        Some(&counter),
        Some(&acq_observer),
    );
    assert_eq!(*acq_events.lock().unwrap(), vec!["superseded_dropped"]);

    let superseded = make_response_with_body::<SendMode>(
        StatusCode::NOT_MODIFIED,
        box_send_body(ScriptedBody::new([]).with_drop_label(events.clone(), "superseded_dropped")),
    );
    emit_finish_observation(
        &ok_res,
        FinishObservation::CacheRevalidated {
            superseded: Box::new(superseded),
        },
        None,
        None,
    );
    assert_eq!(*events.lock().unwrap(), vec!["superseded_dropped"]);

    // 6. LocalMode parity for AttemptFailed, RecoveredAfterError, and CacheRevalidated.
    let (local_handle, local_events) = make_observation();
    let local_counter = local_handle.attempt_counter().unwrap();
    let local_observer = local_handle.attempt_observer().unwrap();
    assert_eq!(local_counter.started(), 1);
    let local_ok: Result<PendingResponse<LocalMode>, AioductError> = Ok(ok_pending());
    let local_superseded = make_response_with_body::<LocalMode>(
        StatusCode::NOT_MODIFIED,
        Box::pin(ScriptedBody::new([]).with_drop_label(local_events.clone(), "superseded_dropped")),
    );
    emit_finish_observation(
        &local_ok,
        FinishObservation::CacheRevalidated {
            superseded: Box::new(local_superseded),
        },
        Some(&local_counter),
        Some(&local_observer),
    );
    assert_eq!(local_counter.started(), 2);
    emit_finish_observation(
        &local_ok,
        FinishObservation::RecoveredAfterError(Box::new(AioductError::Timeout)),
        Some(&local_counter),
        Some(&local_observer),
    );
    assert_eq!(local_counter.started(), 3);
    let local_err: Result<PendingResponse<LocalMode>, AioductError> = Err(AioductError::Timeout);
    emit_finish_observation(
        &local_err,
        FinishObservation::AttemptFailed,
        Some(&local_counter),
        Some(&local_observer),
    );
    assert_eq!(
        *local_events.lock().unwrap(),
        vec![
            "disposition:1:304:CacheRevalidation",
            "cleanup_started:1",
            "cleanup:1:stopped:None",
            "superseded_dropped",
            "failed:2",
            "failed:3",
        ]
    );
}

#[test]
fn discard_body_observed_covers_dispositions_cleanup_outcomes_cancellation_and_local_mode() {
    let (handle, events) = make_observation();
    let counter = handle.attempt_counter().unwrap();
    let observer = handle.attempt_observer().unwrap();
    assert_eq!(counter.started(), 1);

    // 1. Drained across Redirect / StaleIfError / AuthenticationReplay dispositions.
    for (status, disposition, label) in [
        (StatusCode::FOUND, ResponseDisposition::Redirect, "Redirect"),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            ResponseDisposition::StaleIfError,
            "StaleIfError",
        ),
        (
            StatusCode::UNAUTHORIZED,
            ResponseDisposition::AuthenticationReplay,
            "AuthenticationReplay",
        ),
    ] {
        let body =
            box_send_body(Full::new(Bytes::from_static(b"hello")).map_err(|never| match never {}));
        let action = DiscardBodyAction::<SendMode> {
            response: make_response_with_body::<SendMode>(status, body),
            disposition,
            deadline: None,
        };
        let mut fut = pin!(discard_body_observed(
            action,
            AttemptTimeouts::default(),
            Some(&counter),
            Some(&observer),
        ));
        let Poll::Ready(Ok(drained)) = poll_once(fut.as_mut()) else {
            panic!("expected ready Ok drain");
        };
        assert_eq!(drained, 5);
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                format!("disposition:1:{}:{label}", status.as_u16()),
                "cleanup_started:1".to_owned(),
                "cleanup:1:drained:Some(5)".to_owned(),
            ]
        );
        events.lock().unwrap().clear();
    }

    // 2. Body error records CleanupState::Failed strictly before dropping the body.
    let failing = DiscardBodyAction::<SendMode> {
        response: make_response_with_body::<SendMode>(
            StatusCode::FOUND,
            Box::pin(
                ScriptedBody::new([Poll::Ready(Some(Err(AioductError::ReadTimeout)))])
                    .with_drop_recorder(events.clone()),
            ),
        ),
        disposition: ResponseDisposition::Redirect,
        deadline: None,
    };
    let mut fut = pin!(discard_body_observed(
        failing,
        AttemptTimeouts::default(),
        Some(&counter),
        Some(&observer),
    ));
    assert!(matches!(
        poll_once(fut.as_mut()),
        Poll::Ready(Err(AioductError::ReadTimeout))
    ));
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "disposition:1:302:Redirect",
            "cleanup_started:1",
            "cleanup:1:failed:None",
            "body_dropped",
        ]
    );
    events.lock().unwrap().clear();

    // 3. Expired DispatchDeadline records CleanupState::Failed strictly before dropping the body.
    let expired = AttemptTimeouts::new(None, Some(Duration::ZERO)).recovery_deadline(None);
    let timed_out = DiscardBodyAction::<SendMode> {
        response: make_response_with_body::<SendMode>(
            StatusCode::UNAUTHORIZED,
            Box::pin(ScriptedBody::new([Poll::Pending]).with_drop_recorder(events.clone())),
        ),
        disposition: ResponseDisposition::AuthenticationReplay,
        deadline: Some(expired),
    };
    let mut fut = pin!(discard_body_observed(
        timed_out,
        AttemptTimeouts::default(),
        Some(&counter),
        Some(&observer),
    ));
    assert!(matches!(
        poll_once(fut.as_mut()),
        Poll::Ready(Err(AioductError::Timeout))
    ));
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "disposition:1:401:AuthenticationReplay",
            "cleanup_started:1",
            "cleanup:1:failed:None",
            "body_dropped",
        ]
    );
    events.lock().unwrap().clear();

    // 4. Dropping mid-drain while Poll::Pending emits CleanupState::Stopped strictly
    //    before dropping the body.
    {
        let pending = DiscardBodyAction::<SendMode> {
            response: make_response_with_body::<SendMode>(
                StatusCode::SERVICE_UNAVAILABLE,
                Box::pin(ScriptedBody::new([Poll::Pending]).with_drop_recorder(events.clone())),
            ),
            disposition: ResponseDisposition::StaleIfError,
            deadline: None,
        };
        let mut fut = pin!(discard_body_observed(
            pending,
            AttemptTimeouts::default(),
            Some(&counter),
            Some(&observer),
        ));
        assert!(poll_once(fut.as_mut()).is_pending());
    }
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "disposition:1:503:StaleIfError",
            "cleanup_started:1",
            "cleanup:1:stopped:None",
            "body_dropped",
        ]
    );
    events.lock().unwrap().clear();

    // 5. Non-ATTEMPT interest drains cleanly without emitting attempt events.
    let (acq_handle, acq_events) = make_observation_with(Interest::CONNECTION_ACQUISITION);
    let acq_observer = acq_handle.attempt_observer().unwrap();
    let acq_action = DiscardBodyAction::<SendMode> {
        response: make_response_with_body::<SendMode>(
            StatusCode::FOUND,
            Box::pin(
                ScriptedBody::new([
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"hi"))))),
                    Poll::Ready(None),
                ])
                .with_drop_recorder(acq_events.clone()),
            ),
        ),
        disposition: ResponseDisposition::Redirect,
        deadline: None,
    };
    let mut fut = pin!(discard_body_observed(
        acq_action,
        AttemptTimeouts::default(),
        Some(&counter),
        Some(&acq_observer),
    ));
    assert!(matches!(poll_once(fut.as_mut()), Poll::Ready(Ok(2))));
    assert_eq!(*acq_events.lock().unwrap(), vec!["body_dropped"]);

    // 6. None observer emits nothing; None counter with Some observer defaults to attempt 0.
    let unobserved = DiscardBodyAction::<SendMode> {
        response: make_response_with_body::<SendMode>(
            StatusCode::FOUND,
            Box::pin(ScriptedBody::new([
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"ok"))))),
                Poll::Ready(None),
            ])),
        ),
        disposition: ResponseDisposition::Redirect,
        deadline: None,
    };
    let mut fut = pin!(discard_body_observed(
        unobserved,
        AttemptTimeouts::default(),
        None,
        None,
    ));
    assert!(matches!(poll_once(fut.as_mut()), Poll::Ready(Ok(2))));
    assert!(events.lock().unwrap().is_empty());

    let no_counter = DiscardBodyAction::<SendMode> {
        response: make_response_with_body::<SendMode>(
            StatusCode::FOUND,
            Box::pin(ScriptedBody::new([Poll::Ready(None)])),
        ),
        disposition: ResponseDisposition::Redirect,
        deadline: None,
    };
    let mut fut = pin!(discard_body_observed(
        no_counter,
        AttemptTimeouts::default(),
        None,
        Some(&observer),
    ));
    assert!(matches!(poll_once(fut.as_mut()), Poll::Ready(Ok(0))));
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "disposition:0:302:Redirect",
            "cleanup_started:0",
            "cleanup:0:drained:Some(0)",
        ]
    );

    // 7. LocalMode parity.
    let (local_handle, local_events) = make_observation();
    let local_counter = local_handle.attempt_counter().unwrap();
    let local_observer = local_handle.attempt_observer().unwrap();
    assert_eq!(local_counter.started(), 1);
    let local_action = DiscardBodyAction::<LocalMode> {
        response: make_response_with_body::<LocalMode>(
            StatusCode::SERVICE_UNAVAILABLE,
            Box::pin(ScriptedBody::new([
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"abc"))))),
                Poll::Ready(None),
            ])),
        ),
        disposition: ResponseDisposition::StaleIfError,
        deadline: None,
    };
    let mut fut = pin!(discard_body_observed(
        local_action,
        AttemptTimeouts::default(),
        Some(&local_counter),
        Some(&local_observer),
    ));
    assert!(matches!(poll_once(fut.as_mut()), Poll::Ready(Ok(3))));
    assert_eq!(
        *local_events.lock().unwrap(),
        vec![
            "disposition:1:503:StaleIfError",
            "cleanup_started:1",
            "cleanup:1:drained:Some(3)",
        ]
    );
}

#[test]
fn box_prepared_body_covers_all_variants_and_write_timeouts_across_modes() {
    let mut cx = Context::from_waker(Waker::noop());

    // SendMode across all 6 arms.
    FakeRuntime::enter(|rt| {
        let empty = box_prepared_body::<FakeRuntime, SendMode>(PreparedBody::Empty, None);
        assert!(empty.is_end_stream());
        assert_eq!(empty.size_hint().exact(), Some(0));

        let empty_buf = box_prepared_body::<FakeRuntime, SendMode>(
            PreparedBody::Buffered(Bytes::new()),
            Some(Duration::from_millis(10)),
        );
        assert!(empty_buf.is_end_stream());
        assert_eq!(empty_buf.size_hint().exact(), Some(0));

        let mut buf = box_prepared_body::<FakeRuntime, SendMode>(
            PreparedBody::Buffered(Bytes::from_static(b"hello")),
            None,
        );
        assert_eq!(buf.size_hint().exact(), Some(5));
        let frame = buf.as_mut().poll_frame(&mut cx);
        assert!(matches!(
            frame,
            Poll::Ready(Some(Ok(ref f))) if f.data_ref().map(Bytes::as_ref) == Some(b"hello".as_slice())
        ));

        let mut stream = box_prepared_body::<FakeRuntime, SendMode>(
            PreparedBody::Streaming(StreamingBody::new(ScriptedBody::new([
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"s1"))))),
                Poll::Ready(None),
            ]))),
            None,
        );
        let frame = stream.as_mut().poll_frame(&mut cx);
        assert!(matches!(
            frame,
            Poll::Ready(Some(Ok(ref f))) if f.data_ref().map(Bytes::as_ref) == Some(b"s1".as_slice())
        ));

        // Buffered bodies never yield Poll::Pending, so WriteTimeoutBody never arms a timer.
        let mut buf_timed = box_prepared_body::<FakeRuntime, SendMode>(
            PreparedBody::Buffered(Bytes::from_static(b"timed")),
            Some(Duration::from_millis(25)),
        );
        assert_eq!(buf_timed.size_hint().exact(), Some(5));
        let frame = buf_timed.as_mut().poll_frame(&mut cx);
        assert!(matches!(
            frame,
            Poll::Ready(Some(Ok(ref f))) if f.data_ref().map(Bytes::as_ref) == Some(b"timed".as_slice())
        ));
        assert!(matches!(
            buf_timed.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert_eq!(rt.pending_timers(), 0);

        let mut stream_timed = box_prepared_body::<FakeRuntime, SendMode>(
            PreparedBody::Streaming(StreamingBody::new(ScriptedBody::new([
                Poll::Pending,
                Poll::Pending,
            ]))),
            Some(Duration::from_millis(25)),
        );
        assert!(stream_timed.as_mut().poll_frame(&mut cx).is_pending());
        assert_eq!(rt.pending_timers(), 1);
        rt.advance(Duration::from_millis(25));
        assert!(matches!(
            stream_timed.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(AioductError::WriteTimeout)))
        ));
        assert_eq!(rt.pending_timers(), 0);
    });

    // LocalMode parity across all 6 arms.
    FakeLocalRuntime::enter(|rt| {
        let empty = box_prepared_body::<FakeLocalRuntime, LocalMode>(PreparedBody::Empty, None);
        assert!(empty.is_end_stream());
        assert_eq!(empty.size_hint().exact(), Some(0));

        let empty_buf = box_prepared_body::<FakeLocalRuntime, LocalMode>(
            PreparedBody::Buffered(Bytes::new()),
            Some(Duration::from_millis(10)),
        );
        assert!(empty_buf.is_end_stream());
        assert_eq!(empty_buf.size_hint().exact(), Some(0));

        let mut buf = box_prepared_body::<FakeLocalRuntime, LocalMode>(
            PreparedBody::Buffered(Bytes::from_static(b"local")),
            None,
        );
        assert_eq!(buf.size_hint().exact(), Some(5));
        let frame = buf.as_mut().poll_frame(&mut cx);
        assert!(matches!(
            frame,
            Poll::Ready(Some(Ok(ref f))) if f.data_ref().map(Bytes::as_ref) == Some(b"local".as_slice())
        ));

        let mut stream = box_prepared_body::<FakeLocalRuntime, LocalMode>(
            PreparedBody::Streaming(StreamingBody::local(ScriptedBody::new([
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"l1"))))),
                Poll::Ready(None),
            ]))),
            None,
        );
        let frame = stream.as_mut().poll_frame(&mut cx);
        assert!(matches!(
            frame,
            Poll::Ready(Some(Ok(ref f))) if f.data_ref().map(Bytes::as_ref) == Some(b"l1".as_slice())
        ));

        let mut buf_timed = box_prepared_body::<FakeLocalRuntime, LocalMode>(
            PreparedBody::Buffered(Bytes::from_static(b"ltimed")),
            Some(Duration::from_millis(15)),
        );
        assert_eq!(buf_timed.size_hint().exact(), Some(6));
        let frame = buf_timed.as_mut().poll_frame(&mut cx);
        assert!(matches!(
            frame,
            Poll::Ready(Some(Ok(ref f))) if f.data_ref().map(Bytes::as_ref) == Some(b"ltimed".as_slice())
        ));
        assert!(matches!(
            buf_timed.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert_eq!(rt.pending_timers(), 0);

        let mut stream_timed = box_prepared_body::<FakeLocalRuntime, LocalMode>(
            PreparedBody::Streaming(StreamingBody::local(ScriptedBody::new([
                Poll::Pending,
                Poll::Pending,
            ]))),
            Some(Duration::from_millis(15)),
        );
        assert!(stream_timed.as_mut().poll_frame(&mut cx).is_pending());
        assert_eq!(rt.pending_timers(), 1);
        rt.advance(Duration::from_millis(15));
        assert!(matches!(
            stream_timed.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(AioductError::WriteTimeout)))
        ));
        assert_eq!(rt.pending_timers(), 0);
    });
}

struct StubStream;

impl PollRead for StubStream {
    fn poll_read(&mut self, _cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        Poll::Pending
    }
}

impl PollWrite for StubStream {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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

#[derive(Clone)]
struct FailingConnector {
    dials: Arc<Mutex<Vec<SocketAddr>>>,
}

impl FailingConnector {
    fn new() -> (Self, Arc<Mutex<Vec<SocketAddr>>>) {
        let dials = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                dials: dials.clone(),
            },
            dials,
        )
    }

    async fn connect_impl(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<StubStream> {
        self.dials.lock().unwrap().push(addr);
        // Disposal succeeded cleanly; report the connect error separately.
        lifetime.finish(Ok(()));
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "stub refused",
        ))
    }
}

impl ConnectorSend for FailingConnector {
    type Stream = StubStream;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.connect_impl(addr, lifetime).await
    }
}

impl ConnectorLocal for FailingConnector {
    type Stream = StubStream;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.connect_impl(addr, lifetime).await
    }
}

fn build_test_engine<R, C, O: Observer, M>(
    builder: HttpEngineBuilder<R, C, O, M>,
) -> HttpEngineInner<R, C, M>
where
    M: EngineMode<R, C, O>,
{
    #[cfg(feature = "rustls")]
    let builder = builder.danger_accept_invalid_certs();
    builder.build().unwrap().into_inner_for_test()
}

fn base_execute_input<R: RuntimeCompletion, C, M: ExecutionMode>(
    engine: &HttpEngineInner<R, C, M>,
    uri: &str,
    force_addr: Option<SocketAddr>,
) -> ExecuteInput<'static, M> {
    ExecuteInput {
        method: Method::GET,
        original_uri: uri.parse().unwrap(),
        headers: HeaderMap::new(),
        body: None,
        version: None,
        timeouts: AttemptTimeouts::with_clock(
            engine.core.clock.clock_for_runtime::<R>(),
            None,
            None,
        ),
        read_timeout: None,
        no_decompression: false,
        bypass_cache: false,
        force_addr,
        protocol_hint: ProtocolHint::Http1,
        extended_connect_protocol: None,
        automatic_content_digest: false,
        original_fragment: None,
        finalized_request: None,
        retry_peers: None,
    }
}

#[test]
fn unified_execute_driver_preserves_send_and_accepts_local_modes() {
    fn assert_send<F: Future + Send>(_fut: F) {}
    fn assert_future<F: Future>(_fut: F) {}

    #[allow(dead_code, clippy::too_many_arguments)]
    fn check_send_mode<R: RuntimePoll, C: ConnectorSend>(
        engine: &HttpEngineInner<R, C, SendMode>,
        input: ExecuteInput<'_, SendMode>,
        request1: Request<BoxBodySend>,
        request2: Request<BoxBodySend>,
        head: ReplayableRequestHead,
        current_uri: &Uri,
        counter: Option<&RequestAttemptCounter>,
        observer: Option<&AttemptObserver>,
        budget: &mut StaleReplayBudget,
    ) {
        assert_send(engine.execute(input, None, counter, observer));
        assert_send(engine.execute_single(
            request1,
            ExecuteSingleContext {
                original_uri: current_uri,
                protocol_hint: ProtocolHint::Http1,
                replay_body: None,
                timeouts: AttemptTimeouts::default(),
                write_timeout: None,
                first_byte_timeout: Some(Duration::from_secs(1)),
                force_addr: None,
                sign_stale_retries: true,
                body_replayability: BodyReplayability::Empty,
                attempt_observer: observer,
                retry_peers: None,
                capture_retry_after_receipt: false,
                capture_cache_request_time: false,
            },
        ));
        assert_send(engine.rebuild_request(
            head,
            None,
            current_uri,
            observer,
            true,
            DispatchDeadline::default(),
        ));
        assert_send(<SendMode as ExecuteDriverMode<R, C>>::dispatch_request(
            engine,
            request2,
            DispatchRequestContext {
                original_uri: current_uri,
                protocol_hint: ProtocolHint::Http1,
                replay_body: None,
                timeouts: AttemptTimeouts::default(),
                write_timeout: None,
                first_byte_timeout: None,
                force_addr: None,
                sign_stale_retries: true,
                body_replayability: BodyReplayability::Empty,
                attempt_observer: observer,
                budget,
                retry_peers: None,
                capture_retry_after_receipt: false,
                capture_cache_request_time: false,
            },
        ));
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    fn check_local_mode<R: RuntimeLocal, C: ConnectorLocal + Clone>(
        engine: &HttpEngineInner<R, C, LocalMode>,
        input: ExecuteInput<'_, LocalMode>,
        request1: Request<BoxBodyLocal>,
        request2: Request<BoxBodyLocal>,
        head: ReplayableRequestHead,
        current_uri: &Uri,
        counter: Option<&RequestAttemptCounter>,
        observer: Option<&AttemptObserver>,
        budget: &mut StaleReplayBudget,
    ) {
        assert_future(engine.execute(input, None, counter, observer));
        assert_future(engine.execute_single(
            request1,
            ExecuteSingleContext {
                original_uri: current_uri,
                protocol_hint: ProtocolHint::Http1,
                replay_body: None,
                timeouts: AttemptTimeouts::default(),
                write_timeout: None,
                first_byte_timeout: Some(Duration::from_secs(1)),
                force_addr: None,
                sign_stale_retries: true,
                body_replayability: BodyReplayability::Empty,
                attempt_observer: observer,
                retry_peers: None,
                capture_retry_after_receipt: false,
                capture_cache_request_time: false,
            },
        ));
        assert_future(engine.rebuild_request(
            head,
            None,
            current_uri,
            observer,
            true,
            DispatchDeadline::default(),
        ));
        assert_future(<LocalMode as ExecuteDriverMode<R, C>>::dispatch_request(
            engine,
            request2,
            DispatchRequestContext {
                original_uri: current_uri,
                protocol_hint: ProtocolHint::Http1,
                replay_body: None,
                timeouts: AttemptTimeouts::default(),
                write_timeout: None,
                first_byte_timeout: None,
                force_addr: None,
                sign_stale_retries: true,
                body_replayability: BodyReplayability::Empty,
                attempt_observer: observer,
                budget,
                retry_peers: None,
                capture_retry_after_receipt: false,
                capture_cache_request_time: false,
            },
        ));
    }
}

#[test]
fn execute_https_only_rejects_http_without_dialing_in_send_and_local_modes() {
    async fn run<R, M>()
    where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, FailingConnector> + EngineMode<R, FailingConnector, NoopObserver>,
    {
        let (connector, dials) = FailingConnector::new();
        let engine =
            build_test_engine(HttpEngineBuilder::<R, _, _, M>::new(connector).https_only(true));
        let err = engine
            .execute(
                base_execute_input(&engine, "http://example.test/path", None),
                None,
                None,
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AioductError::HttpsOnly(ref s) if s == "http"));
        assert!(dials.lock().unwrap().is_empty());
    }

    FakeRuntime::enter(|rt| rt.block_on(run::<FakeRuntime, SendMode>()));
    FakeLocalRuntime::enter(|rt| rt.block_on(run::<FakeLocalRuntime, LocalMode>()));
}

#[test]
fn execute_drives_async_message_signing_and_dispatch_for_send_and_local_modes() {
    let forced: SocketAddr = "192.0.2.42:80".parse().unwrap();
    let sign_config = || {
        MessageSignatureConfig::new("sig1")
            .unwrap()
            .component(MessageSignatureComponent::method())
    };

    // 1. Yielding async signer succeeds across a virtual timer, then dispatches.
    FakeRuntime::enter(|rt| {
        let (connector, dials) = FailingConnector::new();
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let sign_calls_ref = sign_calls.clone();
        let engine = build_test_engine(
            HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(connector)
                .message_signature_async(sign_config(), move |_base: MessageSignatureBase| {
                    let sign_calls = sign_calls_ref.clone();
                    async move {
                        FakeRuntime::sleep(Duration::from_millis(10)).await;
                        sign_calls.fetch_add(1, Ordering::Relaxed);
                        Ok(vec![0xAB, 0xCD])
                    }
                }),
        );
        let (handle, events) = make_observation();
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();

        let mut fut = pin!(engine.execute(
            base_execute_input(&engine, "http://example.test/signed", Some(forced)),
            None,
            Some(&counter),
            Some(&observer),
        ));
        assert!(poll_once(fut.as_mut()).is_pending());
        assert_eq!(rt.pending_timers(), 1);
        assert!(dials.lock().unwrap().is_empty());
        rt.advance(Duration::from_millis(10));
        let err = rt.block_on(fut).unwrap_err();
        assert!(err.is_connect(), "expected connect error, got {err:?}");
        assert_eq!(rt.elapsed(), Duration::from_millis(10));
        assert_eq!(sign_calls.load(Ordering::Relaxed), 1);
        assert_eq!(*dials.lock().unwrap(), vec![forced]);
        assert_eq!(*events.lock().unwrap(), vec!["failed:1"]);
        assert_eq!(rt.pending_timers(), 0);
    });

    FakeLocalRuntime::enter(|rt| {
        let (connector, dials) = FailingConnector::new();
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let sign_calls_ref = sign_calls.clone();
        let engine = build_test_engine(
            HttpEngineBuilder::<FakeLocalRuntime, _, _, LocalMode>::new(connector)
                .message_signature_async(sign_config(), move |_base: MessageSignatureBase| {
                    let sign_calls = sign_calls_ref.clone();
                    // Hold a !Send Rc across an .await point to pin local-only signing.
                    let local_marker = Rc::new(Cell::new(0_usize));
                    async move {
                        FakeLocalRuntime::sleep(Duration::from_millis(10)).await;
                        local_marker.set(local_marker.get() + 1);
                        sign_calls.fetch_add(local_marker.get(), Ordering::Relaxed);
                        Ok(vec![0xEF, 0x01])
                    }
                }),
        );
        let (handle, events) = make_observation();
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();

        let mut fut = pin!(engine.execute(
            base_execute_input(&engine, "http://example.test/signed", Some(forced)),
            None,
            Some(&counter),
            Some(&observer),
        ));
        assert!(poll_once(fut.as_mut()).is_pending());
        assert_eq!(rt.pending_timers(), 1);
        assert!(dials.lock().unwrap().is_empty());
        rt.advance(Duration::from_millis(10));
        let err = rt.block_on(fut).unwrap_err();
        assert!(err.is_connect(), "expected connect error, got {err:?}");
        assert_eq!(rt.elapsed(), Duration::from_millis(10));
        assert_eq!(sign_calls.load(Ordering::Relaxed), 1);
        assert_eq!(*dials.lock().unwrap(), vec![forced]);
        assert_eq!(*events.lock().unwrap(), vec!["failed:1"]);
        assert_eq!(rt.pending_timers(), 0);
    });

    // 2. Signer failure aborts before execute_single with zero dials and no attempt failure.
    FakeRuntime::enter(|rt| {
        rt.block_on(async {
            let (connector, dials) = FailingConnector::new();
            let engine = build_test_engine(
                HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(connector)
                    .message_signature_async(sign_config(), |_base: MessageSignatureBase| async {
                        Err(AioductError::MessageSignature(
                            crate::MessageSignatureError::InvalidLabel("signer failed".into()),
                        ))
                    }),
            );
            let (handle, events) = make_observation();
            let counter = handle.attempt_counter().unwrap();
            let observer = handle.attempt_observer().unwrap();

            let err = engine
                .execute(
                    base_execute_input(&engine, "http://example.test/sign-err", Some(forced)),
                    None,
                    Some(&counter),
                    Some(&observer),
                )
                .await
                .unwrap_err();
            assert!(err.to_string().contains("signer failed"), "{err}");
            assert!(dials.lock().unwrap().is_empty());
            assert!(events.lock().unwrap().is_empty());
        });
    });

    FakeLocalRuntime::enter(|rt| {
        rt.block_on(async {
            let (connector, dials) = FailingConnector::new();
            let engine = build_test_engine(
                HttpEngineBuilder::<FakeLocalRuntime, _, _, LocalMode>::new(connector)
                    .message_signature_async(sign_config(), |_base: MessageSignatureBase| {
                        let local_marker = Rc::new(Cell::new(true));
                        async move {
                            assert!(local_marker.get());
                            Err(AioductError::MessageSignature(
                                crate::MessageSignatureError::InvalidLabel(
                                    "local signer failed".into(),
                                ),
                            ))
                        }
                    }),
            );
            let (handle, events) = make_observation();
            let counter = handle.attempt_counter().unwrap();
            let observer = handle.attempt_observer().unwrap();

            let err = engine
                .execute(
                    base_execute_input(&engine, "http://example.test/sign-err", Some(forced)),
                    None,
                    Some(&counter),
                    Some(&observer),
                )
                .await
                .unwrap_err();
            assert!(err.to_string().contains("local signer failed"), "{err}");
            assert!(dials.lock().unwrap().is_empty());
            assert!(events.lock().unwrap().is_empty());
        });
    });
}

#[test]
fn execute_recovers_stale_if_error_and_emits_failure_in_send_and_local_modes() {
    let forced: SocketAddr = "192.0.2.55:80".parse().unwrap();
    let make_cache = || {
        let cache = HttpCache::new();
        let uri: Uri = "http://example.test/sie".parse().unwrap();
        let mut stored_headers = HeaderMap::new();
        stored_headers.insert(
            CACHE_CONTROL,
            "max-age=0, stale-if-error=60".parse().unwrap(),
        );
        stored_headers.insert(ETAG, "\"sie-v1\"".parse().unwrap());
        cache.store(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &stored_headers,
            &Bytes::from_static(b"stale-body"),
            &HeaderMap::new(),
        );
        cache
    };

    async fn run<R, M>(forced: SocketAddr, cache: HttpCache)
    where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, FailingConnector> + EngineMode<R, FailingConnector, NoopObserver>,
    {
        let (connector, dials) = FailingConnector::new();
        let engine =
            build_test_engine(HttpEngineBuilder::<R, _, _, M>::new(connector).system_cache(cache));
        let (handle, events) = make_observation();
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();

        let pending = engine
            .execute(
                base_execute_input(&engine, "http://example.test/sie", Some(forced)),
                None,
                Some(&counter),
                Some(&observer),
            )
            .await
            .unwrap();
        assert_eq!(pending.status(), StatusCode::OK);
        assert_eq!(pending.source, ResponseSource::CacheStaleIfError);
        let body = pending.response.bytes().await.unwrap();
        assert_eq!(body, Bytes::from_static(b"stale-body"));
        assert_eq!(*dials.lock().unwrap(), vec![forced]);
        assert_eq!(*events.lock().unwrap(), vec!["failed:1"]);
    }

    FakeRuntime::enter(|rt| rt.block_on(run::<FakeRuntime, SendMode>(forced, make_cache())));
    FakeLocalRuntime::enter(|rt| {
        rt.block_on(run::<FakeLocalRuntime, LocalMode>(forced, make_cache()))
    });
}

#[test]
fn execute_cache_clock_controls_stale_if_error_expiry_and_age_in_send_and_local_modes() {
    struct DelayedFailingConnector<R> {
        delay: Arc<Mutex<Duration>>,
        dials: Arc<Mutex<Vec<SocketAddr>>>,
        _rt: std::marker::PhantomData<fn() -> R>,
    }

    impl<R> Clone for DelayedFailingConnector<R> {
        fn clone(&self) -> Self {
            Self {
                delay: self.delay.clone(),
                dials: self.dials.clone(),
                _rt: std::marker::PhantomData,
            }
        }
    }

    impl<R: RuntimeCompletion> DelayedFailingConnector<R> {
        fn new(delay: Duration) -> Self {
            Self {
                delay: Arc::new(Mutex::new(delay)),
                dials: Arc::new(Mutex::new(Vec::new())),
                _rt: std::marker::PhantomData,
            }
        }

        fn set_delay(&self, delay: Duration) {
            *self.delay.lock().unwrap() = delay;
        }

        fn dial_count(&self) -> usize {
            self.dials.lock().unwrap().len()
        }

        async fn connect_impl(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<StubStream> {
            self.dials.lock().unwrap().push(addr);
            let delay = *self.delay.lock().unwrap();
            if !delay.is_zero() {
                R::sleep(delay).await;
            }
            lifetime.finish(Ok(()));
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "stub delayed refusal",
            ))
        }
    }

    impl<R: RuntimePoll> ConnectorSend for DelayedFailingConnector<R> {
        type Stream = StubStream;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.connect_impl(addr, lifetime).await
        }
    }

    impl<R: RuntimeLocal> ConnectorLocal for DelayedFailingConnector<R> {
        type Stream = StubStream;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.connect_impl(addr, lifetime).await
        }
    }

    let forced: SocketAddr = "192.0.2.56:80".parse().unwrap();
    let uri_str = "http://example.test/virtual-sie";
    let wall_uri_str = "http://example.test/wall-no-migrate";

    async fn run<R, M>(
        forced: SocketAddr,
        uri_str: &str,
        wall_uri_str: &str,
        wall_cache: HttpCache,
        rt_unix_time: crate::core::time::UnixTime,
        advance: impl Fn(Duration),
    ) where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, DelayedFailingConnector<R>>
            + EngineMode<R, DelayedFailingConnector<R>, NoopObserver>,
    {
        // Diverge virtual clock far ahead before building engine and writing
        // the virtual-clock entry: the system-clock cache stays unaffected
        // while the runtime-bound cache advances strictly on `R`.
        advance(Duration::from_secs(600));

        let rt_cache = HttpCache::for_runtime::<R>();
        let uri: Uri = uri_str.parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            CACHE_CONTROL,
            "max-age=10, stale-if-error=30".parse().unwrap(),
        );
        headers.insert(ETAG, "\"sie-clock-v1\"".parse().unwrap());
        let rt_t0 = rt_cache.now();
        rt_cache.store_at(
            &Method::GET,
            &uri,
            StatusCode::OK,
            &headers,
            &Bytes::from_static(b"cached-v1"),
            &HeaderMap::new(),
            CacheReceipt {
                request_at: rt_t0,
                received_at: rt_t0,
                received_wall: rt_unix_time,
            },
        );

        let connector = DelayedFailingConnector::<R>::new(Duration::ZERO);
        let engine = build_test_engine(
            HttpEngineBuilder::<R, _, _, M>::new(connector.clone()).cache(rt_cache),
        );
        let wall_engine = build_test_engine(
            HttpEngineBuilder::<R, _, _, M>::new(connector.clone()).system_cache(wall_cache),
        );

        // 1. Both the SystemClock cache (unaffected by FakeRuntime) and the
        //    runtime-bound cache serve fresh hits.
        let wall_input = base_execute_input(&wall_engine, wall_uri_str, Some(forced));
        let wall_fresh = wall_engine
            .execute(wall_input, None, None, None)
            .await
            .unwrap();
        assert_eq!(wall_fresh.source, ResponseSource::CacheHit);

        let input = base_execute_input(&engine, uri_str, Some(forced));
        let fresh = engine.execute(input, None, None, None).await.unwrap();
        assert_eq!(fresh.source, ResponseSource::CacheHit);
        assert_eq!(connector.dial_count(), 0);

        // 2. Advance 15s (5s stale on R's clock). A 20s delayed dial failure
        //    stays within the 30s stale-if-error window (5 + 20 = 25s <= 30s)
        //    and reports Age=35; meanwhile the SystemClock cache stays fresh.
        advance(Duration::from_secs(15));
        let wall_still_fresh_input = base_execute_input(&wall_engine, wall_uri_str, Some(forced));
        let wall_still_fresh = wall_engine
            .execute(wall_still_fresh_input, None, None, None)
            .await
            .unwrap();
        assert_eq!(wall_still_fresh.source, ResponseSource::CacheHit);

        connector.set_delay(Duration::from_secs(20));
        let within_input = base_execute_input(&engine, uri_str, Some(forced));
        let recovered = engine
            .execute(within_input, None, None, None)
            .await
            .unwrap();
        assert_eq!(recovered.source, ResponseSource::CacheStaleIfError);
        assert_eq!(recovered.headers()["age"], "35");
        assert_eq!(connector.dial_count(), 1);

        // 3. Now at age 35s (25s stale). A 6s delayed dial failure crosses the
        //    30s stale-if-error window (25 + 6 = 31s > 30s), so fallback is rejected.
        connector.set_delay(Duration::from_secs(6));
        let expired_input = base_execute_input(&engine, uri_str, Some(forced));
        let err = engine
            .execute(expired_input, None, None, None)
            .await
            .expect_err("stale-if-error window must expire on virtual clock");
        assert!(err.is_connect(), "expected connect error, got {err}");
        assert_eq!(connector.dial_count(), 2);
    }

    let make_wall_cache = || {
        let cache = HttpCache::new();
        let wall_uri: Uri = wall_uri_str.parse().unwrap();
        let mut wall_headers = HeaderMap::new();
        wall_headers.insert(CACHE_CONTROL, "max-age=10".parse().unwrap());
        cache.store(
            &Method::GET,
            &wall_uri,
            StatusCode::OK,
            &wall_headers,
            &Bytes::from_static(b"wall-cached"),
            &HeaderMap::new(),
        );
        cache
    };

    FakeRuntime::enter(|rt| {
        rt.block_on(run::<FakeRuntime, SendMode>(
            forced,
            uri_str,
            wall_uri_str,
            make_wall_cache(),
            rt.unix_time(),
            |d| {
                rt.advance(d);
            },
        ))
    });
    FakeLocalRuntime::enter(|rt| {
        rt.block_on(run::<FakeLocalRuntime, LocalMode>(
            forced,
            uri_str,
            wall_uri_str,
            make_wall_cache(),
            rt.unix_time(),
            |d| {
                rt.advance(d);
            },
        ))
    });
}

#[derive(Clone)]
enum ReadStep {
    WaitForWritten(&'static [u8]),
    WaitForH2StreamHeaders(u32),
    Bytes(Bytes),
    Pending,
}

fn h2_client_sent_stream_headers(written: &[u8], stream_id: u32) -> bool {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if !written.starts_with(PREFACE) {
        return false;
    }
    let mut offset = PREFACE.len();
    while written.len() >= offset + 9 {
        let len = ((written[offset] as usize) << 16)
            | ((written[offset + 1] as usize) << 8)
            | (written[offset + 2] as usize);
        let frame_type = written[offset + 3];
        let frame_stream_id = u32::from_be_bytes([
            written[offset + 5],
            written[offset + 6],
            written[offset + 7],
            written[offset + 8],
        ]) & 0x7FFF_FFFF;
        if written.len() < offset + 9 + len {
            return false;
        }
        if frame_type == 0x01 && frame_stream_id == stream_id {
            return true;
        }
        offset += 9 + len;
    }
    false
}

struct StreamState {
    steps: VecDeque<ReadStep>,
    written: Vec<u8>,
    read_waker: Option<Waker>,
}

struct ScriptedHttpStream {
    state: Arc<Mutex<StreamState>>,
}

impl ScriptedHttpStream {
    fn new(steps: VecDeque<ReadStep>) -> Self {
        Self {
            state: Arc::new(Mutex::new(StreamState {
                steps,
                written: Vec::new(),
                read_waker: None,
            })),
        }
    }
}

impl PollRead for ScriptedHttpStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        let mut state = self.state.lock().unwrap();
        loop {
            match state.steps.front_mut() {
                Some(ReadStep::WaitForWritten(needle)) => {
                    let needle = *needle;
                    if needle.is_empty() || state.written.windows(needle.len()).any(|w| w == needle)
                    {
                        state.steps.pop_front();
                        continue;
                    }
                    state.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(ReadStep::WaitForH2StreamHeaders(stream_id)) => {
                    let stream_id = *stream_id;
                    if h2_client_sent_stream_headers(&state.written, stream_id) {
                        state.steps.pop_front();
                        continue;
                    }
                    state.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(ReadStep::Bytes(chunk)) => {
                    if chunk.is_empty() {
                        state.steps.pop_front();
                        continue;
                    }
                    let n = chunk.len().min(buf.len());
                    let part = chunk.split_to(n);
                    buf[..n].copy_from_slice(&part);
                    if chunk.is_empty() {
                        state.steps.pop_front();
                    }
                    return Poll::Ready(Ok(ReadStatus::Bytes(n)));
                }
                Some(ReadStep::Pending) => {
                    state.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                None => return Poll::Ready(Ok(ReadStatus::Eof)),
            }
        }
    }
}

impl PollWrite for ScriptedHttpStream {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let waker = {
            let mut state = self.state.lock().unwrap();
            state.written.extend_from_slice(buf);
            state.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl SocketConfig for ScriptedHttpStream {
    fn set_keepalive(
        &self,
        _time: Duration,
        _interval: Option<Duration>,
        _retries: Option<u32>,
    ) -> io::Result<()> {
        Ok(())
    }
}

struct LocalStream<S> {
    inner: S,
    _local: PhantomData<Rc<()>>,
}

impl<S> LocalStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            _local: PhantomData,
        }
    }
}

impl<S: PollRead> PollRead for LocalStream<S> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        self.inner.poll_read(cx, buf)
    }
}

impl<S: PollWrite> PollWrite for LocalStream<S> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_write(cx, buf)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_flush(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_write_vectored(cx, bufs)
    }
}

impl<S: SocketConfig> SocketConfig for LocalStream<S> {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        self.inner.set_keepalive(time, interval, retries)
    }
}

#[derive(Clone)]
struct ScriptedHttpConnector {
    plans: Arc<Mutex<VecDeque<VecDeque<ReadStep>>>>,
    dials: Arc<AtomicUsize>,
}

impl ScriptedHttpConnector {
    fn new(plans: impl IntoIterator<Item = Vec<ReadStep>>) -> Self {
        Self {
            plans: Arc::new(Mutex::new(plans.into_iter().map(VecDeque::from).collect())),
            dials: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn dial_count(&self) -> usize {
        self.dials.load(Ordering::Relaxed)
    }

    fn next_stream(&self) -> ScriptedHttpStream {
        self.dials.fetch_add(1, Ordering::Relaxed);
        let steps = self
            .plans
            .lock()
            .unwrap()
            .pop_front()
            .expect("scripted connector plan exhausted");
        ScriptedHttpStream::new(steps)
    }
}

impl ConnectorSend for ScriptedHttpConnector {
    type Stream = TcpTransport<ScriptedHttpStream>;

    async fn connect(
        &self,
        _addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        TcpTransport::connected(Ok(self.next_stream()), lifetime)
    }
}

impl ConnectorLocal for ScriptedHttpConnector {
    type Stream = TcpTransport<LocalStream<ScriptedHttpStream>>;

    async fn connect(
        &self,
        _addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        TcpTransport::connected(Ok(LocalStream::new(self.next_stream())), lifetime)
    }
}

struct DelayedUploadBody<R: RuntimeCompletion> {
    sleep: Pin<Box<R::Sleep>>,
    payload: Option<Bytes>,
}

impl<R: RuntimeCompletion> DelayedUploadBody<R> {
    fn new(delay: Duration, payload: &'static [u8]) -> Self {
        Self {
            sleep: Box::pin(R::sleep(delay)),
            payload: Some(Bytes::from_static(payload)),
        }
    }
}

impl<R: RuntimeCompletion> Body for DelayedUploadBody<R> {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.payload.is_none() {
            return Poll::Ready(None);
        }
        if self.sleep.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        match self.payload.take() {
            Some(chunk) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.payload.is_none()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let rem = self.payload.as_ref().map_or(0, Bytes::len) as u64;
        http_body::SizeHint::with_exact(rem)
    }
}

#[test]
fn execute_single_first_byte_timeout_fires_for_empty_body_in_both_modes() {
    fn run<R, M>(rt: &FakeHandle)
    where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, ScriptedHttpConnector>
            + EngineMode<R, ScriptedHttpConnector, NoopObserver>,
    {
        let uri = Uri::from_static("http://192.0.2.71:8080/check");
        let forced: SocketAddr = "192.0.2.71:8080".parse().unwrap();
        let connector = ScriptedHttpConnector::new([vec![ReadStep::Pending]]);
        let engine = build_test_engine(HttpEngineBuilder::<R, _, _, M>::new(connector));
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/check")
            .header(http::header::HOST, "192.0.2.71:8080")
            .body(M::empty_body())
            .unwrap();
        let (handle, events) = make_observation_with(Interest::ATTEMPT | Interest::REQUEST_BODY);
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();
        attach_attempt_extensions(&mut req, Some(&counter), Some(&observer));
        {
            let mut fut = pin!(engine.execute_single(
                req,
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::Http1,
                    replay_body: None,
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: Some(Duration::from_millis(75)),
                    force_addr: Some(forced),
                    sign_stale_retries: false,
                    body_replayability: BodyReplayability::Empty,
                    attempt_observer: Some(&observer),
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(74));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(1));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected first_byte_timeout ReadTimeout at 75ms");
            };
            assert!(matches!(err, AioductError::ReadTimeout), "got {err:?}");
        }
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(counter.current(), 1);
        assert!(
            events.lock().unwrap().is_empty(),
            "empty body (is_end_stream=true) is not polled by hyper: {:?}",
            *events.lock().unwrap()
        );
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(run::<FakeRuntime, SendMode>);
    FakeLocalRuntime::enter(run::<FakeLocalRuntime, LocalMode>);
}

#[test]
fn execute_single_first_byte_timeout_waits_for_upload_completion_in_both_modes() {
    fn run<R, M>(rt: &FakeHandle, box_delayed: impl Fn(DelayedUploadBody<R>) -> M::BoxBody)
    where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, ScriptedHttpConnector>
            + EngineMode<R, ScriptedHttpConnector, NoopObserver>,
    {
        let uri = Uri::from_static("http://192.0.2.71:8080/check");
        let forced: SocketAddr = "192.0.2.71:8080".parse().unwrap();
        let connector = ScriptedHttpConnector::new([vec![ReadStep::Pending]]);
        let engine = build_test_engine(HttpEngineBuilder::<R, _, _, M>::new(connector));
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/check")
            .header(http::header::HOST, "192.0.2.71:8080")
            .header(http::header::CONTENT_LENGTH, "5")
            .body(box_delayed(DelayedUploadBody::<R>::new(
                Duration::from_millis(120),
                b"hello",
            )))
            .unwrap();
        let (handle, events) = make_observation_with(Interest::ATTEMPT | Interest::REQUEST_BODY);
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();
        attach_attempt_extensions(&mut req, Some(&counter), Some(&observer));
        {
            let mut fut = pin!(engine.execute_single(
                req,
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::Http1,
                    replay_body: None,
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: Some(Duration::from_millis(75)),
                    force_addr: Some(forced),
                    sign_stale_retries: false,
                    body_replayability: BodyReplayability::OneShot,
                    attempt_observer: Some(&observer),
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(119));
            assert!(
                rt.poll_until_stalled(fut.as_mut()).is_pending(),
                "first_byte_timeout must not fire before upload finishes"
            );
            rt.advance(Duration::from_millis(1));
            assert!(
                rt.poll_until_stalled(fut.as_mut()).is_pending(),
                "upload finished at 120ms; first_byte_timeout should now arm for 75ms"
            );
            rt.advance(Duration::from_millis(74));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(1));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected ReadTimeout 75ms after upload EOF");
            };
            assert!(matches!(err, AioductError::ReadTimeout), "got {err:?}");
        }
        drop(engine);
        rt.run_until_stalled();
        assert!(
            events
                .lock()
                .unwrap()
                .contains(&"request_body_ended:1:Some(5)".to_owned()),
            "unexpected events: {:?}",
            *events.lock().unwrap()
        );
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(|rt| run::<FakeRuntime, SendMode>(rt, |b| Box::pin(b)));
    FakeLocalRuntime::enter(|rt| run::<FakeLocalRuntime, LocalMode>(rt, |b| Box::pin(b)));
}

#[test]
fn execute_single_rate_limits_before_first_byte_and_cancels_in_both_modes() {
    fn run<R, M>(rt: &FakeHandle)
    where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, ScriptedHttpConnector>
            + EngineMode<R, ScriptedHttpConnector, NoopObserver>,
    {
        let uri = Uri::from_static("http://192.0.2.71:8080/check");
        let forced: SocketAddr = "192.0.2.71:8080".parse().unwrap();

        // 1. Rate limiter waits 100ms (> 75ms first_byte_timeout) before dispatch starts;
        //    first_byte_timeout must not expire during admission and request succeeds.
        let limiter = RateLimiter::for_runtime::<R>(1, Duration::from_millis(100)).unwrap();
        assert!(limiter.try_acquire(), "drain initial token");
        let connector = ScriptedHttpConnector::new([vec![
            ReadStep::WaitForWritten(b"\r\n\r\n"),
            ReadStep::Bytes(Bytes::from_static(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )),
        ]]);
        let engine = build_test_engine(
            HttpEngineBuilder::<R, _, _, M>::new(connector).rate_limiter(limiter),
        );
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/check")
            .header(http::header::HOST, "192.0.2.71:8080")
            .header(http::header::CONTENT_LENGTH, "4")
            .body(M::full_body(Bytes::from_static(b"ping")))
            .unwrap();
        let (handle, events) = make_observation_with(Interest::ATTEMPT | Interest::REQUEST_BODY);
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();
        attach_attempt_extensions(&mut req, Some(&counter), Some(&observer));
        let resp = {
            let mut fut = pin!(engine.execute_single(
                req,
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::Http1,
                    replay_body: None,
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: Some(Duration::from_millis(75)),
                    force_addr: Some(forced),
                    sign_stale_retries: false,
                    body_replayability: BodyReplayability::OneShot,
                    attempt_observer: Some(&observer),
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(99));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(1));
            let Poll::Ready(result) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("request should succeed once rate limiter admits");
            };
            result.expect("rate-limited request should succeed")
        };
        assert_eq!(resp.status(), StatusCode::OK);
        let body = rt.block_on(resp.bytes()).unwrap();
        assert_eq!(body, Bytes::from_static(b"ok"));
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "rate_limit:1:started",
                "rate_limit:1:admitted",
                "request_body_ended:1:Some(4)",
            ]
        );

        // 2. Dropping a pending execute_single during rate-limit admission emits
        //    `RateLimitState::Cancelled`, leaves zero dials, and clears timers.
        let limiter = RateLimiter::for_runtime::<R>(1, Duration::from_millis(100)).unwrap();
        assert!(limiter.try_acquire(), "drain initial token");
        let connector = ScriptedHttpConnector::new([]);
        let engine = build_test_engine(
            HttpEngineBuilder::<R, _, _, M>::new(connector.clone()).rate_limiter(limiter),
        );
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/check")
            .header(http::header::HOST, "192.0.2.71:8080")
            .body(M::empty_body())
            .unwrap();
        let (handle, events) = make_observation_with(Interest::ATTEMPT);
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();
        attach_attempt_extensions(&mut req, Some(&counter), Some(&observer));
        {
            let mut fut = pin!(engine.execute_single(
                req,
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::Http1,
                    replay_body: None,
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: Some(Duration::from_millis(75)),
                    force_addr: Some(forced),
                    sign_stale_retries: false,
                    body_replayability: BodyReplayability::Empty,
                    attempt_observer: Some(&observer),
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert_eq!(rt.pending_timers(), 1);
        }
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(connector.dial_count(), 0);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["rate_limit:1:started", "rate_limit:1:cancelled"]
        );
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(run::<FakeRuntime, SendMode>);
    FakeLocalRuntime::enter(run::<FakeLocalRuntime, LocalMode>);
}

#[test]
fn rebuild_request_replays_body_observes_source_and_signs_for_both_modes() {
    let sign_config = || {
        MessageSignatureConfig::new("sig1")
            .unwrap()
            .component(MessageSignatureComponent::method())
    };
    let uri = Uri::from_static("http://example.test/replay");

    async fn verify_mode<R, M>(
        engine: &HttpEngineInner<R, FailingConnector, M>,
        uri: &Uri,
        sign_calls: &Arc<AtomicUsize>,
        advance: impl Fn(Duration),
    ) where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, FailingConnector>,
    {
        let (handle, events) = make_observation_with(Interest::ATTEMPT | Interest::REQUEST_BODY);
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();
        let mut template = Request::builder()
            .method(Method::POST)
            .uri("/replay")
            .header(http::header::HOST, "example.test")
            .body(M::empty_body())
            .unwrap();
        attach_attempt_extensions(&mut template, Some(&counter), Some(&observer));
        let head = ReplayableRequestHead::capture(&template);
        let payload = Some(Bytes::from_static(b"replayed"));

        // 1. `sign == true`: replays body, increments attempt counter, wraps observed source,
        //    and runs async message signer.
        let rebuilt = engine
            .rebuild_request(
                head.clone(),
                payload.as_ref(),
                uri,
                Some(&observer),
                true,
                DispatchDeadline::default(),
            )
            .await
            .expect("signed rebuild should succeed");
        assert_eq!(counter.current(), 1);
        assert_eq!(sign_calls.load(Ordering::Relaxed), 1);
        assert!(rebuilt.headers().contains_key("signature"));
        assert!(rebuilt.headers().contains_key("signature-input"));
        let collected = rebuilt.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(collected, Bytes::from_static(b"replayed"));
        assert_eq!(
            *events.lock().unwrap(),
            vec!["request_body_ended:1:Some(8)"]
        );

        // 2. `sign == false`: skips signing even when engine has a signer configured.
        let unsigned = engine
            .rebuild_request(
                head.clone(),
                payload.as_ref(),
                uri,
                Some(&observer),
                false,
                DispatchDeadline::default(),
            )
            .await
            .expect("unsigned rebuild should succeed");
        assert_eq!(counter.current(), 2);
        assert_eq!(sign_calls.load(Ordering::Relaxed), 1);
        assert!(!unsigned.headers().contains_key("signature"));
        let _ = unsigned.into_body().collect().await.unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "request_body_ended:1:Some(8)",
                "request_body_ended:2:Some(8)"
            ]
        );

        // 3. Expired deadline aborts yielding async signer with Timeout.
        let timeouts = AttemptTimeouts::with_clock(
            engine.core.clock.clock_for_runtime::<R>(),
            None,
            Some(Duration::from_millis(5)),
        );
        let mut fut = pin!(engine.rebuild_request(
            head,
            payload.as_ref(),
            uri,
            Some(&observer),
            true,
            timeouts.request_deadline(),
        ));
        assert!(poll_once(fut.as_mut()).is_pending());
        advance(Duration::from_millis(5));
        let err = fut
            .await
            .err()
            .expect("expired deadline must abort signing");
        assert!(matches!(err, AioductError::Timeout), "got {err:?}");
        assert_eq!(sign_calls.load(Ordering::Relaxed), 1);
    }

    FakeRuntime::enter(|rt| {
        let (connector, _dials) = FailingConnector::new();
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let sign_calls_ref = sign_calls.clone();
        let engine = build_test_engine(
            HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(connector)
                .message_signature_async(sign_config(), move |_base: MessageSignatureBase| {
                    let sign_calls = sign_calls_ref.clone();
                    async move {
                        FakeRuntime::sleep(Duration::from_millis(10)).await;
                        sign_calls.fetch_add(1, Ordering::Relaxed);
                        Ok(vec![0x11, 0x22])
                    }
                }),
        );
        rt.block_on(verify_mode::<FakeRuntime, SendMode>(
            &engine,
            &uri,
            &sign_calls,
            |d| {
                rt.advance(d);
            },
        ));
        assert_eq!(rt.pending_timers(), 0);
    });

    FakeLocalRuntime::enter(|rt| {
        let (connector, _dials) = FailingConnector::new();
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let sign_calls_ref = sign_calls.clone();
        let engine = build_test_engine(
            HttpEngineBuilder::<FakeLocalRuntime, _, _, LocalMode>::new(connector)
                .message_signature_async(sign_config(), move |_base: MessageSignatureBase| {
                    let sign_calls = sign_calls_ref.clone();
                    let marker = Rc::new(Cell::new(0_usize));
                    async move {
                        FakeLocalRuntime::sleep(Duration::from_millis(10)).await;
                        marker.set(marker.get() + 1);
                        sign_calls.fetch_add(marker.get(), Ordering::Relaxed);
                        Ok(vec![0x33, 0x44])
                    }
                }),
        );
        rt.block_on(verify_mode::<FakeLocalRuntime, LocalMode>(
            &engine,
            &uri,
            &sign_calls,
            |d| {
                rt.advance(d);
            },
        ));
        assert_eq!(rt.pending_timers(), 0);
    });
}

const H2_SERVER_SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
const H2_OK_200_HEADERS: &[u8] = &[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88];
const H2_RST_REFUSED_STREAM_1: &[u8] = &[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7];
const H2_GOAWAY_LAST_0: &[u8] = &[
    0, 0, 8, 7, 0, 0, 0, 0, 0, // frame header: len=8, type=GOAWAY(7), stream=0
    0, 0, 0, 0, // last_stream_id=0
    0, 0, 0, 0, // error_code=NO_ERROR(0)
];
const H2_GOAWAY_LAST_1_INTERNAL_ERROR: &[u8] = &[
    0, 0, 8, 7, 0, 0, 0, 0, 0, // frame header: len=8, type=GOAWAY(7), stream=0
    0, 0, 0, 1, // last_stream_id=1 (stream 1 may have been processed)
    0, 0, 0, 2, // error_code=INTERNAL_ERROR(2)
];

fn h2_method_sign_config() -> MessageSignatureConfig {
    MessageSignatureConfig::new("sig1")
        .unwrap()
        .component(MessageSignatureComponent::method())
}

fn build_delayed_signed_send_engine(
    connector: ScriptedHttpConnector,
    sign_calls: Arc<AtomicUsize>,
) -> HttpEngineInner<FakeRuntime, ScriptedHttpConnector, SendMode> {
    build_test_engine(
        HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(connector).message_signature_async(
            h2_method_sign_config(),
            move |_base: MessageSignatureBase| {
                let calls = sign_calls.clone();
                async move {
                    FakeRuntime::sleep(Duration::from_millis(50)).await;
                    calls.fetch_add(1, Ordering::Relaxed);
                    Ok(vec![0x55, 0x66])
                }
            },
        ),
    )
}

fn build_delayed_signed_local_engine(
    connector: ScriptedHttpConnector,
    sign_calls: Arc<AtomicUsize>,
) -> HttpEngineInner<FakeLocalRuntime, ScriptedHttpConnector, LocalMode> {
    build_test_engine(
        HttpEngineBuilder::<FakeLocalRuntime, _, _, LocalMode>::new(connector)
            .message_signature_async(
                h2_method_sign_config(),
                move |_base: MessageSignatureBase| {
                    let calls = sign_calls.clone();
                    let marker = Rc::new(Cell::new(0_usize));
                    async move {
                        FakeLocalRuntime::sleep(Duration::from_millis(50)).await;
                        marker.set(marker.get() + 1);
                        calls.fetch_add(marker.get(), Ordering::Relaxed);
                        Ok(vec![0x77, 0x88])
                    }
                },
            ),
    )
}

#[test]
fn execute_single_retries_exact_h2_return_in_both_modes() {
    // Pre-populated pooled H2 connection is closed right after `pool.checkout`
    // hits, so hyper returns the exact unsent request (`PooledSendOutcome::Recovered`),
    // `classify_pooled_send_result` returns `PooledSendDecision::Retry`, and
    // `execute_single` loops to dial a fresh H2 peer. `POST` + `OneShot` makes
    // `RebuildAndRetry` impossible, and `counter.current() == 1` + zero
    // `RetryScheduled` events proves no rebuild occurred.
    struct CloseGroupOnPoolHit {
        group: TaskGroup,
        attempt_events: Arc<Mutex<Vec<String>>>,
    }

    impl Observer for CloseGroupOnPoolHit {
        type Context = ();
        type Observation = Self;
        type ConnectionObservation = NoopConnectionObservation;

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (
                Interest::CONNECTION_ACQUISITION | Interest::ATTEMPT,
                Self {
                    group: self.group.clone(),
                    attempt_events: self.attempt_events.clone(),
                },
            )
        }
    }

    impl RequestObservation for CloseGroupOnPoolHit {
        fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
            if matches!(
                event,
                ConnectionAcquisitionEvent::PoolLookup {
                    result: PoolLookupResult::Hit,
                    ..
                }
            ) {
                self.group.close();
            }
        }

        fn on_attempt(&self, event: &AttemptEvent<'_>) {
            if let AttemptEvent::RetryScheduled {
                attempt,
                next_attempt,
                ..
            } = event
            {
                self.attempt_events
                    .lock()
                    .unwrap()
                    .push(format!("retry:{attempt}->{next_attempt}"));
            }
        }
    }

    fn run<R, M, S>(rt: &FakeHandle, wrap_stream: impl Fn(ScriptedHttpStream) -> S)
    where
        R: RuntimeCompletion,
        S: PollRead + PollWrite + Unpin + 'static,
        M: ExecuteDriverMode<R, ScriptedHttpConnector>
            + EngineMode<R, ScriptedHttpConnector, NoopObserver>
            + ConnectProtocolMode<R, S>,
    {
        let uri = Uri::from_static("http://192.0.2.72:8080/h2");
        let forced: SocketAddr = "192.0.2.72:8080".parse().unwrap();
        let mut pool_key = PoolKey::with_hint_and_route(
            http::uri::Scheme::HTTP,
            uri.authority().unwrap().clone(),
            ProtocolHint::H2c,
            ProxyRoute::DIRECT,
        );
        pool_key.forced_addr = Some(forced);

        let connector = ScriptedHttpConnector::new([vec![
            ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
            ReadStep::WaitForH2StreamHeaders(1),
            ReadStep::Bytes(Bytes::from_static(H2_OK_200_HEADERS)),
            ReadStep::Pending,
        ]]);
        let engine = build_test_engine(HttpEngineBuilder::<R, _, _, M>::new(connector.clone()));
        let stale_group = TaskGroup::default();
        let stale_stream = ScriptedHttpStream::new(VecDeque::from([
            ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
            ReadStep::Pending,
        ]));
        let pooled = rt
            .block_on(engine.connect_h2_prior_knowledge_with_observation(
                wrap_stream(stale_stream),
                None,
                stale_group.clone(),
            ))
            .expect("pooled H2 connect should succeed");
        rt.run_until_stalled();
        engine.core.pool.checkin(pool_key, pooled);

        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/h2")
            .header(http::header::HOST, "192.0.2.72:8080")
            .body(M::empty_body())
            .unwrap();
        let attempt_events = Arc::new(Mutex::new(Vec::new()));
        let close_observer = CloseGroupOnPoolHit {
            group: stale_group,
            attempt_events: attempt_events.clone(),
        };
        let handle = RequestObservationHandle::new(
            &close_observer,
            RequestInfo {
                method: &Method::POST,
                initial_uri: &uri,
            },
            None,
        )
        .unwrap();
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();
        attach_attempt_extensions(&mut req, Some(&counter), Some(&observer));
        let resp = rt
            .block_on(engine.execute_single(
                req,
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::H2c,
                    replay_body: None,
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: Some(Duration::from_millis(50)),
                    force_addr: Some(forced),
                    sign_stale_retries: false,
                    body_replayability: BodyReplayability::OneShot,
                    attempt_observer: Some(&observer),
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ))
            .expect("H2 exact return should retry onto fresh connection");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(counter.current(), 1);
        assert!(attempt_events.lock().unwrap().is_empty());
        assert_eq!(connector.dial_count(), 1);
        let stats = engine.pool_stats();
        assert_eq!((stats.checkout_hits, stats.stale_reuse_retries), (1, 1));
        drop(resp);
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(|rt| run::<FakeRuntime, SendMode, ScriptedHttpStream>(rt, |s| s));
    FakeLocalRuntime::enter(|rt| {
        run::<FakeLocalRuntime, LocalMode, LocalStream<ScriptedHttpStream>>(rt, LocalStream::new)
    });
}

#[test]
fn execute_single_fresh_h2_refused_stream_clears_first_byte_in_both_modes() {
    // Fresh H2 peer returns `REFUSED_STREAM` on stream 1. Unlike pooled send,
    // `send_on_connection_with_first_byte_timeout` does not clear `FirstByte` on
    // error, so `execute_single` -> `H2Recovery::claim(..., first_byte.as_ref())`
    // is the sole place clearing `FirstByte`, allowing the 50ms async re-signing
    // (> 30ms `first_byte_timeout`) to complete before dispatching attempt 2.
    fn run<R, M>(
        rt: &FakeHandle,
        make_signed_engine: impl Fn(
            ScriptedHttpConnector,
            Arc<AtomicUsize>,
        ) -> HttpEngineInner<R, ScriptedHttpConnector, M>,
    ) where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, ScriptedHttpConnector>,
    {
        let uri = Uri::from_static("http://192.0.2.72:8080/h2");
        let forced: SocketAddr = "192.0.2.72:8080".parse().unwrap();
        let connector = ScriptedHttpConnector::new([
            vec![
                ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                ReadStep::WaitForH2StreamHeaders(1),
                ReadStep::Bytes(Bytes::from_static(H2_RST_REFUSED_STREAM_1)),
                ReadStep::Pending,
            ],
            vec![
                ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                ReadStep::WaitForH2StreamHeaders(1),
                ReadStep::Bytes(Bytes::from_static(H2_OK_200_HEADERS)),
                ReadStep::Pending,
            ],
        ]);
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let engine = make_signed_engine(connector.clone(), sign_calls.clone());

        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/h2")
            .header(http::header::HOST, "192.0.2.72:8080")
            .body(M::empty_body())
            .unwrap();
        let (handle, events) = make_observation_with(Interest::ATTEMPT);
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();
        attach_attempt_extensions(&mut req, Some(&counter), Some(&observer));
        let resp = rt
            .block_on(engine.execute_single(
                req,
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::H2c,
                    replay_body: None,
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: Some(Duration::from_millis(30)),
                    force_addr: Some(forced),
                    sign_stale_retries: true,
                    body_replayability: BodyReplayability::Empty,
                    attempt_observer: Some(&observer),
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ))
            .expect("fresh H2 ProvenUnprocessed recovery should clear FirstByte and succeed");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(counter.current(), 2);
        assert_eq!(sign_calls.load(Ordering::Relaxed), 1);
        assert_eq!(connector.dial_count(), 2);
        assert_eq!(engine.pool_stats().checkout_hits, 0);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["failed:1", "retry:1->2:error"]
        );
        drop(resp);
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(|rt| {
        run::<FakeRuntime, SendMode>(rt, build_delayed_signed_send_engine);
    });
    FakeLocalRuntime::enter(|rt| {
        run::<FakeLocalRuntime, LocalMode>(rt, build_delayed_signed_local_engine);
    });
}

#[test]
fn execute_single_h2_goaway_keeps_first_byte_during_rebuild_in_both_modes() {
    // Fresh H2 peer sends GOAWAY(last_stream_id=1, INTERNAL_ERROR) after
    // receiving stream 1 HEADERS -> stream 1 <= last_stream_id (ambiguous), so
    // `H2Recovery::claim` retains the armed `FirstByte` deadline (30ms), and
    // `race_deadline(rebuild, timer)` aborts the 50ms async re-signing with
    // `ReadTimeout` at 30ms.
    fn run<R, M>(
        rt: &FakeHandle,
        make_signed_engine: impl Fn(
            ScriptedHttpConnector,
            Arc<AtomicUsize>,
        ) -> HttpEngineInner<R, ScriptedHttpConnector, M>,
    ) where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, ScriptedHttpConnector>,
    {
        let uri = Uri::from_static("http://192.0.2.72:8080/h2");
        let forced: SocketAddr = "192.0.2.72:8080".parse().unwrap();
        let connector = ScriptedHttpConnector::new([vec![
            ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
            ReadStep::WaitForH2StreamHeaders(1),
            ReadStep::Bytes(Bytes::from_static(H2_GOAWAY_LAST_1_INTERNAL_ERROR)),
        ]]);
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let engine = make_signed_engine(connector.clone(), sign_calls.clone());
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/h2")
            .header(http::header::HOST, "192.0.2.72:8080")
            .body(M::empty_body())
            .unwrap();
        let (handle, events) = make_observation_with(Interest::ATTEMPT);
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();
        attach_attempt_extensions(&mut req, Some(&counter), Some(&observer));
        {
            let mut fut = pin!(engine.execute_single(
                req,
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::H2c,
                    replay_body: None,
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: Some(Duration::from_millis(30)),
                    force_addr: Some(forced),
                    sign_stale_retries: true,
                    body_replayability: BodyReplayability::Empty,
                    attempt_observer: Some(&observer),
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(29));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(1));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected ReadTimeout during AmbiguousTransportFailure rebuild");
            };
            assert!(matches!(err, AioductError::ReadTimeout), "got {err:?}");
        }
        assert_eq!(sign_calls.load(Ordering::Relaxed), 0);
        assert_eq!(connector.dial_count(), 1);
        assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["failed:1", "retry:1->2:stale"]
        );
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(|rt| {
        run::<FakeRuntime, SendMode>(rt, build_delayed_signed_send_engine);
    });
    FakeLocalRuntime::enter(|rt| {
        run::<FakeLocalRuntime, LocalMode>(rt, build_delayed_signed_local_engine);
    });
}

#[test]
fn execute_single_h2_goaway_unprocessed_clears_first_byte_in_both_modes() {
    // Fresh H2 peer sends GOAWAY(last_stream_id=0, NO_ERROR) after receiving
    // stream 1 HEADERS -> RFC 9113 §6.8 proves stream 1 (> 0) was not
    // processed, so `H2Recovery::claim` clears the armed `FirstByte` deadline
    // and lets the 50ms async re-signing + retry on connection 2 succeed.
    fn run<R, M>(
        rt: &FakeHandle,
        make_signed_engine: impl Fn(
            ScriptedHttpConnector,
            Arc<AtomicUsize>,
        ) -> HttpEngineInner<R, ScriptedHttpConnector, M>,
    ) where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, ScriptedHttpConnector>,
    {
        let uri = Uri::from_static("http://192.0.2.73:8080/h2");
        let forced: SocketAddr = "192.0.2.73:8080".parse().unwrap();
        let connector = ScriptedHttpConnector::new([
            vec![
                ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                ReadStep::WaitForH2StreamHeaders(1),
                ReadStep::Bytes(Bytes::from_static(H2_GOAWAY_LAST_0)),
            ],
            vec![
                ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                ReadStep::WaitForH2StreamHeaders(1),
                ReadStep::Bytes(Bytes::from_static(H2_OK_200_HEADERS)),
            ],
        ]);
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let engine = make_signed_engine(connector.clone(), sign_calls.clone());
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/h2")
            .header(http::header::HOST, "192.0.2.73:8080")
            .body(M::empty_body())
            .unwrap();
        let (handle, events) = make_observation_with(Interest::ATTEMPT);
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();
        attach_attempt_extensions(&mut req, Some(&counter), Some(&observer));
        let resp = {
            let mut fut = pin!(engine.execute_single(
                req,
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::H2c,
                    replay_body: Some(Bytes::new()),
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: Some(Duration::from_millis(30)),
                    force_addr: Some(forced),
                    sign_stale_retries: true,
                    body_replayability: BodyReplayability::Empty,
                    attempt_observer: Some(&observer),
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(50));
            let Poll::Ready(Ok(resp)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected ProvenUnprocessed GOAWAY retry to clear FirstByte and succeed");
            };
            resp
        };
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(sign_calls.load(Ordering::Relaxed), 1);
        assert_eq!(connector.dial_count(), 2);
        assert_eq!(engine.pool_stats().stale_reuse_retries, 0);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["failed:1", "retry:1->2:error"]
        );
        drop(resp);
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(|rt| {
        run::<FakeRuntime, SendMode>(rt, build_delayed_signed_send_engine);
    });
    FakeLocalRuntime::enter(|rt| {
        run::<FakeLocalRuntime, LocalMode>(rt, build_delayed_signed_local_engine);
    });
}

#[test]
fn execute_preserves_pre_pending_await_retry_after_receipt_on_fresh_and_pooled_h1_in_both_modes() {
    struct KeepAliveReplyState {
        pending_response: Option<&'static [u8]>,
        current_response: Bytes,
        write_buf: Vec<u8>,
        read_waker: Option<Waker>,
    }

    #[derive(Clone)]
    struct KeepAliveReplyStream {
        state: Arc<Mutex<KeepAliveReplyState>>,
    }

    impl KeepAliveReplyStream {
        fn new(initial_response: &'static [u8]) -> Self {
            Self {
                state: Arc::new(Mutex::new(KeepAliveReplyState {
                    pending_response: Some(initial_response),
                    current_response: Bytes::new(),
                    write_buf: Vec::new(),
                    read_waker: None,
                })),
            }
        }

        fn arm_next(&self, response: &'static [u8]) {
            let mut state = self.state.lock().unwrap();
            state.pending_response = Some(response);
            state.current_response = Bytes::new();
            state.write_buf.clear();
        }
    }

    impl PollRead for KeepAliveReplyStream {
        fn poll_read(
            &mut self,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            let mut state = self.state.lock().unwrap();
            if state.current_response.is_empty() {
                state.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = state.current_response.len().min(buf.len());
            let chunk = state.current_response.split_to(n);
            buf[..n].copy_from_slice(&chunk);
            Poll::Ready(Ok(ReadStatus::Bytes(n)))
        }
    }

    impl PollWrite for KeepAliveReplyStream {
        fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let waker = {
                let mut state = self.state.lock().unwrap();
                state.write_buf.extend_from_slice(buf);
                if state.pending_response.is_some()
                    && let Some(pos) = state.write_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    state.write_buf.drain(..pos + 4);
                    if let Some(resp) = state.pending_response.take() {
                        state.current_response = Bytes::from_static(resp);
                    }
                    state.read_waker.take()
                } else {
                    None
                }
            };
            if let Some(waker) = waker {
                waker.wake();
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SocketConfig for KeepAliveReplyStream {
        fn set_keepalive(
            &self,
            _time: Duration,
            _interval: Option<Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    /// Streaming body whose first `is_end_stream()` call (in `dispatch_common`)
    /// reports `true` so `finish_response_with_receipt` enters the synchronous
    /// `request_body_empty` `pending.await` branch, while Hyper's subsequent
    /// `is_end_stream()` sees `false` and holds H1 readiness until `release()`
    /// yields EOF `None`.
    struct ParkH1Gate {
        released: bool,
        waker: Option<Waker>,
    }

    struct ParkH1Body {
        end_stream_calls: AtomicUsize,
        gate: Arc<Mutex<ParkH1Gate>>,
    }

    impl ParkH1Body {
        fn new() -> (Self, Arc<Mutex<ParkH1Gate>>) {
            let gate = Arc::new(Mutex::new(ParkH1Gate {
                released: false,
                waker: None,
            }));
            (
                Self {
                    end_stream_calls: AtomicUsize::new(0),
                    gate: Arc::clone(&gate),
                },
                gate,
            )
        }
    }

    impl Body for ParkH1Body {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let mut gate = self.gate.lock().unwrap();
            if gate.released {
                Poll::Ready(None)
            } else {
                gate.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }

        fn is_end_stream(&self) -> bool {
            self.end_stream_calls.fetch_add(1, Ordering::Relaxed) == 0
        }
    }

    #[derive(Clone)]
    struct KeepAliveConnector {
        stream: KeepAliveReplyStream,
        dials: Arc<AtomicUsize>,
    }

    impl ConnectorSend for KeepAliveConnector {
        type Stream = TcpTransport<KeepAliveReplyStream>;

        async fn connect(
            &self,
            _addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            TcpTransport::connected(Ok(self.stream.clone()), lifetime)
        }
    }

    impl ConnectorLocal for KeepAliveConnector {
        type Stream = TcpTransport<KeepAliveReplyStream>;

        async fn connect(
            &self,
            _addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            TcpTransport::connected(Ok(self.stream.clone()), lifetime)
        }
    }

    fn run<R, M>(rt: &FakeHandle, wrap_body: impl Fn(ParkH1Body) -> StreamingBody<M>)
    where
        R: RuntimeCompletion,
        M: ExecuteDriverMode<R, KeepAliveConnector>
            + EngineMode<R, KeepAliveConnector, NoopObserver>,
    {
        const RETRY_AFTER_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nRetry-After: 5\r\nConnection: keep-alive\r\n\r\n";

        let uri = Uri::from_static("http://example.test/gated-h1");
        let forced: SocketAddr = "192.0.2.74:80".parse().unwrap();
        let stream = KeepAliveReplyStream::new(RETRY_AFTER_503);
        let dials = Arc::new(AtomicUsize::new(0));
        let connector = KeepAliveConnector {
            stream: stream.clone(),
            dials: Arc::clone(&dials),
        };
        let engine = HttpEngineBuilder::<R, _, _, M>::new(connector)
            .build()
            .unwrap();
        let finalized = Mutex::new(FinalizedRequestState::new(
            Method::POST,
            BodyReplayability::OneShot,
            2,
            None,
        ));

        for (label, with_finalized, expect_stamp, expected_dials) in [
            ("fresh-h1-with-retry", true, true, 1),
            ("pooled-h1-with-retry", true, true, 1),
            ("pooled-h1-without-retry", false, false, 1),
        ] {
            if label != "fresh-h1-with-retry" {
                stream.arm_next(RETRY_AFTER_503);
            }
            let (body, gate) = ParkH1Body::new();
            let clock = engine.inner.core.clock.clock_for_runtime::<R>();
            let t_before = clock.now();
            let input = ExecuteInput::<M> {
                method: Method::POST,
                original_uri: uri.clone(),
                headers: HeaderMap::new(),
                body: Some(RequestBody::Streaming(wrap_body(body))),
                version: None,
                timeouts: AttemptTimeouts::with_clock(clock, None, None),
                read_timeout: None,
                no_decompression: false,
                bypass_cache: false,
                force_addr: Some(forced),
                protocol_hint: ProtocolHint::Http1,
                extended_connect_protocol: None,
                automatic_content_digest: false,
                original_fragment: None,
                finalized_request: with_finalized.then_some(&finalized),
                retry_peers: None,
            };
            let mut exec_fut = pin!(engine.inner.execute(input, None, None, None));
            let poll = rt.poll_until_stalled(exec_fut.as_mut());
            assert!(
                poll.is_pending(),
                "{label}: execute must park on finish_response_with_receipt pending.await, got {poll:?}"
            );
            rt.advance(Duration::from_secs(2));
            {
                let mut g = gate.lock().unwrap();
                g.released = true;
                if let Some(waker) = g.waker.take() {
                    waker.wake();
                }
            }
            let Poll::Ready(Ok(pending)) = rt.poll_until_stalled(exec_fut.as_mut()) else {
                panic!("{label}: execute must resolve once H1 completes and returns to pool");
            };
            assert_eq!(pending.status(), StatusCode::SERVICE_UNAVAILABLE, "{label}");
            assert_eq!(dials.load(Ordering::Relaxed), expected_dials, "{label}");
            assert!(
                pending
                    .response
                    .extensions()
                    .get::<RetryAfterReceivedAt>()
                    .is_none(),
                "{label}: RetryAfterReceivedAt must never leak onto PendingResponse"
            );
            if expect_stamp {
                assert_eq!(
                    pending.received_at,
                    Some(t_before),
                    "{label}: received_at must preserve the pre-pending.await timestamp"
                );
                assert_eq!(
                    clock.now().saturating_duration_since(t_before),
                    Duration::from_secs(2),
                    "{label}: 2s must have elapsed during pending.await"
                );
            } else {
                assert_eq!(pending.received_at, None, "{label}");
            }
        }

        drop(engine);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(|rt| run::<FakeRuntime, SendMode>(rt, StreamingBody::new));
    FakeLocalRuntime::enter(|rt| run::<FakeLocalRuntime, LocalMode>(rt, StreamingBody::local));
}

#[test]
fn execute_single_post_after_1xx_refused_stream_is_not_replayed_in_both_modes() {
    // 100 Continue HEADERS on stream 1 (END_HEADERS=0x04, no END_STREAM):
    // HPACK literal without indexing: `:status` (static index 8) = "100".
    const H2_100_CONTINUE_HEADERS_1: &[u8] = &[
        0, 0, 5, 1, 4, 0, 0, 0, 1, // len=5, type=HEADERS(1), flags=END_HEADERS(4), sid=1
        0x08, 0x03, b'1', b'0', b'0',
    ];

    fn run<R, M>(rt: &FakeHandle)
    where
        R: RuntimeCompletion<Mode = M>,
        M: ExecuteDriverMode<R, ScriptedHttpConnector> + EngineMode<R, ScriptedHttpConnector>,
    {
        let uri = Uri::from_static("http://192.0.2.73:8080/submit");
        let forced: SocketAddr = "192.0.2.73:8080".parse().unwrap();
        let connector = ScriptedHttpConnector::new([
            vec![
                ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                ReadStep::WaitForH2StreamHeaders(1),
                ReadStep::Bytes(Bytes::from_static(H2_100_CONTINUE_HEADERS_1)),
                ReadStep::Bytes(Bytes::from_static(H2_RST_REFUSED_STREAM_1)),
                ReadStep::Pending,
            ],
            // Second connection must never be dialed for a post-1xx POST reset.
            vec![
                ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                ReadStep::WaitForH2StreamHeaders(1),
                ReadStep::Bytes(Bytes::from_static(H2_OK_200_HEADERS)),
                ReadStep::Pending,
            ],
        ]);
        let engine = build_test_engine(HttpEngineBuilder::<R, _, _, M>::new(connector.clone()));
        let body_bytes = Bytes::from_static(b"non-idempotent-payload");
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/submit")
            .header(http::header::HOST, "192.0.2.73:8080")
            .body(M::full_body(body_bytes.clone()))
            .unwrap();
        let (handle, _events) = make_observation_with(Interest::ATTEMPT);
        let counter = handle.attempt_counter().unwrap();
        let observer = handle.attempt_observer().unwrap();
        attach_attempt_extensions(&mut req, Some(&counter), Some(&observer));

        let err = rt
            .block_on(engine.execute_single(
                req,
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::H2c,
                    replay_body: Some(body_bytes),
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: None,
                    force_addr: Some(forced),
                    sign_stale_retries: false,
                    body_replayability: BodyReplayability::Replayable,
                    attempt_observer: Some(&observer),
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ))
            .expect_err("POST reset with REFUSED_STREAM after 100 Continue must not be replayed");

        assert!(
            err.http_protocol()
                .is_some_and(crate::HttpProtocolError::is_remote_h2_refused_stream),
            "expected remote REFUSED_STREAM error, got {err:?}"
        );
        assert_eq!(
            counter.current(),
            1,
            "post-1xx REFUSED_STREAM must not trigger a replay attempt"
        );
        assert_eq!(connector.dial_count(), 1);

        drop(engine);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(run::<FakeRuntime, SendMode>);
    FakeLocalRuntime::enter(run::<FakeLocalRuntime, LocalMode>);
}

#[test]
fn pooled_goaway_unprocessed_stream_releases_in_flight_charge_during_sibling_drain() {
    // Stream 1 response headers without END_STREAM (keeps sibling stream 1 open),
    // followed by GOAWAY(last_stream_id=1, NO_ERROR) rejecting stream 3 as
    // `ProvenUnprocessed(Http2GoAway)`.
    const H2_OK_200_HEADERS_OPEN_1: &[u8] = &[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88];
    const H2_GOAWAY_LAST_1_NO_ERROR: &[u8] = &[
        0, 0, 8, 7, 0, 0, 0, 0, 0, // len=8, type=GOAWAY(7), stream=0
        0, 0, 0, 1, // last_stream_id=1 (stream 1 accepted, stream 3 unprocessed)
        0, 0, 0, 0, // error_code=NO_ERROR(0)
    ];

    fn run<R, M>(rt: &FakeHandle)
    where
        R: RuntimeCompletion<Mode = M>,
        M: ExecuteDriverMode<R, ScriptedHttpConnector> + EngineMode<R, ScriptedHttpConnector>,
    {
        let uri = Uri::from_static("http://192.0.2.74:8080/stream");
        let forced: SocketAddr = "192.0.2.74:8080".parse().unwrap();
        let connector = ScriptedHttpConnector::new([
            vec![
                ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                ReadStep::WaitForH2StreamHeaders(1),
                ReadStep::Bytes(Bytes::from_static(H2_OK_200_HEADERS_OPEN_1)),
                ReadStep::WaitForH2StreamHeaders(3),
                ReadStep::Bytes(Bytes::from_static(H2_GOAWAY_LAST_1_NO_ERROR)),
                ReadStep::Pending,
            ],
            // Second connection handles the replayed stream 3 request cleanly.
            vec![
                ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                ReadStep::WaitForH2StreamHeaders(1),
                ReadStep::Bytes(Bytes::from_static(H2_OK_200_HEADERS)),
                ReadStep::Pending,
            ],
        ]);
        let engine = build_test_engine(
            HttpEngineBuilder::<R, _, _, M>::new(connector.clone())
                .pool_max_connections_per_key(2)
                .pool_max_in_flight_requests_per_connection(8),
        );

        let make_req = || {
            Request::builder()
                .method(Method::GET)
                .uri("/stream")
                .header(http::header::HOST, "192.0.2.74:8080")
                .body(M::empty_body())
                .unwrap()
        };

        // Stream 1 opens on conn 1 and stays live (body not yet ended).
        let resp1 = rt
            .block_on(engine.execute_single(
                make_req(),
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::H2c,
                    replay_body: None,
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: None,
                    force_addr: Some(forced),
                    sign_stale_retries: false,
                    body_replayability: BodyReplayability::Empty,
                    attempt_observer: None,
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ))
            .expect("sibling stream 1 should receive 200 headers");
        assert_eq!(engine.pool_stats().in_flight_requests, 1);

        // Stream 3 reuses conn 1, gets rejected by GOAWAY(last_stream_id=1),
        // completes its H2Lease on conn 1, and replays cleanly on conn 2.
        let resp2 = rt
            .block_on(engine.execute_single(
                make_req(),
                ExecuteSingleContext {
                    original_uri: &uri,
                    protocol_hint: ProtocolHint::H2c,
                    replay_body: None,
                    timeouts: AttemptTimeouts::with_clock(
                        engine.core.clock.clock_for_runtime::<R>(),
                        None,
                        None,
                    ),
                    write_timeout: None,
                    first_byte_timeout: None,
                    force_addr: Some(forced),
                    sign_stale_retries: false,
                    body_replayability: BodyReplayability::Empty,
                    attempt_observer: None,
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ))
            .expect("unprocessed GOAWAY stream should replay cleanly on conn 2");
        assert!(rt.block_on(resp2.bytes()).unwrap().is_empty());

        // Only sibling stream 1 remains in flight; conn 1's unprocessed GOAWAY
        // lease must NOT leak `ExchangeBudget::charged` during drain.
        assert_eq!(
            engine.pool_stats().in_flight_requests,
            1,
            "unprocessed GOAWAY lease must not inflate in_flight_requests while sibling drains"
        );
        assert_eq!(connector.dial_count(), 2);

        drop(resp1);
        rt.run_until_stalled();
        assert_eq!(engine.pool_stats().in_flight_requests, 0);

        drop(engine);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(run::<FakeRuntime, SendMode>);
    FakeLocalRuntime::enter(run::<FakeLocalRuntime, LocalMode>);
}

#[test]
fn cache_request_time_excludes_rate_limit_dial_and_stale_retry_waits_across_send_and_local() {
    struct ScriptedH1State {
        responses: VecDeque<Option<&'static [u8]>>,
        pending_reply: Option<&'static [u8]>,
        current: Bytes,
        eof: bool,
        write_buf: Vec<u8>,
        read_waker: Option<Waker>,
    }

    #[derive(Clone)]
    struct ScriptedH1Stream(Arc<Mutex<ScriptedH1State>>);

    impl ScriptedH1Stream {
        fn new(responses: Vec<Option<&'static [u8]>>) -> Self {
            Self(Arc::new(Mutex::new(ScriptedH1State {
                responses: responses.into(),
                pending_reply: None,
                current: Bytes::new(),
                eof: false,
                write_buf: Vec::new(),
                read_waker: None,
            })))
        }

        /// Release the staged wire response after a simulated server RTT so
        /// pre-send `CacheReceipt::request_at` differs from post-receipt `received_at`.
        fn release_reply(&self) {
            let waker = {
                let mut state = self.0.lock().unwrap();
                let resp = state
                    .pending_reply
                    .take()
                    .expect("request headers should have been written before release_reply");
                state.current = Bytes::from_static(resp);
                state.read_waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    impl PollRead for ScriptedH1Stream {
        fn poll_read(
            &mut self,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            let mut state = self.0.lock().unwrap();
            if !state.current.is_empty() {
                let n = state.current.len().min(buf.len());
                let chunk = state.current.split_to(n);
                buf[..n].copy_from_slice(&chunk);
                return Poll::Ready(Ok(ReadStatus::Bytes(n)));
            }
            if state.eof {
                return Poll::Ready(Ok(ReadStatus::Eof));
            }
            state.read_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl PollWrite for ScriptedH1Stream {
        fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let waker = {
                let mut state = self.0.lock().unwrap();
                state.write_buf.extend_from_slice(buf);
                if let Some(pos) = state.write_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    state.write_buf.drain(..pos + 4);
                    match state.responses.pop_front() {
                        Some(Some(resp)) => {
                            state.pending_reply = Some(resp);
                            None
                        }
                        Some(None) | None => {
                            state.eof = true;
                            state.read_waker.take()
                        }
                    }
                } else {
                    None
                }
            };
            if let Some(waker) = waker {
                waker.wake();
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SocketConfig for ScriptedH1Stream {
        fn set_keepalive(
            &self,
            _time: Duration,
            _interval: Option<Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    struct DelayedDialConnector<R: RuntimeCompletion> {
        dial_delay: Duration,
        streams: Arc<Mutex<VecDeque<ScriptedH1Stream>>>,
        dials: Arc<AtomicUsize>,
        _runtime: PhantomData<fn() -> R>,
    }

    impl<R: RuntimeCompletion> Clone for DelayedDialConnector<R> {
        fn clone(&self) -> Self {
            Self {
                dial_delay: self.dial_delay,
                streams: Arc::clone(&self.streams),
                dials: Arc::clone(&self.dials),
                _runtime: PhantomData,
            }
        }
    }

    impl<R: RuntimeCompletion> DelayedDialConnector<R> {
        fn connect_impl(
            &self,
            lifetime: TransportLifetime,
        ) -> impl Future<Output = io::Result<TcpTransport<ScriptedH1Stream>>> + use<R> {
            let delay = self.dial_delay;
            let streams = Arc::clone(&self.streams);
            let dials = Arc::clone(&self.dials);
            async move {
                if !delay.is_zero() {
                    R::sleep(delay).await;
                }
                dials.fetch_add(1, Ordering::Relaxed);
                let stream = streams
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("scripted H1 stream");
                TcpTransport::connected(Ok(stream), lifetime)
            }
        }
    }

    impl<R: RuntimePoll> ConnectorSend for DelayedDialConnector<R> {
        type Stream = TcpTransport<ScriptedH1Stream>;

        fn connect(
            &self,
            _addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            self.connect_impl(lifetime)
        }
    }

    impl<R: RuntimeLocal> ConnectorLocal for DelayedDialConnector<R> {
        type Stream = TcpTransport<ScriptedH1Stream>;

        fn connect(
            &self,
            _addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> impl Future<Output = io::Result<Self::Stream>> {
            self.connect_impl(lifetime)
        }
    }

    fn run<R, M>(rt: &FakeHandle)
    where
        R: RuntimeCompletion,
        DelayedDialConnector<R>: Clone,
        M: ExecuteDriverMode<R, DelayedDialConnector<R>>
            + EngineMode<R, DelayedDialConnector<R>, NoopObserver>,
    {
        const OK_200_KA: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nCache-Control: max-age=60\r\nETag: \"v1\"\r\nConnection: keep-alive\r\n\r\nbody";
        const NOT_MODIFIED_304_KA: &[u8] =
            b"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=60\r\nETag: \"v1\"\r\nConnection: keep-alive\r\n\r\n";

        let uri = Uri::from_static("http://cache-delay.test/item");
        let forced: SocketAddr = "192.0.2.91:80".parse().unwrap();
        let cache = HttpCache::for_runtime::<R>();
        // Rate limiter with 1 token per 8s: burn the initial token so each
        // cached request must wait 8s in rate-limit admission before dispatch.
        let limiter = RateLimiter::for_runtime::<R>(1, Duration::from_secs(8)).unwrap();
        rt.block_on(limiter.acquire::<R>());

        // Conn 1: serves 200 keep-alive after a simulated 2s wire RTT, then
        // returns EOF on pooled reuse to force a stale-connection retry + 12s
        // fresh dial on Conn 2.
        let stream1 = ScriptedH1Stream::new(vec![Some(OK_200_KA), None]);
        // Conn 2: serves 304 keep-alive after the stale-retry dial + 2s RTT,
        // then serves a second 304 on pooled reuse (`dispatch_pooled_connection`).
        let stream2 =
            ScriptedH1Stream::new(vec![Some(NOT_MODIFIED_304_KA), Some(NOT_MODIFIED_304_KA)]);
        let streams = Arc::new(Mutex::new(VecDeque::from([
            stream1.clone(),
            stream2.clone(),
        ])));
        let dials = Arc::new(AtomicUsize::new(0));
        let connector = DelayedDialConnector::<R> {
            dial_delay: Duration::from_secs(12),
            streams,
            dials: Arc::clone(&dials),
            _runtime: PhantomData,
        };
        let engine = HttpEngineBuilder::<R, _, _, M>::new(connector)
            .cache(cache.clone())
            .rate_limiter(limiter)
            .pool_idle_timeout(Duration::from_secs(300))
            .build()
            .unwrap();

        let make_input = || ExecuteInput::<M> {
            method: Method::GET,
            original_uri: uri.clone(),
            headers: HeaderMap::new(),
            body: None,
            version: None,
            timeouts: AttemptTimeouts::with_clock(
                engine.inner.core.clock.clock_for_runtime::<R>(),
                None,
                None,
            ),
            read_timeout: None,
            no_decompression: false,
            bypass_cache: false,
            force_addr: Some(forced),
            protocol_hint: ProtocolHint::Http1,
            extended_connect_protocol: None,
            automatic_content_digest: false,
            original_fragment: None,
            finalized_request: None,
            retry_peers: None,
        };

        // 1. 200 OK after 8s rate-limit wait + 12s slow dial + 2s wire RTT.
        let t_start = cache.now();
        let pending1 = {
            let mut fut1 = pin!(engine.inner.execute(make_input(), None, None, None));
            assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());
            rt.advance_and_drive(Duration::from_secs(8)); // rate limiter admits
            assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());
            rt.advance_and_drive(Duration::from_secs(12)); // dial completes & wire send runs
            assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());
            // Advance 2s while waiting for server response so pre-send capture
            // is strictly distinguishable from post-receipt `received_at`.
            rt.advance_and_drive(Duration::from_secs(2));
            stream1.release_reply();
            let Poll::Ready(Ok(pending1)) = rt.poll_until_stalled(fut1.as_mut()) else {
                panic!("expected 200 OK after rate-limit + dial + wire RTT");
            };
            pending1
        };
        let t_wire1 = t_start.plus(Duration::from_secs(20));
        assert_eq!(cache.now(), t_wire1.plus(Duration::from_secs(2)));
        assert!(
            pending1
                .response
                .extensions()
                .get::<CacheReceipt>()
                .is_none(),
            "CacheReceipt must never leak onto PendingResponse"
        );
        let processing1 = pending1.processing.expect("cache enabled");
        let receipt1 = processing1.cache_receipt.expect("cache receipt present");
        assert_eq!(
            receipt1.request_at, t_wire1,
            "200 request_at must anchor at winning wire send (excluding 8s rate-limit + 12s dial and before 2s wire RTT)"
        );
        assert_eq!(
            receipt1.received_at,
            t_wire1.plus(Duration::from_secs(2)),
            "200 received_at must anchor at response header receipt"
        );
        // Simulate 5s elapsed while reading/collecting the response body before
        // `finalize_response` stores the entry: `Age` on an immediate cache hit
        // must equal response_delay(2s) + resident_time(5s) = 7s, with the
        // stored receipt still anchored at header receipt (`t_wire1 + 2s`).
        rt.advance_and_drive(Duration::from_secs(5));
        let (final_resp, _) = rt
            .block_on(engine.inner.core.finalize_response::<R, M>(
                pending1.response,
                *processing1,
                None,
            ))
            .unwrap();
        assert_eq!(rt.block_on(final_resp.bytes()).unwrap().as_ref(), b"body");
        // Drive H1 keep-alive return to pool.
        rt.run_until_stalled();
        let crate::cache::CacheLookup::Fresh(stored_hit) =
            cache.lookup(&Method::GET, &uri, &HeaderMap::new())
        else {
            panic!("expected immediate fresh hit after finalize_response");
        };
        assert_eq!(
            stored_hit.into_http_response_at_capture::<M>().headers()[http::header::AGE],
            "7",
            "stored cache entry must report response_delay(2s) + resident_time(5s) = 7s"
        );

        // 2. Expire cache entry (+60s -> total 67s > max-age=60), then revalidate
        //    via 304 after 8s rate-limit wait + stale pooled EOF on conn 1 +
        //    12s retry dial on conn 2 + 2s wire RTT -> revalidated Age must be
        //    2, NOT 0 or 22!
        rt.advance_and_drive(Duration::from_secs(60));
        // Burn the token that refilled during the 60s sleep so request 2 also waits 8s.
        rt.block_on(
            engine
                .inner
                .core
                .rate_limiter
                .as_ref()
                .unwrap()
                .acquire::<R>(),
        );

        let pending2 = {
            let mut fut2 = pin!(engine.inner.execute(make_input(), None, None, None));
            assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());
            rt.advance_and_drive(Duration::from_secs(8)); // rate limiter admits, tries pooled conn 1 -> EOF -> starts conn 2 dial
            assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());
            rt.advance_and_drive(Duration::from_secs(12)); // conn 2 dial completes & winning 304 send runs
            assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());
            rt.advance_and_drive(Duration::from_secs(2)); // 2s wire RTT
            stream2.release_reply();
            let Poll::Ready(Ok(pending2)) = rt.poll_until_stalled(fut2.as_mut()) else {
                panic!(
                    "expected 304 revalidation after rate-limit + stale retry + dial + wire RTT"
                );
            };
            pending2
        };
        assert_eq!(pending2.source, ResponseSource::CacheRevalidated);
        assert_eq!(
            pending2.headers()[http::header::AGE],
            "2",
            "304 revalidated Age must reflect 2s wire RTT while excluding 8s rate-limit, stale pooled attempt, and 12s retry dial"
        );
        assert_eq!(dials.load(Ordering::Relaxed), 2);
        assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
        // Drive Conn 2 keep-alive return back into the pool.
        drop(pending2);
        rt.run_until_stalled();

        // 3. Expire cache entry again (+65s), then revalidate via pooled hit on
        //    Conn 2 (`dispatch_pooled_connection`) after 8s rate-limit wait +
        //    2s wire RTT -> Age must reflect only the 2s wire RTT with zero new dials.
        rt.advance_and_drive(Duration::from_secs(65));
        rt.block_on(
            engine
                .inner
                .core
                .rate_limiter
                .as_ref()
                .unwrap()
                .acquire::<R>(),
        );

        let pending3 = {
            let mut fut3 = pin!(engine.inner.execute(make_input(), None, None, None));
            assert!(rt.poll_until_stalled(fut3.as_mut()).is_pending());
            rt.advance_and_drive(Duration::from_secs(8)); // rate limiter admits & dispatches on pooled conn 2
            assert!(rt.poll_until_stalled(fut3.as_mut()).is_pending());
            rt.advance_and_drive(Duration::from_secs(2)); // 2s wire RTT
            stream2.release_reply();
            let Poll::Ready(Ok(pending3)) = rt.poll_until_stalled(fut3.as_mut()) else {
                panic!("expected 304 revalidation on pooled Conn 2");
            };
            pending3
        };
        assert_eq!(pending3.source, ResponseSource::CacheRevalidated);
        assert_eq!(
            pending3.headers()[http::header::AGE],
            "2",
            "pooled 304 revalidated Age must reflect 2s wire RTT while excluding 8s rate-limit wait"
        );
        assert_eq!(dials.load(Ordering::Relaxed), 2);

        drop(pending3);
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(run::<FakeRuntime, SendMode>);
    FakeLocalRuntime::enter(run::<FakeLocalRuntime, LocalMode>);
}
