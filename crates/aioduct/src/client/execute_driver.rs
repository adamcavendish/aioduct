use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use http::{HeaderMap, Method, Request, Uri, Version};

use crate::body::RequestBody;
use crate::error::AioductError;
use crate::mode::{BoxRuntimeBody, ExecutionMode, LocalMode};
use crate::observer::{
    AttemptObserver, CleanupState, Observer, RequestAttemptCounter, ResponseDisposition,
    ResponseInfo, ResponseSource,
};
use crate::pool::ProtocolHint;
use crate::response::Response;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::timeout::WriteTimeoutBody;

use super::execute_machine::{
    DiscardBodyAction, ExecuteAction, ExecuteEvent, ExecuteInput, ExecuteMachine, ExecuteMode,
    FinishObservation, PreparedBody, PreparedDispatch,
};
use super::{
    AttemptTimeouts, FinalizedRequestState, HttpEngineLocal, HttpEngineSend, PendingResponse,
};

fn box_prepared_body<R: RuntimeCompletion, M: BoxRuntimeBody<R>>(
    body: PreparedBody<M>,
    write_timeout: Option<Duration>,
) -> M::BoxBody {
    match (body, write_timeout) {
        (PreparedBody::Empty, _) => M::empty_body(),
        (PreparedBody::Buffered(bytes), _) if bytes.is_empty() => M::empty_body(),
        (PreparedBody::Buffered(bytes), None) => M::full_body(bytes),
        (PreparedBody::Streaming(stream), None) => stream.into_box_body(),
        (PreparedBody::Buffered(bytes), Some(duration)) => {
            M::box_buffered_write_timeout(bytes, duration)
        }
        (PreparedBody::Streaming(stream), Some(duration)) => M::box_write_timeout(
            WriteTimeoutBody::<_, R>::new(stream.into_box_body(), duration),
        ),
    }
}

fn transport_response_info<RB>(resp: &Response<RB>) -> ResponseInfo {
    ResponseInfo {
        status: resp.status(),
        version: Some(resp.version()),
        source: ResponseSource::Transport,
    }
}

fn attach_attempt_extensions<B>(
    request: &mut Request<B>,
    counter: Option<&RequestAttemptCounter>,
    attempt_observer: Option<&AttemptObserver>,
) {
    if let Some(counter) = counter {
        request.extensions_mut().insert(counter.clone());
    }
    if let Some(observer) = attempt_observer {
        request.extensions_mut().insert(observer.clone());
    }
}

async fn discard_body_observed<M: ExecutionMode>(
    action: DiscardBodyAction<M>,
    timeouts: AttemptTimeouts,
    counter: Option<&RequestAttemptCounter>,
    attempt_observer: Option<&AttemptObserver>,
) -> Result<u64, AioductError> {
    let DiscardBodyAction {
        mut response,
        disposition,
        deadline,
    } = action;
    let attempt = counter.map_or(0, RequestAttemptCounter::current);
    if let Some(observer) = attempt_observer {
        observer.response_disposition(attempt, transport_response_info(&response), disposition);
    }
    // Bind `cleanup` after `response` so cancellation, deadline expiry, body
    // errors, and panics all finish cleanup before dropping the response body.
    let cleanup = attempt_observer.and_then(|observer| observer.cleanup(attempt));
    let result = deadline
        .unwrap_or_else(|| timeouts.no_recovery_deadline())
        .before_dispatch(response.discard_body())
        .await
        .flatten();
    if let Some(cleanup) = cleanup {
        cleanup.drained(&result);
    }
    drop(response);
    result
}

#[cold]
#[inline(never)]
fn emit_finish_observation<M: ExecutionMode>(
    result: &Result<PendingResponse<M>, AioductError>,
    observation: FinishObservation<M>,
    counter: Option<&RequestAttemptCounter>,
    attempt_observer: Option<&AttemptObserver>,
) {
    let attempt = counter.map_or(0, RequestAttemptCounter::current);
    match observation {
        FinishObservation::AttemptFailed => {
            debug_assert!(
                result.is_err(),
                "AttemptFailed observation must pair with Err(result)"
            );
            if let Some(observer) = attempt_observer
                && let Err(err) = result
            {
                observer.failed(attempt, err);
            }
        }
        FinishObservation::RecoveredAfterError(err) => {
            if let Some(observer) = attempt_observer {
                observer.failed(attempt, &err);
            }
        }
        FinishObservation::CacheRevalidated { superseded } => {
            if let Some(observer) = attempt_observer {
                observer.response_disposition(
                    attempt,
                    transport_response_info(&superseded),
                    ResponseDisposition::CacheRevalidation,
                );
                if let Some(cleanup) = observer.cleanup(attempt) {
                    cleanup.finish(CleanupState::Stopped, None);
                }
            }
            drop(superseded);
        }
    }
}

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

impl<R: RuntimePoll, C: ConnectorSend, O: Observer> HttpEngineSend<R, C, O> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_send(
        &self,
        method: Method,
        original_uri: Uri,
        headers: HeaderMap,
        body: Option<RequestBody>,
        version: Option<Version>,
        timeouts: AttemptTimeouts,
        write_timeout: Option<Duration>,
        read_timeout: Option<Duration>,
        no_decompression: bool,
        bypass_cache: bool,
        force_addr: Option<SocketAddr>,
        protocol_hint: ProtocolHint,
        automatic_content_digest: bool,
        original_fragment: Option<String>,
        finalized_request: Option<&Mutex<FinalizedRequestState>>,
        counter: Option<&RequestAttemptCounter>,
        attempt_observer: Option<&AttemptObserver>,
    ) -> Result<PendingResponse, AioductError> {
        let mut machine = ExecuteMachine::new(
            &self.core,
            ExecuteInput {
                method,
                original_uri,
                headers,
                body,
                version,
                timeouts,
                read_timeout,
                no_decompression,
                bypass_cache,
                force_addr,
                protocol_hint,
                automatic_content_digest,
                original_fragment,
                finalized_request,
            },
            ExecuteMode::Send,
        );
        let mut event = ExecuteEvent::Start;

        loop {
            match machine.step(event) {
                ExecuteAction::SignRequest(action) => {
                    let result = action
                        .deadline
                        .unwrap_or_else(|| timeouts.no_recovery_deadline())
                        .before_dispatch(action.signature.sign_send())
                        .await
                        .flatten();
                    event = ExecuteEvent::Signed(result);
                }
                ExecuteAction::Dispatch(PreparedDispatch {
                    request,
                    protocol_hint,
                    replay_bytes_for_stale,
                    force_addr,
                    body_replayability,
                }) => {
                    let mut request =
                        request.map(|body| box_prepared_body::<R, _>(body, write_timeout));
                    attach_attempt_extensions(&mut request, counter, attempt_observer);
                    let result = self
                        .execute_single_with_hint_send(
                            request,
                            machine.current_uri(),
                            protocol_hint,
                            replay_bytes_for_stale,
                            timeouts,
                            write_timeout,
                            None,
                            force_addr,
                            true,
                            body_replayability,
                            attempt_observer,
                        )
                        .await;
                    event = ExecuteEvent::Dispatched(result);
                }
                ExecuteAction::DiscardBody(action) => {
                    let result =
                        discard_body_observed(*action, timeouts, counter, attempt_observer).await;
                    event = ExecuteEvent::BodyDiscarded(result);
                }
                ExecuteAction::Finish {
                    result,
                    observation,
                } => {
                    if let Some(observation) = observation {
                        emit_finish_observation(&result, observation, counter, attempt_observer);
                    }
                    return result;
                }
            }
        }
    }
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer> HttpEngineLocal<R, C, O> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_local(
        &self,
        method: Method,
        original_uri: Uri,
        headers: HeaderMap,
        body: Option<RequestBody<LocalMode>>,
        version: Option<Version>,
        timeouts: AttemptTimeouts,
        write_timeout: Option<Duration>,
        read_timeout: Option<Duration>,
        no_decompression: bool,
        bypass_cache: bool,
        force_addr: Option<SocketAddr>,
        protocol_hint: ProtocolHint,
        automatic_content_digest: bool,
        original_fragment: Option<String>,
        finalized_request: Option<&Mutex<FinalizedRequestState>>,
        counter: Option<&RequestAttemptCounter>,
        attempt_observer: Option<&AttemptObserver>,
    ) -> Result<PendingResponse<LocalMode>, AioductError> {
        let mut machine = ExecuteMachine::<_, LocalMode>::new(
            &self.core,
            ExecuteInput {
                method,
                original_uri,
                headers,
                body,
                version,
                timeouts,
                read_timeout,
                no_decompression,
                bypass_cache,
                force_addr,
                protocol_hint,
                automatic_content_digest,
                original_fragment,
                finalized_request,
            },
            ExecuteMode::Local,
        );
        let mut event = ExecuteEvent::Start;

        loop {
            match machine.step(event) {
                ExecuteAction::SignRequest(action) => {
                    let result = action
                        .deadline
                        .unwrap_or_else(|| timeouts.no_recovery_deadline())
                        .before_dispatch(action.signature.sign_local())
                        .await
                        .flatten();
                    event = ExecuteEvent::Signed(result);
                }
                ExecuteAction::Dispatch(PreparedDispatch {
                    request,
                    protocol_hint,
                    replay_bytes_for_stale,
                    force_addr,
                    body_replayability,
                }) => {
                    let mut request =
                        request.map(|body| box_prepared_body::<R, _>(body, write_timeout));
                    attach_attempt_extensions(&mut request, counter, attempt_observer);
                    let result = self
                        .execute_single_local(
                            request,
                            machine.current_uri(),
                            replay_bytes_for_stale,
                            timeouts,
                            write_timeout,
                            None,
                            force_addr,
                            protocol_hint,
                            true,
                            body_replayability,
                            attempt_observer,
                        )
                        .await;
                    event = ExecuteEvent::Dispatched(result);
                }
                ExecuteAction::DiscardBody(action) => {
                    let result =
                        discard_body_observed(*action, timeouts, counter, attempt_observer).await;
                    event = ExecuteEvent::BodyDiscarded(result);
                }
                ExecuteAction::Finish {
                    result,
                    observation,
                } => {
                    if let Some(observation) = observation {
                        emit_finish_observation(&result, observation, counter, attempt_observer);
                    }
                    return result;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::{Pin, pin};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use bytes::Bytes;
    use http::{Method, Request, StatusCode, Uri};
    use http_body::{Body, Frame};
    use http_body_util::{BodyExt, Full};

    use crate::body::{StreamingBody, box_send_body};
    use crate::error::AioductError;
    use crate::mode::{ExecutionMode, LocalMode, SendMode};
    use crate::observer::{
        AttemptEvent, AttemptObserver, CleanupState, Interest, NoopConnectionObservation, Observer,
        RequestAttemptCounter, RequestInfo, RequestObservation, RequestObservationHandle,
        ResponseDisposition, ResponseSource,
    };
    use crate::response::{Response, ResponseBody};
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    use super::{
        AttemptTimeouts, DiscardBodyAction, FinishObservation, PendingResponse, PreparedBody,
        attach_attempt_extensions, box_prepared_body, discard_body_observed,
        emit_finish_observation,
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
                _ => return,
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
            box_send_body(
                ScriptedBody::new([]).with_drop_label(events.clone(), "superseded_dropped"),
            ),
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
            box_send_body(
                ScriptedBody::new([]).with_drop_label(events.clone(), "superseded_dropped"),
            ),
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
            Box::pin(
                ScriptedBody::new([]).with_drop_label(local_events.clone(), "superseded_dropped"),
            ),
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
        let local_err: Result<PendingResponse<LocalMode>, AioductError> =
            Err(AioductError::Timeout);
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
            let body = box_send_body(
                Full::new(Bytes::from_static(b"hello")).map_err(|never| match never {}),
            );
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
}
