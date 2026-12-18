use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri};

use crate::error::AioductError;
use crate::mode::{BoxRuntimeBody, ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AttemptObserver, CleanupState, Observer, RequestAttemptCounter, ResponseDisposition,
    ResponseInfo, ResponseSource,
};
use crate::pool::{ProtocolHint, RetryPeers};
use crate::response::{Response, ResponseBody};
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::timeout::WriteTimeoutBody;

use super::execute_machine::{
    DiscardBodyAction, ExecuteAction, ExecuteEvent, ExecuteInput, ExecuteMachine, ExecuteMode,
    FinishObservation, PreparedBody, PreparedDispatch,
};
use super::{AttemptTimeouts, BodyReplayability, HttpEngine, PendingResponse};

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

pub(crate) struct SingleDispatchContext<'a> {
    current_uri: &'a Uri,
    retry_peers: Option<&'a mut RetryPeers>,
    protocol_hint: ProtocolHint,
    replay_bytes_for_stale: Option<Bytes>,
    timeouts: AttemptTimeouts,
    write_timeout: Option<Duration>,
    force_addr: Option<SocketAddr>,
    body_replayability: BodyReplayability,
    attempt_observer: Option<&'a AttemptObserver>,
}

/// Mode-specific dispatch seam for [`HttpEngine::execute`], keeping
/// `SendMode` auto-`Send` and `LocalMode` `!Send`-compatible.
pub(crate) trait ExecuteDriverMode<R: RuntimeCompletion, C, O: Observer>:
    BoxRuntimeBody<R>
{
    const EXECUTE_MODE: ExecuteMode;

    fn dispatch_single<'a>(
        engine: &'a HttpEngine<R, C, O, Self>,
        request: Request<Self::BoxBody>,
        context: SingleDispatchContext<'a>,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, AioductError>>;
}

impl<R: RuntimePoll, C: ConnectorSend, O: Observer> ExecuteDriverMode<R, C, O> for SendMode {
    const EXECUTE_MODE: ExecuteMode = ExecuteMode::Send;

    #[inline]
    fn dispatch_single<'a>(
        engine: &'a HttpEngine<R, C, O, Self>,
        request: Request<Self::BoxBody>,
        context: SingleDispatchContext<'a>,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, AioductError>> {
        engine.execute_single_with_hint_send(
            request,
            context.current_uri,
            context.protocol_hint,
            context.replay_bytes_for_stale,
            context.timeouts,
            context.write_timeout,
            None,
            context.force_addr,
            /* sign_stale_retries */ true,
            context.body_replayability,
            context.attempt_observer,
            context.retry_peers,
        )
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer> ExecuteDriverMode<R, C, O>
    for LocalMode
{
    const EXECUTE_MODE: ExecuteMode = ExecuteMode::Local;

    #[inline]
    fn dispatch_single<'a>(
        engine: &'a HttpEngine<R, C, O, Self>,
        request: Request<Self::BoxBody>,
        context: SingleDispatchContext<'a>,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, AioductError>> {
        engine.execute_single_local(
            request,
            context.current_uri,
            context.replay_bytes_for_stale,
            context.timeouts,
            context.write_timeout,
            None,
            context.force_addr,
            context.protocol_hint,
            /* sign_stale_retries */ true,
            context.body_replayability,
            context.attempt_observer,
            context.retry_peers,
        )
    }
}

impl<R: RuntimeCompletion, C, O: Observer, M: ExecutionMode> HttpEngine<R, C, O, M> {
    pub(crate) async fn execute(
        &self,
        input: ExecuteInput<'_, M>,
        write_timeout: Option<Duration>,
        counter: Option<&RequestAttemptCounter>,
        attempt_observer: Option<&AttemptObserver>,
    ) -> Result<PendingResponse<M>, AioductError>
    where
        M: ExecuteDriverMode<R, C, O>,
    {
        let timeouts = input.timeouts;
        let mut machine = ExecuteMachine::<_, M>::new(&self.core, input, M::EXECUTE_MODE);
        let mut event = ExecuteEvent::Start;

        loop {
            match machine.step(event) {
                ExecuteAction::SignRequest(action) => {
                    let result = action
                        .deadline
                        .unwrap_or_else(|| timeouts.no_recovery_deadline())
                        .before_dispatch(action.signature.sign_for_mode::<M>())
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
                        request.map(|body| box_prepared_body::<R, M>(body, write_timeout));
                    attach_attempt_extensions(&mut request, counter, attempt_observer);
                    let (current_uri, retry_peers) = machine.dispatch_target();
                    let result = M::dispatch_single(
                        self,
                        request,
                        SingleDispatchContext {
                            current_uri,
                            retry_peers,
                            protocol_hint,
                            replay_bytes_for_stale,
                            timeouts,
                            write_timeout,
                            force_addr,
                            body_replayability,
                            attempt_observer,
                        },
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
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::io;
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
    use hyper::rt::{Read, ReadBufCursor, Write};

    use crate::body::{BoxBodyLocal, BoxBodySend, StreamingBody, box_send_body};
    use crate::cache::HttpCache;
    use crate::client::{BodyReplayability, ExecuteInput, HttpEngine, HttpEngineBuilder};
    use crate::error::AioductError;
    use crate::message_signatures::{
        MessageSignatureBase, MessageSignatureComponent, MessageSignatureConfig,
    };
    use crate::mode::{EngineMode, ExecutionMode, LocalMode, SendMode};
    use crate::observer::{
        AttemptEvent, AttemptObserver, CleanupState, Interest, NoopConnectionObservation,
        NoopObserver, Observer, RequestAttemptCounter, RequestInfo, RequestObservation,
        RequestObservationHandle, ResponseDisposition, ResponseSource,
    };
    use crate::pool::ProtocolHint;
    use crate::response::{Response, ResponseBody};
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
    use crate::runtime::{
        ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
        TransportLifetime,
    };

    use super::{
        AttemptTimeouts, DiscardBodyAction, ExecuteDriverMode, FinishObservation, PendingResponse,
        PreparedBody, SingleDispatchContext, attach_attempt_extensions, box_prepared_body,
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

    struct StubStream;

    impl Read for StubStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl Write for StubStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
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
    ) -> HttpEngine<R, C, O, M>
    where
        M: EngineMode<R, C, O>,
    {
        #[cfg(feature = "rustls")]
        let builder = builder.danger_accept_invalid_certs();
        builder.build().unwrap()
    }

    fn base_execute_input<M: ExecutionMode>(
        uri: &str,
        force_addr: Option<SocketAddr>,
    ) -> ExecuteInput<'static, M> {
        ExecuteInput {
            method: Method::GET,
            original_uri: uri.parse().unwrap(),
            headers: HeaderMap::new(),
            body: None,
            version: None,
            timeouts: AttemptTimeouts::default(),
            read_timeout: None,
            no_decompression: false,
            bypass_cache: false,
            force_addr,
            protocol_hint: ProtocolHint::Http1,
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

        #[allow(dead_code)]
        fn check_send_mode<R: RuntimePoll, C: ConnectorSend, O: Observer>(
            engine: &HttpEngine<R, C, O, SendMode>,
            input: ExecuteInput<'_, SendMode>,
            request: Request<BoxBodySend>,
            current_uri: &Uri,
            counter: Option<&RequestAttemptCounter>,
            observer: Option<&AttemptObserver>,
        ) {
            assert_send(engine.execute(input, None, counter, observer));
            assert_send(<SendMode as ExecuteDriverMode<R, C, O>>::dispatch_single(
                engine,
                request,
                SingleDispatchContext {
                    current_uri,
                    retry_peers: None,
                    protocol_hint: ProtocolHint::Http1,
                    replay_bytes_for_stale: None,
                    timeouts: AttemptTimeouts::default(),
                    write_timeout: None,
                    force_addr: None,
                    body_replayability: BodyReplayability::Empty,
                    attempt_observer: observer,
                },
            ));
        }

        #[allow(dead_code)]
        fn check_local_mode<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer>(
            engine: &HttpEngine<R, C, O, LocalMode>,
            input: ExecuteInput<'_, LocalMode>,
            request: Request<BoxBodyLocal>,
            current_uri: &Uri,
            counter: Option<&RequestAttemptCounter>,
            observer: Option<&AttemptObserver>,
        ) {
            assert_future(engine.execute(input, None, counter, observer));
            assert_future(<LocalMode as ExecuteDriverMode<R, C, O>>::dispatch_single(
                engine,
                request,
                SingleDispatchContext {
                    current_uri,
                    retry_peers: None,
                    protocol_hint: ProtocolHint::Http1,
                    replay_bytes_for_stale: None,
                    timeouts: AttemptTimeouts::default(),
                    write_timeout: None,
                    force_addr: None,
                    body_replayability: BodyReplayability::Empty,
                    attempt_observer: observer,
                },
            ));
        }
    }

    #[test]
    fn execute_https_only_rejects_http_without_dialing_in_send_and_local_modes() {
        async fn run<R, M>()
        where
            R: RuntimeCompletion,
            M: ExecuteDriverMode<R, FailingConnector, NoopObserver>
                + EngineMode<R, FailingConnector, NoopObserver>,
        {
            let (connector, dials) = FailingConnector::new();
            let engine =
                build_test_engine(HttpEngineBuilder::<R, _, _, M>::new(connector).https_only(true));
            let err = engine
                .execute(
                    base_execute_input("http://example.test/path", None),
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
                base_execute_input("http://example.test/signed", Some(forced)),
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
                base_execute_input("http://example.test/signed", Some(forced)),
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

        // 2. Signer failure aborts before dispatch_single with zero dials and no attempt failure.
        FakeRuntime::enter(|rt| {
            rt.block_on(async {
                let (connector, dials) = FailingConnector::new();
                let engine = build_test_engine(
                    HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(connector)
                        .message_signature_async(
                            sign_config(),
                            |_base: MessageSignatureBase| async {
                                Err(AioductError::Other("signer failed".into()))
                            },
                        ),
                );
                let (handle, events) = make_observation();
                let counter = handle.attempt_counter().unwrap();
                let observer = handle.attempt_observer().unwrap();

                let err = engine
                    .execute(
                        base_execute_input("http://example.test/sign-err", Some(forced)),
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
                                Err(AioductError::Other("local signer failed".into()))
                            }
                        }),
                );
                let (handle, events) = make_observation();
                let counter = handle.attempt_counter().unwrap();
                let observer = handle.attempt_observer().unwrap();

                let err = engine
                    .execute(
                        base_execute_input("http://example.test/sign-err", Some(forced)),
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
            M: ExecuteDriverMode<R, FailingConnector, NoopObserver>
                + EngineMode<R, FailingConnector, NoopObserver>,
        {
            let (connector, dials) = FailingConnector::new();
            let engine =
                build_test_engine(HttpEngineBuilder::<R, _, _, M>::new(connector).cache(cache));
            let (handle, events) = make_observation();
            let counter = handle.attempt_counter().unwrap();
            let observer = handle.attempt_observer().unwrap();

            let pending = engine
                .execute(
                    base_execute_input("http://example.test/sie", Some(forced)),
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
        let make_prepopulated_cache = || {
            let cache = HttpCache::new();
            let uri: Uri = uri_str.parse().unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                CACHE_CONTROL,
                "max-age=10, stale-if-error=30".parse().unwrap(),
            );
            headers.insert(ETAG, "\"sie-clock-v1\"".parse().unwrap());
            cache.store(
                &Method::GET,
                &uri,
                StatusCode::OK,
                &headers,
                &Bytes::from_static(b"cached-v1"),
                &HeaderMap::new(),
            );
            cache
        };

        async fn run<R, M>(
            forced: SocketAddr,
            uri_str: &str,
            cache: HttpCache,
            advance: impl Fn(Duration),
        ) where
            R: RuntimeCompletion,
            M: ExecuteDriverMode<R, DelayedFailingConnector<R>, NoopObserver>
                + EngineMode<R, DelayedFailingConnector<R>, NoopObserver>,
        {
            // Diverge virtual clock far ahead before `build()` binds `cache`.
            advance(Duration::from_secs(600));
            let connector = DelayedFailingConnector::<R>::new(Duration::ZERO);
            let engine = build_test_engine(
                HttpEngineBuilder::<R, _, _, M>::new(connector.clone()).cache(cache),
            );

            // 1. Pre-populated entry stays fresh after binding despite +600s offset.
            let mut input = base_execute_input(uri_str, Some(forced));
            input.timeouts = AttemptTimeouts::for_runtime::<R>(None, None);
            let fresh = engine.execute(input, None, None, None).await.unwrap();
            assert_eq!(fresh.source, ResponseSource::CacheHit);
            assert_eq!(connector.dial_count(), 0);

            // 2. Advance 15s (5s stale). A 20s delayed dial failure stays within
            //    the 30s stale-if-error window (5 + 20 = 25s <= 30s) and reports Age=35.
            advance(Duration::from_secs(15));
            connector.set_delay(Duration::from_secs(20));
            let mut within_input = base_execute_input(uri_str, Some(forced));
            within_input.timeouts = AttemptTimeouts::for_runtime::<R>(None, None);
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
            let mut expired_input = base_execute_input(uri_str, Some(forced));
            expired_input.timeouts = AttemptTimeouts::for_runtime::<R>(None, None);
            let err = engine
                .execute(expired_input, None, None, None)
                .await
                .expect_err("stale-if-error window must expire on virtual clock");
            assert!(err.is_connect(), "expected connect error, got {err}");
            assert_eq!(connector.dial_count(), 2);
        }

        FakeRuntime::enter(|rt| {
            rt.block_on(run::<FakeRuntime, SendMode>(
                forced,
                uri_str,
                make_prepopulated_cache(),
                |d| {
                    rt.advance(d);
                },
            ))
        });
        FakeLocalRuntime::enter(|rt| {
            rt.block_on(run::<FakeLocalRuntime, LocalMode>(
                forced,
                uri_str,
                make_prepopulated_cache(),
                |d| {
                    rt.advance(d);
                },
            ))
        });
    }
}
