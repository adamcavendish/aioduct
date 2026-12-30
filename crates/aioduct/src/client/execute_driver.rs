use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri};

use crate::body::ObserveRequestBodyMode;
use crate::error::AioductError;
use crate::mode::{BoxRuntimeBody, ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AttemptObserver, CleanupState, Observer, RequestAttemptCounter, ResponseDisposition,
    ResponseInfo, ResponseSource,
};
use crate::pool::{ProtocolHint, RetryPeers};
use crate::response::{Response, ResponseBody};
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::timeout::{FirstByte, WriteTimeoutBody, race_deadline};

use super::connection_lifecycle::DispatchOutcome;
use super::execute_machine::{
    DiscardBodyAction, ExecuteAction, ExecuteEvent, ExecuteInput, ExecuteMachine, ExecuteMode,
    FinishObservation, PreparedBody, PreparedDispatch,
};
use super::replay::StaleReplayBudget;
use super::request_replay::{ReplayableRequestHead, replay_request};
use super::{
    AttemptTimeouts, BodyReplayability, DispatchDeadline, HttpEngine, HttpEngineCore,
    PendingResponse,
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

fn observe_request_source<M: ObserveRequestBodyMode>(
    request: Request<M::BoxBody>,
    observer: Option<&AttemptObserver>,
) -> Request<M::BoxBody> {
    match observer.filter(|observer| observer.request_body_enabled()) {
        Some(observer) => request.map(|body| M::observe_request_body(body, observer.clone())),
        None => request,
    }
}

/// Inputs for a single outer dispatch attempt in [`HttpEngine::execute_single`],
/// including replay body, timeout budgets, and optional observer/retry state.
pub(crate) struct ExecuteSingleContext<'a> {
    pub(crate) original_uri: &'a Uri,
    pub(crate) protocol_hint: ProtocolHint,
    pub(crate) replay_body: Option<Bytes>,
    pub(crate) timeouts: AttemptTimeouts,
    pub(crate) write_timeout: Option<Duration>,
    pub(crate) first_byte_timeout: Option<Duration>,
    pub(crate) force_addr: Option<SocketAddr>,
    pub(crate) sign_stale_retries: bool,
    pub(crate) body_replayability: BodyReplayability,
    pub(crate) attempt_observer: Option<&'a AttemptObserver>,
    pub(crate) retry_peers: Option<&'a mut RetryPeers>,
    pub(crate) capture_retry_after_receipt: bool,
    pub(crate) capture_cache_request_time: bool,
}

/// Per-iteration dispatch inputs passed from [`HttpEngine::execute_single`] into
/// [`ExecuteDriverMode::dispatch_request`], borrowing the active [`FirstByte`]
/// clock and [`StaleReplayBudget`].
pub(crate) struct DispatchRequestContext<'a> {
    pub(super) original_uri: &'a Uri,
    pub(super) protocol_hint: ProtocolHint,
    pub(super) replay_body: Option<&'a Bytes>,
    pub(super) timeouts: AttemptTimeouts,
    pub(super) write_timeout: Option<Duration>,
    pub(super) first_byte_timeout: Option<&'a FirstByte>,
    pub(super) force_addr: Option<SocketAddr>,
    pub(super) sign_stale_retries: bool,
    pub(super) body_replayability: BodyReplayability,
    pub(super) attempt_observer: Option<&'a AttemptObserver>,
    pub(super) budget: &'a mut StaleReplayBudget,
    pub(super) retry_peers: Option<&'a mut RetryPeers>,
    pub(super) capture_retry_after_receipt: bool,
    pub(super) capture_cache_request_time: bool,
}

/// Mode-specific dispatch seam for [`HttpEngine::execute`] and
/// [`HttpEngine::execute_single`], keeping `SendMode` auto-`Send` and
/// `LocalMode` `!Send`-compatible.
pub(crate) trait ExecuteDriverMode<R: RuntimeCompletion, C, O: Observer>:
    BoxRuntimeBody<R> + ObserveRequestBodyMode
{
    const EXECUTE_MODE: ExecuteMode;

    fn dispatch_request<'a>(
        engine: &'a HttpEngine<R, C, O, Self>,
        request: Request<Self::BoxBody>,
        context: DispatchRequestContext<'a>,
    ) -> impl Future<Output = Result<DispatchOutcome<Self::BoxBody, Self>, AioductError>>;
}

impl<R: RuntimePoll, C: ConnectorSend, O: Observer> ExecuteDriverMode<R, C, O> for SendMode {
    const EXECUTE_MODE: ExecuteMode = ExecuteMode::Send;

    #[inline]
    fn dispatch_request<'a>(
        engine: &'a HttpEngine<R, C, O, Self>,
        request: Request<Self::BoxBody>,
        context: DispatchRequestContext<'a>,
    ) -> impl Future<Output = Result<DispatchOutcome<Self::BoxBody, Self>, AioductError>> {
        engine.dispatch_request(request, context)
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer> ExecuteDriverMode<R, C, O>
    for LocalMode
{
    const EXECUTE_MODE: ExecuteMode = ExecuteMode::Local;

    #[inline]
    fn dispatch_request<'a>(
        engine: &'a HttpEngine<R, C, O, Self>,
        request: Request<Self::BoxBody>,
        context: DispatchRequestContext<'a>,
    ) -> impl Future<Output = Result<DispatchOutcome<Self::BoxBody, Self>, AioductError>> {
        engine.dispatch_request(request, context)
    }
}

impl<R: RuntimeCompletion, C, O: Observer, M: ExecutionMode> HttpEngine<R, C, O, M> {
    pub(super) async fn rebuild_request(
        &self,
        head: ReplayableRequestHead,
        body: Option<&Bytes>,
        original_uri: &Uri,
        attempt_observer: Option<&AttemptObserver>,
        sign: bool,
        deadline: DispatchDeadline,
    ) -> Result<Request<M::BoxBody>, AioductError>
    where
        M: ObserveRequestBodyMode,
    {
        let mut request = replay_request::<M>(head, body);
        HttpEngineCore::<M::BoxBody>::start_observed_attempt(&mut request, original_uri);
        request = observe_request_source::<M>(request, attempt_observer);
        if sign
            && let Some(signature) = self
                .core
                .prepare_final_request_signature(original_uri, &mut request)?
        {
            deadline
                .before_dispatch(signature.sign_for_mode::<M>())
                .await??
                .insert_into(request.headers_mut())?;
        }
        Ok(request)
    }

    pub(crate) async fn execute_single(
        &self,
        mut request: Request<M::BoxBody>,
        context: ExecuteSingleContext<'_>,
    ) -> Result<Response<ResponseBody<M>>, AioductError>
    where
        M: ExecuteDriverMode<R, C, O>,
    {
        let ExecuteSingleContext {
            original_uri,
            protocol_hint,
            replay_body,
            timeouts,
            write_timeout,
            first_byte_timeout,
            force_addr,
            sign_stale_retries,
            body_replayability,
            attempt_observer,
            mut retry_peers,
            capture_retry_after_receipt,
            capture_cache_request_time,
        } = context;

        HttpEngineCore::<M::BoxBody>::start_observed_attempt(&mut request, original_uri);
        request = observe_request_source::<M>(request, attempt_observer);
        if let Some(ref limiter) = self.core.rate_limiter {
            let admission = attempt_observer.and_then(|observer| observer.rate_limit());
            limiter.acquire::<R>().await;
            if let Some(admission) = admission {
                admission.admitted();
            }
        }

        let first_byte =
            first_byte_timeout.map(|duration| FirstByte::with_clock(timeouts.clock(), duration));
        let mut timer = pin!(async {
            if let Some(clock) = &first_byte {
                clock.expired::<R>().await;
            }
        });
        let mut budget = StaleReplayBudget::for_dispatch(retry_peers.as_deref());
        loop {
            let outcome = {
                let mut dispatch = pin!(M::dispatch_request(
                    self,
                    request,
                    DispatchRequestContext {
                        original_uri,
                        protocol_hint,
                        replay_body: replay_body.as_ref(),
                        timeouts,
                        write_timeout,
                        first_byte_timeout: first_byte.as_ref(),
                        force_addr,
                        sign_stale_retries,
                        body_replayability,
                        attempt_observer,
                        budget: &mut budget,
                        retry_peers: retry_peers.as_deref_mut(),
                        capture_retry_after_receipt,
                        capture_cache_request_time,
                    },
                ));
                if first_byte.is_some() {
                    race_deadline(dispatch.as_mut(), timer.as_mut())
                        .await
                        .ok_or(AioductError::ReadTimeout)??
                } else {
                    dispatch.await?
                }
            };
            match outcome {
                DispatchOutcome::Response(response) => return Ok(response),
                DispatchOutcome::Retry(prepared) => request = prepared,
                DispatchOutcome::RecoverH2(recovery) => {
                    let (head, deadline) = recovery.claim(
                        &mut budget,
                        &self.core.pool,
                        body_replayability,
                        timeouts,
                        first_byte.as_ref(),
                        |error, reason| {
                            if let Some(observer) = attempt_observer {
                                observer.transport_retry(error, reason);
                            }
                        },
                    )?;
                    let mut rebuild = pin!(self.rebuild_request(
                        head,
                        replay_body.as_ref(),
                        original_uri,
                        attempt_observer,
                        sign_stale_retries,
                        deadline,
                    ));
                    request = if first_byte.is_some() {
                        race_deadline(rebuild.as_mut(), timer.as_mut())
                            .await
                            .ok_or(AioductError::ReadTimeout)??
                    } else {
                        rebuild.await?
                    };
                }
            }
        }
    }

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
        let capture_retry_after_receipt = input.finalized_request.is_some();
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
                    let capture_cache_request_time = machine.needs_cache_request_time();
                    let (current_uri, retry_peers) = machine.dispatch_target();
                    let result = self
                        .execute_single(
                            request,
                            ExecuteSingleContext {
                                original_uri: current_uri,
                                protocol_hint,
                                replay_body: replay_bytes_for_stale,
                                timeouts,
                                write_timeout,
                                first_byte_timeout: None,
                                force_addr,
                                sign_stale_retries: true,
                                body_replayability,
                                attempt_observer,
                                retry_peers,
                                capture_retry_after_receipt,
                                capture_cache_request_time,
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
mod tests;
