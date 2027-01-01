use std::future::Future;
use std::ops::ControlFlow;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use http_body::Body;

use crate::client::{
    AttemptTimeouts, ExecuteDriverMode, ExecuteInput, HttpEngineCore, PendingResponse,
    ResponseProcessing,
};
use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::mode::{BoxRuntimeBody, ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AttemptObserver, CleanupState, Observer, RequestAttemptCounter, RequestInfo,
    RequestObservationHandle, ResponseDisposition, RetryReason,
};
use crate::pool::RetryPeers;
use crate::response::{Response, ResponseBody};
use crate::retry::RetryConfig;
use crate::runtime::time::SleepUntilMono;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::timeout::Timeout;

use super::retry_machine::{RetryAttempt, RetryBackoff, RetryMachine, RetryStepOutcome};
use super::{RequestBuilder, RequestParts};

/// Mode-specific dispatch seam for [`RequestParts::send_inner`].
///
/// Boxing the inner dispatch future behind `Self::DispatchFuture<'f>` keeps
/// the public `RequestBuilder::send()` future small on the stack and, for
/// `SendMode`, erases the inner state machine behind `dyn Future + Send` so
/// downstream `Send` proofs stay within the default rustc recursion limit.
pub(crate) trait RequestMode<R: RuntimeCompletion, C: Clone + 'static>:
    ExecuteDriverMode<R, C>
{
    type DispatchFuture<'f>: Future<Output = Result<PendingResponse<Self>, AioductError>> + 'f;

    fn dispatch<'a, 'b, 'f>(
        request: RequestParts<'a, R, C, Self>,
        effective_retry: Option<RetryConfig>,
        counter: Option<RequestAttemptCounter>,
        attempt_observer: Option<AttemptObserver>,
        part_attempt: Option<&'b mut u32>,
    ) -> Self::DispatchFuture<'f>
    where
        'a: 'f,
        'b: 'f;
}

impl<R: RuntimePoll, C: ConnectorSend> RequestMode<R, C> for SendMode {
    type DispatchFuture<'f> =
        Pin<Box<dyn Future<Output = Result<PendingResponse<SendMode>, AioductError>> + Send + 'f>>;

    fn dispatch<'a, 'b, 'f>(
        request: RequestParts<'a, R, C, Self>,
        effective_retry: Option<RetryConfig>,
        counter: Option<RequestAttemptCounter>,
        attempt_observer: Option<AttemptObserver>,
        part_attempt: Option<&'b mut u32>,
    ) -> Self::DispatchFuture<'f>
    where
        'a: 'f,
        'b: 'f,
    {
        match effective_retry {
            Some(config) => {
                Box::pin(request.send_with_retry(config, counter, attempt_observer, part_attempt))
            }
            None => Box::pin(request.send_once(counter, attempt_observer)),
        }
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone> RequestMode<R, C> for LocalMode {
    type DispatchFuture<'f> =
        Pin<Box<dyn Future<Output = Result<PendingResponse<LocalMode>, AioductError>> + 'f>>;

    fn dispatch<'a, 'b, 'f>(
        request: RequestParts<'a, R, C, Self>,
        effective_retry: Option<RetryConfig>,
        counter: Option<RequestAttemptCounter>,
        attempt_observer: Option<AttemptObserver>,
        part_attempt: Option<&'b mut u32>,
    ) -> Self::DispatchFuture<'f>
    where
        'a: 'f,
        'b: 'f,
    {
        match effective_retry {
            Some(config) => {
                Box::pin(request.send_with_retry(config, counter, attempt_observer, part_attempt))
            }
            None => Box::pin(request.send_once(counter, attempt_observer)),
        }
    }
}

impl<'a, R: RuntimeCompletion, C, O: Observer, M: ExecutionMode> RequestBuilder<'a, R, C, O, M> {
    // Download GETs carry one attempt count through dispatch, authentication,
    // prefix continuation and body retries. Only the download knows when
    // the body has succeeded and can credit the shared retry budget.
    pub(crate) async fn send_inner(
        mut self,
        part_attempt: Option<&mut u32>,
    ) -> Result<Response<ResponseBody<M>>, AioductError>
    where
        C: Clone + 'static,
        M: RequestMode<R, C>,
    {
        let observation = if self.inner.builder_error.is_some() || self.observation_disabled {
            None
        } else {
            RequestObservationHandle::new_with_precision(
                &*self.observer,
                self.inner.client.timing_precision,
                RequestInfo {
                    method: &self.inner.method,
                    initial_uri: &self.inner.uri,
                },
                self.observation_context.take(),
            )
        };
        self.inner.send_inner(observation, part_attempt).await
    }
}

impl<'a, R: RuntimeCompletion, C, M: ExecutionMode> RequestParts<'a, R, C, M> {
    async fn send_inner(
        mut self,
        mut observation: Option<RequestObservationHandle>,
        part_attempt: Option<&mut u32>,
    ) -> Result<Response<ResponseBody<M>>, AioductError>
    where
        C: Clone + 'static,
        M: RequestMode<R, C>,
    {
        let url = self.uri.clone();
        if let Some(error) = self.builder_error.take() {
            return Err(error.with_url(url));
        }
        let client = self.client.try_clone_for_lifetime();
        let max_download_bytes = self.max_download_bytes;
        let effective_retry = self.effective_retry();

        // Keep the public send future small even as the internal dispatch
        // state machine grows. Callers commonly join many requests on one
        // executor stack, so embedding either complete path here can exhaust
        // that stack before any I/O is polled. For `SendMode`, erasing behind
        // `dyn Future + Send` also keeps downstream `Send` proofs under the
        // default rustc recursion limit.
        let counter = observation
            .as_ref()
            .and_then(|observation| observation.attempt_counter());
        let attempt_observer = observation
            .as_ref()
            .and_then(|observation| observation.attempt_observer());
        let result = M::dispatch(
            self,
            effective_retry,
            counter,
            attempt_observer,
            part_attempt,
        )
        .await;

        // The retry layer has selected the final response. Body processing is
        // deliberately outside it: cache pre-reading must not broaden retry
        // compared with consuming the same response without a cache.
        let result = match result {
            Ok(mut pending) => {
                // Strip internal markers unconditionally so they never leak on
                // responses returned via no-retry (`send_once`) or retry paths.
                pending
                    .response
                    .extensions_mut()
                    .remove::<crate::client::AltSvcMisdirected>();
                pending
                    .response
                    .extensions_mut()
                    .remove::<std::sync::Arc<crate::pool::RejectedAlias>>();
                if let Some(observation) = &observation {
                    observation.observe_headers(pending.info());
                    pending.response = observation.count_original_data(pending.response);
                }
                let awaiting_handoff = pending.awaiting_handoff;
                let completed = match pending.processing {
                    Some(processing) => {
                        Box::pin(finalize_pending_response::<R, M>(
                            &client.core,
                            pending.response,
                            *processing,
                            pending.processing_deadline,
                            max_download_bytes,
                        ))
                        .await
                    }
                    None => Ok((pending.response, false)),
                };
                match completed {
                    Ok((mut response, buffered)) => {
                        if let Some(observation) = &mut observation {
                            if buffered {
                                observation.finish_ended();
                            }
                            // A completed HTTP body may still carry an independent
                            // SSE receiver through the buffered replay conversion.
                            observation.attach_to_response(&mut response, awaiting_handoff);
                        }
                        Ok(response)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        if let (Err(error), Some(observation)) = (&result, &mut observation) {
            observation.finish_failed(error);
        }
        result.map_err(|error| error.with_url(url))
    }

    async fn send_once(
        self,
        counter: Option<RequestAttemptCounter>,
        attempt_observer: Option<AttemptObserver>,
    ) -> Result<PendingResponse<M>, AioductError>
    where
        M: ExecuteDriverMode<R, C>,
    {
        let clock = self.client.core.clock.clock_for_runtime::<R>();
        let options = self.effective_options();
        let timeouts = AttemptTimeouts::with_clock(clock, options.connect_timeout, options.timeout);
        let execute_fut = self.client.execute(
            ExecuteInput {
                method: self.method,
                original_uri: self.uri,
                headers: self.headers,
                body: self.body,
                version: self.version,
                timeouts,
                read_timeout: options.read_timeout,
                no_decompression: self.no_decompression,
                bypass_cache: self.bypass_cache,
                force_addr: self.force_addr,
                protocol_hint: options.protocol_hint,
                extended_connect_protocol: self.extended_connect_protocol,
                automatic_content_digest: options.automatic_content_digest,
                original_fragment: self.fragment,
                finalized_request: None,
                retry_peers: None,
            },
            options.write_timeout,
            counter.as_ref(),
            attempt_observer.as_ref(),
        );

        let result =
            with_optional_timeout::<R, _>(execute_fut, clock, timeouts.request_deadline().end())
                .await;
        if let (Err(error), Some(observer)) = (&result, &attempt_observer) {
            observer.failed(
                counter.as_ref().map_or(0, RequestAttemptCounter::current),
                error,
            );
        }
        result.map(|pending| pending.with_remaining_timeout(timeouts))
    }

    async fn send_with_retry(
        self,
        config: RetryConfig,
        counter: Option<RequestAttemptCounter>,
        attempt_observer: Option<AttemptObserver>,
        mut part_attempt: Option<&mut u32>,
    ) -> Result<PendingResponse<M>, AioductError>
    where
        M: ExecuteDriverMode<R, C>,
    {
        let clock = self.client.core.clock.clock_for_runtime::<R>();
        let options = self.effective_options();
        let first_attempt = part_attempt.as_deref().copied().unwrap_or(0);
        let mut peers = RetryPeers::default();
        let mut machine = RetryMachine::<M>::with_clocks(
            clock,
            R::system_time,
            &self.method,
            self.body,
            config,
            options.connect_timeout,
            options.timeout,
            first_attempt,
        );

        loop {
            sleep_backoff::<R>(clock, machine.next_backoff(), attempt_observer.as_ref()).await?;
            let RetryAttempt { body, active } = machine.begin_attempt()?;

            let execute_fut = self.client.execute(
                ExecuteInput {
                    method: self.method.clone(),
                    original_uri: self.uri.clone(),
                    headers: self.headers.clone(),
                    body,
                    version: self.version,
                    timeouts: active.timeouts(),
                    read_timeout: options.read_timeout,
                    no_decompression: self.no_decompression,
                    bypass_cache: self.bypass_cache,
                    force_addr: self.force_addr,
                    protocol_hint: options.protocol_hint,
                    extended_connect_protocol: self.extended_connect_protocol.clone(),
                    automatic_content_digest: options.automatic_content_digest,
                    original_fragment: self.fragment.clone(),
                    finalized_request: Some(machine.finalized_request()),
                    retry_peers: Some(&mut peers),
                },
                options.write_timeout,
                counter.as_ref(),
                attempt_observer.as_ref(),
            );
            let result = with_optional_timeout::<R, _>(
                execute_fut,
                clock,
                active.timeouts().request_deadline().end(),
            )
            .await;
            let outcome = machine.on_attempt_result(active, result, part_attempt.as_deref_mut());
            if let ControlFlow::Break(final_result) =
                handle_retry_outcome(outcome, counter.as_ref(), attempt_observer.as_ref())
            {
                return final_result;
            }
            // Only RetryMachine can authorize a new attempt.
            peers.advance();
        }
    }
}

fn with_optional_timeout<R: RuntimeCompletion, F>(
    future: F,
    clock: MonoClock,
    deadline: Option<MonoTime>,
) -> Timeout<F, SleepUntilMono<R>> {
    match deadline {
        Some(end) => Timeout::WithTimeout {
            future,
            sleep: clock.sleep_until::<R>(end),
        },
        None => Timeout::NoTimeout { future },
    }
}

async fn sleep_backoff<R: RuntimeCompletion>(
    clock: MonoClock,
    backoff: RetryBackoff,
    attempt_observer: Option<&AttemptObserver>,
) -> Result<(), AioductError> {
    match backoff {
        RetryBackoff::None => Ok(()),
        RetryBackoff::Sleep { delay, end } => {
            let guard = attempt_observer.and_then(|observer| observer.backoff(delay));
            if !delay.is_zero() {
                clock.sleep_until::<R>(end).await;
            }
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
            if !remaining.is_zero() {
                clock.sleep_until::<R>(end).await;
            }
            Err(AioductError::Timeout)
        }
    }
}

fn handle_retry_outcome<M: ExecutionMode>(
    outcome: RetryStepOutcome<M>,
    counter: Option<&RequestAttemptCounter>,
    attempt_observer: Option<&AttemptObserver>,
) -> ControlFlow<Result<PendingResponse<M>, AioductError>> {
    let current_attempt = counter.map_or(0, RequestAttemptCounter::current);
    match outcome {
        RetryStepOutcome::ReturnResponse(resp) => ControlFlow::Break(Ok(resp)),
        RetryStepOutcome::RetryResponse {
            mut response,
            misdirected_421,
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
            if misdirected_421 {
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

fn finalize_pending_response<'a, R: RuntimeCompletion, M: BoxRuntimeBody<R>>(
    core: &'a HttpEngineCore<M::BoxBody>,
    response: Response<ResponseBody<M>>,
    processing: ResponseProcessing,
    processing_deadline: Option<MonoTime>,
    max_download_bytes: Option<u64>,
) -> impl Future<Output = Result<(Response<ResponseBody<M>>, bool), AioductError>> + 'a {
    let clock = core.clock.clock_for_runtime::<R>();
    with_optional_timeout::<R, _>(
        core.finalize_response::<R, M>(response, processing, max_download_bytes),
        clock,
        processing_deadline,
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
mod tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests_send;

#[cfg(all(test, feature = "compio"))]
mod tests_local;
