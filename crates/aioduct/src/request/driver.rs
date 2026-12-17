use std::future::Future;
use std::ops::ControlFlow;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use http_body::Body;

use crate::client::{AttemptTimeouts, HttpEngineCore, PendingResponse, ResponseProcessing};
use crate::error::AioductError;
use crate::mode::{BoxRuntimeBody, ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AttemptObserver, CleanupState, Observer, RequestAttemptCounter, RequestInfo,
    RequestObservationHandle, ResponseDisposition, RetryReason,
};
use crate::response::{Response, ResponseBody};
use crate::retry::RetryConfig;
use crate::runtime::time::DeadlineSleep;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::timeout::Timeout;

use super::RequestBuilder;
use super::retry_machine::{RetryAttempt, RetryBackoff, RetryMachine, RetryStepOutcome};

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

impl<'a, R: RuntimePoll, C: ConnectorSend, O: Observer> RequestBuilder<'a, R, C, O, SendMode> {
    pub(crate) fn send_send_inner(self) -> impl Future<Output = Result<Response, AioductError>> {
        // Return the dispatch future directly so an outer async block does
        // not retain another builder-sized slot in every request future.
        self.send_inner(None)
    }

    // Download GETs carry one attempt count through dispatch, authentication,
    // prefix continuation and body retries. Only the download knows when
    // the body has succeeded and can credit the shared retry budget.
    pub(crate) async fn send_inner(
        mut self,
        part_attempt: Option<&mut u32>,
    ) -> Result<Response, AioductError> {
        let url = self.uri.clone();
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error().with_url(url));
        }
        let client = self.client.try_clone_for_lifetime();
        let mut observation = if self.observation_disabled {
            None
        } else {
            RequestObservationHandle::new(
                &*client.observer,
                RequestInfo {
                    method: &self.method,
                    initial_uri: &self.uri,
                },
                self.observation_context.take(),
            )
        };
        let max_download_bytes = self.max_download_bytes;
        let effective_retry = self.effective_retry();

        // Keep the public send future small even as the internal dispatch
        // state machine grows. Callers commonly join many requests on one
        // executor stack, so embedding either complete path here can exhaust
        // that stack before any I/O is polled.
        let counter = observation
            .as_ref()
            .and_then(|observation| observation.attempt_counter());
        let attempt_observer = observation
            .as_ref()
            .and_then(|observation| observation.attempt_observer());
        let dispatch_fut: Pin<
            Box<dyn Future<Output = Result<PendingResponse, AioductError>> + Send + '_>,
        > = match effective_retry {
            Some(config) => {
                Box::pin(self.send_with_retry(config, counter, attempt_observer, part_attempt))
            }
            None => Box::pin(self.send_once(counter, attempt_observer)),
        };
        let result = dispatch_fut.await;

        // The retry layer has selected the final response. Body processing is
        // deliberately outside it: cache pre-reading must not broaden retry
        // compared with consuming the same response without a cache.
        let result = match result {
            Ok(mut pending) => {
                if let Some(observation) = &observation {
                    observation.observe_headers(pending.info());
                    pending.response = observation.count_original_data(pending.response);
                }
                let awaiting_handoff = pending.awaiting_handoff;
                let completed = match pending.processing {
                    Some(processing) => {
                        Box::pin(finalize_pending_response::<R, SendMode>(
                            &client.core,
                            pending.response,
                            *processing,
                            pending.processing_deadline,
                            pending.processing_timeout,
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
    ) -> Result<PendingResponse, AioductError> {
        let options = self.effective_options();
        let timeouts = AttemptTimeouts::for_runtime::<R>(options.connect_timeout, options.timeout);
        let execute_fut = self.client.execute_send(
            self.method,
            self.uri,
            self.headers,
            self.body,
            self.version,
            timeouts,
            options.write_timeout,
            options.read_timeout,
            self.no_decompression,
            self.bypass_cache,
            self.force_addr,
            self.protocol_hint,
            options.automatic_content_digest,
            self.fragment,
            None,
            counter.as_ref(),
            attempt_observer.as_ref(),
        );

        let result = with_optional_timeout::<R, _>(
            execute_fut,
            timeouts.request_deadline().end,
            options.timeout,
        )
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
    ) -> Result<PendingResponse, AioductError> {
        let options = self.effective_options();
        let first_attempt = part_attempt.as_deref().copied().unwrap_or(0);
        let mut machine = RetryMachine::<SendMode>::with_clock(
            R::now,
            &self.method,
            self.body,
            config,
            options.connect_timeout,
            options.timeout,
            first_attempt,
        );

        loop {
            sleep_backoff::<R>(machine.next_backoff(), attempt_observer.as_ref()).await?;
            let RetryAttempt {
                body,
                attempt_timeout,
                active,
            } = machine.begin_attempt()?;

            let execute_fut = self.client.execute_send(
                self.method.clone(),
                self.uri.clone(),
                self.headers.clone(),
                body,
                self.version,
                active.timeouts(),
                options.write_timeout,
                options.read_timeout,
                self.no_decompression,
                self.bypass_cache,
                self.force_addr,
                self.protocol_hint,
                options.automatic_content_digest,
                self.fragment.clone(),
                Some(machine.finalized_request()),
                counter.as_ref(),
                attempt_observer.as_ref(),
            );
            let result = with_optional_timeout::<R, _>(
                execute_fut,
                active.timeouts().request_deadline().end,
                attempt_timeout,
            )
            .await;
            let outcome = machine.on_attempt_result(active, result, part_attempt.as_deref_mut());
            if let ControlFlow::Break(final_result) =
                handle_retry_outcome(outcome, counter.as_ref(), attempt_observer.as_ref())
            {
                return final_result;
            }
        }
    }
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

impl<'a, R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer>
    RequestBuilder<'a, R, C, O, LocalMode>
{
    pub(crate) fn send_local_inner(
        self,
    ) -> impl Future<Output = Result<Response<ResponseBody<LocalMode>>, AioductError>> {
        // Return the dispatch future directly so an outer async block does
        // not retain another builder-sized slot in every request future.
        self.send_inner(None)
    }

    // Download GETs carry one attempt count through dispatch, authentication,
    // prefix continuation and body retries. Only the download knows when
    // the body has succeeded and can credit the shared retry budget.
    pub(crate) async fn send_inner(
        mut self,
        part_attempt: Option<&mut u32>,
    ) -> Result<Response<ResponseBody<LocalMode>>, AioductError> {
        let url = self.uri.clone();
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error().with_url(url));
        }
        let client = self.client.try_clone_for_lifetime();
        let mut observation = if self.observation_disabled {
            None
        } else {
            RequestObservationHandle::new(
                &*client.observer,
                RequestInfo {
                    method: &self.method,
                    initial_uri: &self.uri,
                },
                self.observation_context.take(),
            )
        };
        let max_download_bytes = self.max_download_bytes;
        let effective_retry = self.effective_retry();

        // Keep the public send future small even as the internal dispatch
        // state machine grows.
        let counter = observation
            .as_ref()
            .and_then(|observation| observation.attempt_counter());
        let attempt_observer = observation
            .as_ref()
            .and_then(|observation| observation.attempt_observer());
        let result = match effective_retry {
            Some(config) => {
                Box::pin(self.send_with_retry(config, counter, attempt_observer, part_attempt))
                    .await
            }
            None => Box::pin(self.send_once(counter, attempt_observer)).await,
        };
        // The retry layer has selected the final response. Body processing is
        // deliberately outside it: cache pre-reading must not broaden retry
        // compared with consuming the same response without a cache.
        let result = match result {
            Ok(mut pending) => {
                if let Some(observation) = &observation {
                    observation.observe_headers(pending.info());
                    pending.response = observation.count_original_data(pending.response);
                }
                let awaiting_handoff = pending.awaiting_handoff;
                let completed = match pending.processing {
                    Some(processing) => {
                        Box::pin(finalize_pending_response::<R, LocalMode>(
                            &client.core,
                            pending.response,
                            *processing,
                            pending.processing_deadline,
                            pending.processing_timeout,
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
    ) -> Result<PendingResponse<LocalMode>, AioductError> {
        let options = self.effective_options();
        let timeouts = AttemptTimeouts::for_runtime::<R>(options.connect_timeout, options.timeout);
        let execute_fut = self.client.execute_local(
            self.method,
            self.uri,
            self.headers,
            self.body,
            self.version,
            timeouts,
            options.write_timeout,
            options.read_timeout,
            self.no_decompression,
            self.bypass_cache,
            self.force_addr,
            self.protocol_hint,
            options.automatic_content_digest,
            self.fragment,
            None,
            counter.as_ref(),
            attempt_observer.as_ref(),
        );

        let result = with_optional_timeout::<R, _>(
            execute_fut,
            timeouts.request_deadline().end,
            options.timeout,
        )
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
    ) -> Result<PendingResponse<LocalMode>, AioductError> {
        let options = self.effective_options();
        let first_attempt = part_attempt.as_deref().copied().unwrap_or(0);
        let mut machine = RetryMachine::<LocalMode>::with_clock(
            R::now,
            &self.method,
            self.body,
            config,
            options.connect_timeout,
            options.timeout,
            first_attempt,
        );

        loop {
            sleep_backoff::<R>(machine.next_backoff(), attempt_observer.as_ref()).await?;
            let RetryAttempt {
                body,
                attempt_timeout,
                active,
            } = machine.begin_attempt()?;

            let execute_fut = self.client.execute_local(
                self.method.clone(),
                self.uri.clone(),
                self.headers.clone(),
                body,
                self.version,
                active.timeouts(),
                options.write_timeout,
                options.read_timeout,
                self.no_decompression,
                self.bypass_cache,
                self.force_addr,
                self.protocol_hint,
                options.automatic_content_digest,
                self.fragment.clone(),
                Some(machine.finalized_request()),
                counter.as_ref(),
                attempt_observer.as_ref(),
            );
            let result = with_optional_timeout::<R, _>(
                execute_fut,
                active.timeouts().request_deadline().end,
                attempt_timeout,
            )
            .await;
            let outcome = machine.on_attempt_result(active, result, part_attempt.as_deref_mut());
            if let ControlFlow::Break(final_result) =
                handle_retry_outcome(outcome, counter.as_ref(), attempt_observer.as_ref())
            {
                return final_result;
            }
        }
    }
}

fn with_optional_timeout<R: RuntimeCompletion, F>(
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

async fn sleep_backoff<R: RuntimeCompletion>(
    backoff: RetryBackoff,
    attempt_observer: Option<&AttemptObserver>,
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

fn finalize_pending_response<'a, R: RuntimeCompletion, M: BoxRuntimeBody<R>>(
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
mod tests;

#[cfg(all(test, feature = "tokio"))]
mod tests_send;

#[cfg(all(test, feature = "compio"))]
mod tests_local;
