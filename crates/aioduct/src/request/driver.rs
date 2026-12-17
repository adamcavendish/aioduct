use std::future::Future;
use std::ops::ControlFlow;
use std::pin::Pin;

use crate::client::{AttemptTimeouts, PendingResponse};
use crate::error::AioductError;
use crate::mode::{LocalMode, SendMode};
use crate::observer::{
    LocalAttemptObserver, LocalRequestObservationHandle, Observer, RequestAttemptCounter,
    RequestInfo, SendAttemptObserver, SendRequestObservationHandle,
};
use crate::response::{Response, ResponseBody};
use crate::retry::RetryConfig;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};

use super::RequestBuilder;
use super::retry_machine::{
    RetryAttempt, RetryMachine, finalize_pending_response, handle_retry_outcome, sleep_backoff,
    with_optional_timeout,
};

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

impl<'a, R: RuntimePoll, C: ConnectorSend, O> RequestBuilder<'a, R, C, O, SendMode>
where
    O: Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
{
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
            SendRequestObservationHandle::new(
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
                            observation.attach_to_send_response(&mut response, awaiting_handoff);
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
        attempt_observer: Option<SendAttemptObserver>,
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
        attempt_observer: Option<SendAttemptObserver>,
        mut part_attempt: Option<&mut u32>,
    ) -> Result<PendingResponse, AioductError> {
        let options = self.effective_options();
        let first_attempt = part_attempt.as_deref().copied().unwrap_or(0);
        let mut machine = RetryMachine::<SendMode>::for_runtime::<R>(
            &self.method,
            self.body,
            config,
            options.connect_timeout,
            options.timeout,
            first_attempt,
        );

        loop {
            sleep_backoff::<R, _>(machine.next_backoff(), attempt_observer.as_ref()).await?;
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
            LocalRequestObservationHandle::new(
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
                            observation.attach_to_local_response(&mut response, awaiting_handoff);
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
        attempt_observer: Option<LocalAttemptObserver>,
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
        attempt_observer: Option<LocalAttemptObserver>,
        mut part_attempt: Option<&mut u32>,
    ) -> Result<PendingResponse<LocalMode>, AioductError> {
        let options = self.effective_options();
        let first_attempt = part_attempt.as_deref().copied().unwrap_or(0);
        let mut machine = RetryMachine::<LocalMode>::for_runtime::<R>(
            &self.method,
            self.body,
            config,
            options.connect_timeout,
            options.timeout,
            first_attempt,
        );

        loop {
            sleep_backoff::<R, _>(machine.next_backoff(), attempt_observer.as_ref()).await?;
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

#[cfg(all(test, feature = "tokio"))]
mod tests_send;

#[cfg(all(test, feature = "compio"))]
mod tests_local;
