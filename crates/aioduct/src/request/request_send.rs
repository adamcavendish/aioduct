use std::future::Future;
use std::time::Duration;

use crate::body::RequestBody;
use crate::client::{
    AttemptTimeouts, BodyReplayability, FinalizedRequestState, ReplayReason, RequestReplayPolicy,
};
use crate::error::AioductError;
use crate::mode::SendMode;
use crate::response::Response;
use crate::retry::RetryConfig;
use crate::runtime::{ConnectorSend, RuntimePoll};
use crate::timeout::Timeout;

use super::RequestBuilder;

// Consume only immediately available wire frames when discarding a coalesced
// 421. Reaching EOF preserves reuse of the healthy multiplexed connection.
// A streaming error response must neither delay recovery nor monopolize a poll.
fn discard_ready_frames(response: &mut Response) -> (Result<bool, AioductError>, u64) {
    use http_body::Body;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    let body = response.body_mut();
    let mut bytes = 0;
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..16 {
        match Pin::new(&mut *body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    bytes += data.len() as u64;
                }
            }
            Poll::Ready(None) => return (Ok(true), bytes),
            Poll::Ready(Some(Err(error))) => return (Err(error), bytes),
            Poll::Pending => return (Ok(false), bytes),
        }
    }
    (Ok(body.is_end_stream()), bytes)
}

impl<'a, R: RuntimePoll, C: ConnectorSend, O> RequestBuilder<'a, R, C, O, SendMode>
where
    O: crate::observer::Observer + Send + Sync,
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
        self,
        part_attempt: Option<&mut u32>,
    ) -> Result<Response, AioductError> {
        let mut this = self;
        let url = this.uri.clone();
        if let Some(error) = this.builder_error.take() {
            return Err(error.into_error().with_url(url));
        }
        let client = this.client.try_clone_for_lifetime();
        let mut observation = if this.observation_disabled {
            None
        } else {
            crate::observer::SendRequestObservationHandle::new(
                &*client.observer,
                crate::observer::RequestInfo {
                    method: &this.method,
                    initial_uri: &this.uri,
                },
                this.observation_context.take(),
            )
        };
        let self_ = this;
        let max_download_bytes = self_.max_download_bytes;
        let effective_retry = self_
            .retry
            .as_ref()
            .or(self_.client.default_retry())
            .cloned();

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
        let result = match effective_retry {
            Some(config) => {
                Box::pin(self_.send_with_retry(config, counter, attempt_observer, part_attempt))
                    .await
            }
            None => Box::pin(self_.send_once(counter, attempt_observer)).await,
        };

        // The retry layer has selected the final response. Body processing is
        // deliberately outside it: cache pre-reading must not broaden retry
        // compared with consuming the same response without a cache.
        let result = match result {
            Ok(mut pending) => {
                if let Some(observation) = &observation {
                    observation.observe_headers(pending.info());
                }
                if let Some(observation) = &observation {
                    pending.response = observation.count_original_data(pending.response);
                }
                let completion_timeout = pending.processing_timeout;
                let awaiting_handoff = pending.awaiting_handoff;
                let complete = async {
                    match pending.processing {
                        Some(processing) => {
                            client
                                .core
                                .finalize_response::<R, SendMode>(
                                    pending.response,
                                    *processing,
                                    max_download_bytes,
                                )
                                .await
                        }
                        None => Ok((pending.response, false)),
                    }
                };
                let completed = match completion_timeout {
                    Some(duration) => {
                        Timeout::WithTimeout {
                            future: complete,
                            sleep: R::sleep(duration),
                        }
                        .await
                    }
                    None => complete.await,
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
        counter: Option<crate::observer::RequestAttemptCounter>,
        attempt_observer: Option<crate::observer::SendAttemptObserver>,
    ) -> Result<crate::client::PendingResponse, AioductError> {
        let effective_timeout = if self.force_no_timeout {
            None
        } else {
            self.timeout.or(self.client.default_timeout())
        };
        let effective_connect_timeout = self
            .connect_timeout
            .or(self.client.default_connect_timeout());
        let effective_write_timeout = self.write_timeout.or(self.client.default_write_timeout());
        let effective_read_timeout = self.read_timeout.or(self.client.default_read_timeout());
        let automatic_content_digest = self
            .automatic_content_digest
            .unwrap_or(self.client.core.automatic_content_digest);
        let timeouts = AttemptTimeouts::new(effective_connect_timeout, effective_timeout);
        let execute_fut = self.client.execute_send(
            self.method,
            self.uri,
            self.headers,
            self.body,
            self.version,
            timeouts,
            effective_write_timeout,
            effective_read_timeout,
            self.no_decompression,
            self.bypass_cache,
            self.force_addr,
            self.protocol_hint,
            automatic_content_digest,
            self.fragment,
            None,
            counter.as_ref(),
            attempt_observer.as_ref(),
        );

        let result = match effective_timeout {
            Some(duration) => {
                Timeout::WithTimeout {
                    future: execute_fut,
                    sleep: R::sleep(duration),
                }
                .await
            }
            None => execute_fut.await,
        };
        if let (Err(error), Some(observer)) = (&result, &attempt_observer) {
            observer.failed(
                counter
                    .as_ref()
                    .map_or(0, crate::observer::RequestAttemptCounter::current),
                error,
            );
        }
        result.map(|pending| pending.with_remaining_timeout(timeouts))
    }

    async fn send_with_retry(
        self,
        config: RetryConfig,
        counter: Option<crate::observer::RequestAttemptCounter>,
        attempt_observer: Option<crate::observer::SendAttemptObserver>,
        mut part_attempt: Option<&mut u32>,
    ) -> Result<crate::client::PendingResponse, AioductError> {
        let effective_timeout = if self.force_no_timeout {
            None
        } else {
            self.timeout.or(self.client.default_timeout())
        };
        let effective_connect_timeout = self
            .connect_timeout
            .or(self.client.default_connect_timeout());
        let effective_write_timeout = self.write_timeout.or(self.client.default_write_timeout());
        let effective_read_timeout = self.read_timeout.or(self.client.default_read_timeout());
        let automatic_content_digest = self
            .automatic_content_digest
            .unwrap_or(self.client.core.automatic_content_digest);
        let body_replayability = match self.body.as_ref() {
            Some(RequestBody::Buffered(_)) => BodyReplayability::Replayable,
            Some(RequestBody::Streaming(_)) => BodyReplayability::OneShot,
            None => BodyReplayability::Empty,
        };
        let mut body = self.body;
        let mut retry_after_delay: Option<Duration> = None;
        let first_attempt = part_attempt.as_deref().copied().unwrap_or(0);
        let finalized_request = std::sync::Mutex::new(
            FinalizedRequestState::new(
                self.method.clone(),
                body_replayability,
                config.max_retries,
                config.budget.clone(),
            )
            .with_retry_attempt(first_attempt),
        );
        let mut attempt = first_attempt;
        // A coalesced 421 recovery keeps the first attempt's absolute timeout,
        // including backoff. Other configured retries retain their per-attempt timeout.
        let mut recovery_timeouts: Option<AttemptTimeouts> = None;

        loop {
            if attempt > first_attempt {
                let delay = retry_after_delay
                    .take()
                    .unwrap_or_else(|| config.delay_for_attempt(attempt - 1));
                let backoff = attempt_observer
                    .as_ref()
                    .and_then(|observer| observer.backoff(delay));
                if let Some(remaining) =
                    recovery_timeouts.and_then(AttemptTimeouts::request_remaining)
                    && delay >= remaining
                {
                    R::sleep(remaining).await;
                    return Err(AioductError::Timeout);
                }
                R::sleep(delay).await;
                if let Some(backoff) = backoff {
                    backoff.complete();
                }
            }

            let body_for_attempt = match &mut body {
                Some(RequestBody::Buffered(b)) => Some(RequestBody::Buffered(b.clone())),
                Some(RequestBody::Streaming(_)) => body.take(),
                None => None,
            };

            let recovering = recovery_timeouts.is_some();
            let timeouts = recovery_timeouts.take().unwrap_or_else(|| {
                AttemptTimeouts::new(effective_connect_timeout, effective_timeout)
            });
            let attempt_timeout = timeouts.request_remaining();
            if recovering && attempt_timeout == Some(Duration::ZERO) {
                return Err(AioductError::Timeout);
            }
            let execute_fut = self.client.execute_send(
                self.method.clone(),
                self.uri.clone(),
                self.headers.clone(),
                body_for_attempt,
                self.version,
                timeouts,
                effective_write_timeout,
                effective_read_timeout,
                self.no_decompression,
                self.bypass_cache,
                self.force_addr,
                self.protocol_hint,
                automatic_content_digest,
                self.fragment.clone(),
                Some(&finalized_request),
                counter.as_ref(),
                attempt_observer.as_ref(),
            );

            let result = match attempt_timeout {
                Some(duration) => crate::timeout::race_deadline(execute_fut, R::sleep(duration))
                    .await
                    .unwrap_or(Err(AioductError::Timeout)),
                None => execute_fut.await,
            };
            // The inherited deadline ends a 421 recovery even when the queue
            // reports it before the outer timer gets polled.
            if recovering
                && result
                    .as_ref()
                    .is_err_and(|error| timeouts.request_timed_out(error))
            {
                if let Some(observer) = &attempt_observer {
                    observer.failed(
                        counter
                            .as_ref()
                            .map_or(0, crate::observer::RequestAttemptCounter::current),
                        &AioductError::Timeout,
                    );
                }
                return Err(AioductError::Timeout);
            }
            let (wire_method, replay_policy, has_replay_snapshot, current_attempt, recovered_421) = {
                let finalized_request = finalized_request
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                (
                    finalized_request.method().clone(),
                    RequestReplayPolicy::new(finalized_request.method(), finalized_request.body()),
                    finalized_request.has_replay_snapshot(),
                    finalized_request.retry_attempt(),
                    finalized_request.rejected_alias.is_some(),
                )
            };
            attempt = current_attempt;
            if let Some(spent) = part_attempt.as_deref_mut() {
                *spent = attempt;
            }

            let result = result.map(|pending| pending.with_remaining_timeout(timeouts));
            match result {
                Ok(mut resp) => {
                    let rejected = resp
                        .response
                        .extensions()
                        .get::<std::sync::Arc<crate::pool::RejectedAlias>>();
                    if recovered_421 && resp.status() == http::StatusCode::MISDIRECTED_REQUEST {
                        return Ok(resp);
                    }
                    //= references/rfc/rfc9110.txt#section-15.5.20
                    //# A client that receives a 421 (Misdirected Request) response MAY retry
                    //# the request, whether or not the request method is idempotent, over a
                    //# different connection, such as a fresh connection specific to the
                    //# target resource's origin, or via an alternative service [ALTSVC].
                    let default_should_retry = config.retry_on_status
                        && (rejected.is_some()
                            || (crate::retry::is_retryable_status(resp.status())
                                && crate::retry::is_idempotent(&wire_method)));
                    let should_retry =
                        match config.classify_status(resp.status(), &wire_method, attempt) {
                            crate::retry::RetryDecision::Retry => true,
                            crate::retry::RetryDecision::DoNotRetry => false,
                            crate::retry::RetryDecision::UseDefault => default_should_retry,
                        };
                    let can_retry = has_replay_snapshot
                        && replay_policy.permits(ReplayReason::Configured {
                            method_authorized: should_retry,
                        });
                    let next_attempt = if can_retry {
                        let mut state = finalized_request
                            .lock()
                            .unwrap_or_else(|error| error.into_inner());
                        let next = state.try_start_configured_retry();
                        if let (Some(attempt), Some(alias)) = (next, rejected) {
                            state.rejected_alias = Some((attempt, alias.clone()));
                            recovery_timeouts = Some(timeouts);
                        }
                        next
                    } else {
                        None
                    };
                    if let Some(next_attempt) = next_attempt {
                        retry_after_delay = crate::retry::parse_retry_after(resp.headers());
                        if let Some(observer) = &attempt_observer {
                            let attempt = counter
                                .as_ref()
                                .map_or(0, crate::observer::RequestAttemptCounter::current);
                            observer.response_disposition(
                                attempt,
                                resp.info(),
                                crate::observer::ResponseDisposition::Retry,
                            );
                            observer.retry_scheduled(
                                attempt,
                                attempt.saturating_add(1),
                                crate::observer::RetryReason::ResponseStatus(resp.status()),
                            );
                        }

                        let cleanup = attempt_observer.as_ref().and_then(|observer| {
                            observer.cleanup(
                                counter
                                    .as_ref()
                                    .map_or(0, crate::observer::RequestAttemptCounter::current),
                            )
                        });
                        if rejected.is_some() {
                            let (result, bytes) = discard_ready_frames(&mut resp.response);
                            if let Some(cleanup) = cleanup {
                                use crate::observer::CleanupState;
                                let state = match &result {
                                    Ok(true) => CleanupState::Drained,
                                    Ok(false) => CleanupState::Stopped,
                                    Err(error) => CleanupState::Failed { error },
                                };
                                cleanup.finish(state, Some(bytes));
                            }
                        } else if let Some(cleanup) = cleanup {
                            cleanup.finish(crate::observer::CleanupState::Stopped, None);
                        }
                        drop(resp);
                        attempt = next_attempt;
                        continue;
                    }
                    if finalized_request
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .retry_budget_denied()
                    {
                        return Ok(resp);
                    }
                    if part_attempt.is_none()
                        && let Some(ref budget) = config.budget
                    {
                        budget.deposit();
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    let default_should_retry = crate::retry::is_retryable_error(&e)
                        && crate::retry::is_idempotent(&wire_method);
                    let should_retry = match config.classify_error(&e, &wire_method, attempt) {
                        crate::retry::RetryDecision::Retry => true,
                        crate::retry::RetryDecision::DoNotRetry => false,
                        crate::retry::RetryDecision::UseDefault => default_should_retry,
                    };
                    let can_retry = has_replay_snapshot
                        && replay_policy.permits(ReplayReason::Configured {
                            method_authorized: should_retry,
                        });
                    let next_attempt = if can_retry {
                        finalized_request
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .try_start_configured_retry()
                    } else {
                        None
                    };
                    if let Some(next_attempt) = next_attempt {
                        if let Some(observer) = &attempt_observer {
                            let attempt = counter
                                .as_ref()
                                .map_or(0, crate::observer::RequestAttemptCounter::current);
                            observer.failed(attempt, &e);
                            observer.retry_scheduled(
                                attempt,
                                attempt.saturating_add(1),
                                crate::observer::RetryReason::Error { error: &e },
                            );
                        }

                        attempt = next_attempt;
                        continue;
                    }
                    if let Some(observer) = &attempt_observer {
                        observer.failed(
                            counter
                                .as_ref()
                                .map_or(0, crate::observer::RequestAttemptCounter::current),
                            &e,
                        );
                    }
                    return Err(e);
                }
            }
        }
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests;
