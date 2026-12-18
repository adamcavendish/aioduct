use std::pin::pin;
use std::sync::Arc;

use bytes::Bytes;
use http::request::Parts;
use http_body::Body;

use crate::client::AttemptTimeouts;
use crate::error::AioductError;
use crate::message_signatures::{
    AutomaticMessageSignature, MessageSignatureAsyncSigner, MessageSignatureConfig,
    MessageSignatureLocalAsyncSigner,
};
use crate::mode::{LocalMode, SendMode};
use crate::observer::{
    Observer, RequestInfo, RequestObservationHandle, ResponseInfo, ResponseSource,
};
use crate::response::{Response, ResponseBody};
use crate::runtime::time::DeadlineSleep;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};
use crate::timeout::{FirstByte, Timeout, race_deadline};

use super::{
    ForwardBuilder, ForwardH3Policy, PreparedForwardRequest, is_forward_awaiting_handoff,
    sign_final_forward_request,
};

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

impl<'a, R, C, B, O> ForwardBuilder<'a, R, C, B, O, SendMode>
where
    O: Observer,
{
    /// Mutate the request parts just before sending to the upstream.
    ///
    /// This is the escape hatch for any transformation not covered by other
    /// builder methods.
    pub fn on_request(mut self, f: impl FnOnce(&mut Parts) + Send + 'static) -> Self {
        self.on_request = Some(Box::new(f));
        self
    }

    /// Mutate the response before returning to the caller.
    ///
    /// Use `resp.headers_mut()`, `resp.extensions_mut()`, etc.
    pub fn on_response(mut self, f: impl FnOnce(&mut Response) + Send + 'static) -> Self {
        self.on_response = Some(Box::new(f));
        self
    }

    /// Sign the downstream response with an async signer on [`SendMode`] runtimes.
    ///
    /// The returned signing future must be [`Send`].
    pub fn response_message_signature_async(
        mut self,
        config: MessageSignatureConfig,
        signer: impl MessageSignatureAsyncSigner,
    ) -> Self {
        self.response_message_signature = Some(AutomaticMessageSignature::new_async_send(
            config,
            Arc::new(signer),
        ));
        self
    }
}

impl<'a, R: RuntimePoll, C: ConnectorSend, B, O> ForwardBuilder<'a, R, C, B, O, SendMode>
where
    O: Observer,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Execute the forwarded request.
    pub async fn send(self) -> Result<Response, AioductError> {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let h3_policy = if self.client.core.h3_endpoint.is_some() {
            ForwardH3Policy::Enabled
        } else {
            ForwardH3Policy::Disabled
        };
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let h3_policy = ForwardH3Policy::Disabled;

        let PreparedForwardRequest {
            client,
            mut request,
            full_uri,
            protocol_hint,
            body_replayability,
            finalizer,
            timeout,
            connect_timeout,
            first_byte_timeout,
            write_timeout,
            sign_final_request,
            observation_disabled,
            observation_context,
        } = self.prepare_request(h3_policy, |body| Box::pin(body))?;

        let read_timeout = finalizer.read_timeout;
        let request_method = finalizer.request_method.clone();
        let mut observation = if observation_disabled {
            None
        } else {
            RequestObservationHandle::new(
                &*client.observer,
                RequestInfo {
                    method: &request_method,
                    initial_uri: &full_uri,
                },
                observation_context,
            )
        };
        let attempt_observer = observation
            .as_ref()
            .and_then(|observation| observation.attempt_observer());
        if let Some(counter) = observation
            .as_ref()
            .and_then(|observation| observation.attempt_counter())
        {
            request.extensions_mut().insert(counter);
        }
        if let Some(observer) = &attempt_observer {
            request.extensions_mut().insert(observer.clone());
        }
        let response_observer = observation
            .as_ref()
            .map(|observation| observation.response_observer());
        // Bound the stack footprint of concurrent broker handlers. The
        // forwarding lifecycle includes dispatch and response finalization,
        // but callers should retain only one pointer per in-flight request.
        let timeouts = AttemptTimeouts::for_runtime::<R>(connect_timeout, timeout);
        let send_fut = Box::pin(async move {
            sign_final_forward_request::<SendMode>(
                &client.core,
                &full_uri,
                &mut request,
                sign_final_request,
            )
            .await?;
            let execution = client
                .execute_single_with_hint_send(
                    request,
                    &full_uri,
                    protocol_hint,
                    None,
                    timeouts,
                    write_timeout,
                    first_byte_timeout,
                    None,
                    sign_final_request,
                    body_replayability,
                    attempt_observer.as_ref(),
                    None,
                )
                .await;
            if let (Err(error), Some(observer)) = (&execution, &attempt_observer) {
                observer.failed(observer.current_attempt(), error);
            }
            let resp = execution?;

            if let Some(observer) = response_observer.as_ref() {
                observer.observe_headers(ResponseInfo {
                    status: resp.status(),
                    version: Some(resp.version()),
                    source: ResponseSource::Transport,
                });
            }

            finalizer.finalize::<R>(resp).await
        });

        let result = if let Some(duration) = timeout {
            Timeout::WithTimeout {
                future: send_fut,
                sleep: DeadlineSleep::<R>::new(timeouts.request_deadline().end, duration),
            }
            .await
        } else {
            send_fut.await
        };
        let resp = match result {
            Ok(response) => response,
            Err(error) => {
                if let Some(observation) = &mut observation {
                    observation.finish_failed(&error);
                }
                return Err(error);
            }
        };
        let mut resp = if let Some(duration) = read_timeout {
            resp.apply_read_timeout::<R>(duration)
        } else {
            resp
        };
        if let Some(observation) = &mut observation {
            let awaiting_handoff = is_forward_awaiting_handoff(&request_method, resp.status());
            observation.attach_to_response(&mut resp, awaiting_handoff);
        }

        Ok(resp)
    }
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

impl<'a, R, C, B, O> ForwardBuilder<'a, R, C, B, O, LocalMode>
where
    O: Observer,
{
    /// Mutate the request parts just before sending to the upstream.
    ///
    /// This is the escape hatch for any transformation not covered by other
    /// builder methods.
    pub fn on_request(mut self, f: impl FnOnce(&mut Parts) + 'static) -> Self {
        self.on_request = Some(Box::new(f));
        self
    }

    /// Mutate the response before returning to the caller.
    ///
    /// Use `resp.headers_mut()`, `resp.extensions_mut()`, etc.
    pub fn on_response(
        mut self,
        f: impl FnOnce(&mut Response<ResponseBody<LocalMode>>) + 'static,
    ) -> Self {
        self.on_response = Some(Box::new(f));
        self
    }

    /// Sign the downstream response with an async signer on [`LocalMode`] runtimes.
    ///
    /// The returned signing future does not need to be [`Send`].
    pub fn response_message_signature_async(
        mut self,
        config: MessageSignatureConfig,
        signer: impl MessageSignatureLocalAsyncSigner,
    ) -> Self {
        self.response_message_signature = Some(AutomaticMessageSignature::new_async_local(
            config,
            Arc::new(signer),
        ));
        self
    }
}

impl<'a, R: RuntimeLocal, C: ConnectorLocal + Clone, B, O> ForwardBuilder<'a, R, C, B, O, LocalMode>
where
    O: Observer,
    B: Body<Data = Bytes> + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Execute the forwarded request.
    pub async fn send(self) -> Result<Response<ResponseBody<LocalMode>>, AioductError> {
        let PreparedForwardRequest {
            client,
            mut request,
            full_uri,
            protocol_hint,
            body_replayability,
            finalizer,
            timeout,
            connect_timeout,
            first_byte_timeout,
            write_timeout,
            sign_final_request,
            observation_disabled,
            observation_context,
        } = self.prepare_request(ForwardH3Policy::Disabled, |body| Box::pin(body))?;

        let read_timeout = finalizer.read_timeout;
        let first_byte = first_byte_timeout.map(FirstByte::for_runtime::<R>);
        let request_method = finalizer.request_method.clone();
        let mut observation = if observation_disabled {
            None
        } else {
            RequestObservationHandle::new(
                &*client.observer,
                RequestInfo {
                    method: &request_method,
                    initial_uri: &full_uri,
                },
                observation_context,
            )
        };
        let attempt_observer = observation
            .as_ref()
            .and_then(|observation| observation.attempt_observer());
        if let Some(counter) = observation
            .as_ref()
            .and_then(|observation| observation.attempt_counter())
        {
            request.extensions_mut().insert(counter);
        }
        if let Some(observer) = &attempt_observer {
            request.extensions_mut().insert(observer.clone());
        }
        let response_observer = observation
            .as_ref()
            .map(|observation| observation.response_observer());
        // Bound the stack footprint of concurrent broker handlers by boxing
        // the dispatch and response finalization future.
        let timeouts = AttemptTimeouts::for_runtime::<R>(connect_timeout, timeout);
        let send_fut = Box::pin(async move {
            sign_final_forward_request::<LocalMode>(
                &client.core,
                &full_uri,
                &mut request,
                sign_final_request,
            )
            .await?;
            let mut dispatch = pin!(client.execute_single_local(
                request,
                &full_uri,
                None,
                timeouts,
                write_timeout,
                first_byte.as_ref(),
                None,
                protocol_hint,
                sign_final_request,
                body_replayability,
                attempt_observer.as_ref(),
                None,
            ));
            let execution = match &first_byte {
                Some(clock) => race_deadline(dispatch.as_mut(), clock.expired::<R>())
                    .await
                    .unwrap_or(Err(AioductError::ReadTimeout)),
                None => dispatch.await,
            };
            if let (Err(error), Some(observer)) = (&execution, &attempt_observer) {
                observer.failed(observer.current_attempt(), error);
            }
            let resp = execution?;

            if let Some(observer) = response_observer.as_ref() {
                observer.observe_headers(ResponseInfo {
                    status: resp.status(),
                    version: Some(resp.version()),
                    source: ResponseSource::Transport,
                });
            }

            finalizer.finalize::<R>(resp).await
        });

        let result = if let Some(duration) = timeout {
            Timeout::WithTimeout {
                future: send_fut,
                sleep: DeadlineSleep::<R>::new(timeouts.request_deadline().end, duration),
            }
            .await
        } else {
            send_fut.await
        };
        let resp = match result {
            Ok(response) => response,
            Err(error) => {
                if let Some(observation) = &mut observation {
                    observation.finish_failed(&error);
                }
                return Err(error);
            }
        };
        let mut resp = if let Some(duration) = read_timeout {
            resp.apply_read_timeout::<R>(duration)
        } else {
            resp
        };
        if let Some(observation) = &mut observation {
            let awaiting_handoff = is_forward_awaiting_handoff(&request_method, resp.status());
            observation.attach_to_response(&mut resp, awaiting_handoff);
        }
        Ok(resp)
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests_send;

#[cfg(all(test, feature = "compio"))]
mod tests_local;
