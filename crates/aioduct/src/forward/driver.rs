use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri, request::Parts};
use http_body::Body;

use crate::client::{
    AttemptTimeouts, BodyReplayability, ExecuteDriverMode, ExecuteSingleContext, HttpEngineInner,
};
use crate::error::AioductError;
use crate::message_signatures::{
    AutomaticMessageSignature, MessageSignatureAsyncSigner, MessageSignatureConfig,
    MessageSignatureLocalAsyncSigner,
};
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::{AttemptObserver, Observer, ResponseInfo, ResponseSource};
use crate::pool::ProtocolHint;
use crate::response::{Response, ResponseBody};
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::timeout::Timeout;

use super::{
    ForwardBuilder, ForwardH3Policy, ForwardResponseFinalizer, PreparedForwardRequest,
    is_forward_awaiting_handoff, sign_final_forward_request,
};

struct ForwardDispatchTask<'a, R, C, M: ExecutionMode> {
    client: &'a HttpEngineInner<R, C, M>,
    request: Request<M::BoxBody>,
    full_uri: Uri,
    protocol_hint: ProtocolHint,
    body_replayability: BodyReplayability,
    finalizer: ForwardResponseFinalizer<M>,
    timeouts: AttemptTimeouts,
    write_timeout: Option<Duration>,
    first_byte_timeout: Option<Duration>,
    sign_final_request: bool,
    attempt_observer: Option<AttemptObserver>,
    response_observer: Option<AttemptObserver>,
}

async fn execute_and_finalize<R, C, M>(
    task: ForwardDispatchTask<'_, R, C, M>,
) -> Result<Response<ResponseBody<M>>, AioductError>
where
    R: RuntimeCompletion,
    M: ExecuteDriverMode<R, C>,
{
    let ForwardDispatchTask {
        client,
        mut request,
        full_uri,
        protocol_hint,
        body_replayability,
        finalizer,
        timeouts,
        write_timeout,
        first_byte_timeout,
        sign_final_request,
        attempt_observer,
        response_observer,
    } = task;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    request
        .extensions_mut()
        .insert(crate::client::ForbidZeroRtt);

    sign_final_forward_request::<M>(&client.core, &full_uri, &mut request, sign_final_request)
        .await?;
    let execution = client
        .execute_single(
            request,
            ExecuteSingleContext {
                original_uri: &full_uri,
                protocol_hint,
                replay_body: None,
                timeouts,
                write_timeout,
                first_byte_timeout,
                force_addr: None,
                sign_stale_retries: sign_final_request,
                body_replayability,
                attempt_observer: attempt_observer.as_ref(),
                retry_peers: None,
                capture_retry_after_receipt: false,
                capture_cache_request_time: false,
            },
        )
        .await;
    if let (Err(error), Some(observer)) = (&execution, &attempt_observer) {
        observer.failed(observer.current_attempt(), error);
    }
    let mut resp = execution?;
    resp.extensions_mut()
        .remove::<crate::client::AltSvcMisdirected>();
    resp.extensions_mut()
        .remove::<std::sync::Arc<crate::pool::RejectedAlias>>();
    #[cfg(all(feature = "http3", feature = "rustls"))]
    {
        resp.extensions_mut()
            .remove::<crate::client::ProxiedResponse>();
        let _ = crate::alt_svc::RequestTime::take_delay(&mut resp);
    }

    if let Some(observer) = response_observer.as_ref() {
        observer.observe_headers(ResponseInfo {
            status: resp.status(),
            version: Some(resp.version()),
            source: ResponseSource::Transport,
        });
    }

    finalizer.finalize::<R>(resp).await
}

/// Mode-specific boxing seam for [`send_prepared`].
///
/// Boxing the inner dispatch + finalization future keeps concurrent broker
/// handler futures compact on the stack and, for [`SendMode`], erases the
/// inner state machine behind `dyn Future + Send` so downstream `Send` proofs
/// stay well within the default rustc recursion limit.
trait ForwardDriverMode<R: RuntimeCompletion, C>: ExecuteDriverMode<R, C> {
    type DispatchFuture<'f>: Future<Output = Result<Response<ResponseBody<Self>>, AioductError>>
        + 'f
    where
        C: 'f;

    fn box_dispatch<'a>(task: ForwardDispatchTask<'a, R, C, Self>) -> Self::DispatchFuture<'a>
    where
        C: 'a;
}

impl<R: RuntimePoll, C: ConnectorSend> ForwardDriverMode<R, C> for SendMode {
    type DispatchFuture<'f>
        = Pin<
        Box<dyn Future<Output = Result<Response<ResponseBody<Self>>, AioductError>> + Send + 'f>,
    >
    where
        C: 'f;

    fn box_dispatch<'a>(task: ForwardDispatchTask<'a, R, C, Self>) -> Self::DispatchFuture<'a>
    where
        C: 'a,
    {
        Box::pin(execute_and_finalize(task))
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone> ForwardDriverMode<R, C> for LocalMode {
    type DispatchFuture<'f>
        = Pin<Box<dyn Future<Output = Result<Response<ResponseBody<Self>>, AioductError>> + 'f>>
    where
        C: 'f;

    fn box_dispatch<'a>(task: ForwardDispatchTask<'a, R, C, Self>) -> Self::DispatchFuture<'a>
    where
        C: 'a,
    {
        Box::pin(execute_and_finalize(task))
    }
}

/// Unpack a [`PreparedForwardRequest`], wire request observation and timeout
/// clocks, box the dispatch+finalization state machine via [`ForwardDriverMode`],
/// and return the compact outer future.
///
/// Because timeout clocks start synchronously inside this function (keeping
/// `PreparedForwardRequest` out of the suspended future state), callers must
/// only invoke it inside an `async` body that immediately `.await`s the
/// returned future.
fn send_prepared<'a, R, C, M>(
    prepared: PreparedForwardRequest<'a, R, C, M>,
) -> impl Future<Output = Result<Response<ResponseBody<M>>, AioductError>>
where
    R: RuntimeCompletion,
    C: 'a,
    M: ForwardDriverMode<R, C>,
{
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
        mut observation,
    } = prepared;

    let read_timeout = finalizer.read_timeout;
    let request_method = finalizer.request_method.clone();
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
    let clock = client.core.clock.clock_for_runtime::<R>();
    let timeouts = AttemptTimeouts::with_clock(clock, connect_timeout, timeout);
    let request_deadline_end = timeouts.request_deadline().end();
    let send_fut = M::box_dispatch(ForwardDispatchTask {
        client,
        request,
        full_uri,
        protocol_hint,
        body_replayability,
        finalizer,
        timeouts,
        write_timeout,
        first_byte_timeout,
        sign_final_request,
        attempt_observer,
        response_observer,
    });

    async move {
        let result = if let Some(end) = request_deadline_end {
            Timeout::WithTimeout {
                future: send_fut,
                sleep: clock.sleep_until::<R>(end),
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
        let h3_policy = if self.client.inner.core.prefer_h3 {
            ForwardH3Policy::Preferred
        } else if self.client.inner.core.h3_enabled {
            ForwardH3Policy::Enabled
        } else {
            ForwardH3Policy::Disabled
        };
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let h3_policy = ForwardH3Policy::Disabled;

        let prepared = self.prepare_request(h3_policy, |body| Box::pin(body))?;
        send_prepared(prepared).await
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
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let h3_policy = if self.client.inner.core.prefer_h3 {
            ForwardH3Policy::Preferred
        } else if self.client.inner.core.h3_enabled {
            ForwardH3Policy::Enabled
        } else {
            ForwardH3Policy::Disabled
        };
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let h3_policy = ForwardH3Policy::Disabled;

        let prepared = self.prepare_request(h3_policy, |body| Box::pin(body))?;
        send_prepared(prepared).await
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests_send;

#[cfg(all(test, feature = "compio"))]
mod tests_local;
