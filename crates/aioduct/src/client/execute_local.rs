use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use http::{HeaderMap, Method, Uri, Version};

use super::execute_machine::{
    ExecuteAction, ExecuteEvent, ExecuteInput, ExecuteMachine, ExecuteMode, PreparedDispatch,
};
use super::{
    AttemptTimeouts, FinalizedRequestState, HttpEngineLocal, PendingResponse, ResponseProcessing,
};
use crate::body::{RequestBody, ResponseBodyLocal};
use crate::error::AioductError;
use crate::observer::{LocalAttemptObserver, Observer, RequestAttemptCounter};
use crate::pool::ProtocolHint;
use crate::response::Response;
use crate::runtime::{ConnectorLocal, RuntimeLocal};

// ── Local path (RuntimeLocal + ConnectorLocal) ────────────────────────────────────

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> HttpEngineLocal<R, C, O>
where
    O: Observer + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_local(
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
        attempt_observer: Option<&LocalAttemptObserver>,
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
                counter,
            },
            ExecuteMode::Local,
        );
        let mut event = ExecuteEvent::Start;

        loop {
            match machine.step(event, &attempt_observer) {
                ExecuteAction::SignRequest {
                    signature,
                    deadline,
                } => {
                    let result = match deadline {
                        Some(deadline) => deadline
                            .before_dispatch(signature.sign_local())
                            .await
                            .flatten(),
                        None => signature.sign_local().await,
                    };
                    event = ExecuteEvent::Signed(result);
                }
                ExecuteAction::Dispatch(PreparedDispatch {
                    request,
                    protocol_hint,
                    replay_bytes_for_stale,
                    force_addr,
                    body_replayability,
                }) => {
                    let request = request.map(|body| body.into_local_body::<R>(write_timeout));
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
                            attempt_observer.cloned(),
                        )
                        .await;
                    event = ExecuteEvent::Dispatched(result);
                }
                ExecuteAction::DiscardBody {
                    response,
                    attempt,
                    deadline,
                } => {
                    let cleanup = attempt_observer.and_then(|observer| observer.cleanup(attempt));
                    let result = match deadline {
                        Some(deadline) => deadline
                            .before_dispatch(response.discard_body())
                            .await
                            .flatten(),
                        None => response.discard_body().await,
                    };
                    if let Some(cleanup) = cleanup {
                        cleanup.drained(&result);
                    }
                    event = ExecuteEvent::BodyDiscarded(result);
                }
                ExecuteAction::Finish(result) => return result,
            }
        }
    }

    pub(crate) async fn finalize_response_local(
        &self,
        resp: Response,
        processing: ResponseProcessing,
        max_download_bytes: Option<u64>,
    ) -> Result<(Response<ResponseBodyLocal>, bool), AioductError> {
        let resp = self.core.decompress_response_if_needed(
            resp,
            &processing.method,
            processing.no_decompression,
            max_download_bytes,
        )?;
        let resp = match processing.read_timeout {
            Some(read_timeout) => resp.into_local_with_read_timeout::<R>(read_timeout),
            None => resp.into_local(),
        };
        let resp = match self.core.bandwidth_limiter.as_ref() {
            Some(limiter) => resp.apply_bandwidth_limit_local::<R>(limiter.clone()),
            None => resp,
        };

        let status = resp.status();
        if self.core.should_cache_response(
            processing.bypass_cache,
            &processing.method,
            &processing.request_headers,
            status,
            resp.headers(),
        ) {
            let headers = resp.headers().clone();
            let fragment = resp.fragment().map(str::to_owned);
            let body_bytes = resp.bytes().await?;
            let response = self
                .core
                .store_cached_response(processing, status, &headers, body_bytes, fragment)
                .into_local();
            return Ok((response, true));
        }

        Ok((resp, false))
    }
}
