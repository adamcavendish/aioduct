use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use http::{HeaderMap, Method, Uri, Version};

use super::execute_machine::{
    ExecuteAction, ExecuteEvent, ExecuteInput, ExecuteMachine, ExecuteMode, PreparedDispatch,
};
use super::{AttemptTimeouts, FinalizedRequestState, HttpEngineLocal, PendingResponse};
use crate::body::RequestBody;
use crate::error::AioductError;
use crate::mode::LocalMode;
use crate::observer::{LocalAttemptObserver, Observer, RequestAttemptCounter};
use crate::pool::ProtocolHint;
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
        attempt_observer: Option<&LocalAttemptObserver>,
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
                counter,
            },
            ExecuteMode::Local,
        );
        let mut event = ExecuteEvent::Start;

        loop {
            match machine.step(event, &attempt_observer) {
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
                    let request = request.map(|body| body.into_box_body::<R>(write_timeout));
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
                ExecuteAction::DiscardBody(action) => {
                    let cleanup =
                        attempt_observer.and_then(|observer| observer.cleanup(action.attempt));
                    let result = action
                        .deadline
                        .unwrap_or_else(|| timeouts.no_recovery_deadline())
                        .before_dispatch(action.response.discard_body())
                        .await
                        .flatten();
                    if let Some(cleanup) = cleanup {
                        cleanup.drained(&result);
                    }
                    event = ExecuteEvent::BodyDiscarded(result);
                }
                ExecuteAction::Finish(result) => return result,
            }
        }
    }
}
