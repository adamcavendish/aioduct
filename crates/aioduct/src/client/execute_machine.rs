//! Synchronous Sans-IO state machine for HTTP request execution.
//!
//! Unifies request preparation, cache lookup and revalidation, RFC 9421 signing,
//! Digest authentication replay, `stale-if-error` handling, and redirect hops
//! across the `Send` (`RuntimePoll`) and `Local` (`RuntimeLocal`) engines while
//! keeping async I/O and body boxing inside each thin driver shell.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, COOKIE, HeaderMap, TRANSFER_ENCODING};
use http::uri::Scheme;
use http::{Method, Request, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full};

use super::auto_tune::select_protocol;
use super::replay::{
    AppliedCookieHeader, CoalescedRetryToken, FinalizedCacheState, FinalizedRequestSnapshot,
    RetryEligibilityPermit,
};
use super::request_flow::{CacheLookupOutcome, PostExecuteAction};
use super::{
    AttemptTimeouts, BodyReplayability, DispatchDeadline, FinalizedRequestState, HttpEngineCore,
    PendingResponse, ResponseProcessing,
};
use crate::body::{RequestBody, RequestBodyLocal, RequestBodySend};
use crate::cache::{CachedResponse, allows_stale_on_error};
use crate::digest_auth::PreparedDigestChallenge;
use crate::digest_fields::ContentDigestBody;
use crate::error::AioductError;
use crate::message_signatures::{MessageSignatureHeaders, PreparedAutomaticMessageSignature};
use crate::observer::{
    AttemptExecutionObserver, RequestAttemptCounter, ResponseDisposition, ResponseInfo,
    ResponseSource, SendAttemptObserver,
};
use crate::pool::{ProtocolHint, RejectedAlias};
use crate::response::Response;
use crate::runtime::{RuntimeCompletion, RuntimePoll};
use crate::timeout::WriteTimeoutBody;

/// Runtime-agnostic request body carrier owned by [`ExecuteMachine`].
///
/// Implements [`Body`] with exact `is_end_stream` and `size_hint` fidelity so
/// request-head capture and auto-tune protocol selection inspect the same body
/// metadata before the driver shell boxes the body for `Send` or `Local` I/O.
pub(super) enum PreparedBody {
    Empty,
    Buffered(Bytes),
    Streaming(RequestBodySend),
}

impl PreparedBody {
    fn into_request_body(self) -> RequestBody {
        match self {
            Self::Empty => RequestBody::Buffered(Bytes::new()),
            Self::Buffered(bytes) => RequestBody::Buffered(bytes),
            Self::Streaming(stream) => RequestBody::Streaming(stream),
        }
    }

    pub(super) fn into_send_body<R: RuntimePoll>(
        self,
        write_timeout: Option<Duration>,
    ) -> RequestBodySend {
        match (self.into_request_body(), write_timeout) {
            (body, None) => body.into_hyper_body(),
            (RequestBody::Buffered(bytes), Some(duration)) => WriteTimeoutBody::<_, R>::new(
                Full::new(bytes).map_err(|never| match never {}),
                duration,
            )
            .boxed_unsync(),
            (RequestBody::Streaming(stream), Some(duration)) => {
                WriteTimeoutBody::<_, R>::new(stream, duration).boxed_unsync()
            }
        }
    }

    pub(super) fn into_local_body<R: RuntimeCompletion>(
        self,
        write_timeout: Option<Duration>,
    ) -> RequestBodyLocal {
        match (self.into_request_body(), write_timeout) {
            (body, None) => body.into_local_body(),
            (RequestBody::Buffered(bytes), Some(duration)) => {
                Box::pin(WriteTimeoutBody::<_, R>::new(
                    Full::new(bytes).map_err(|never| match never {}),
                    duration,
                ))
            }
            (RequestBody::Streaming(stream), Some(duration)) => {
                Box::pin(WriteTimeoutBody::<_, R>::new(stream, duration))
            }
        }
    }
}

impl Body for PreparedBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Empty => Poll::Ready(None),
            Self::Buffered(bytes) => {
                if bytes.is_empty() {
                    Poll::Ready(None)
                } else {
                    Poll::Ready(Some(Ok(Frame::data(std::mem::take(bytes)))))
                }
            }
            Self::Streaming(stream) => Pin::new(stream).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Buffered(bytes) => bytes.is_empty(),
            Self::Streaming(stream) => stream.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Empty => SizeHint::with_exact(0),
            Self::Buffered(bytes) => SizeHint::with_exact(bytes.len() as u64),
            Self::Streaming(stream) => stream.size_hint(),
        }
    }
}

/// Differences explicitly owned by the `Send` vs `Local` engine shells.
pub(super) enum ExecuteMode {
    Send {
        observer_extension: Option<SendAttemptObserver>,
    },
    Local,
}

/// All inputs required to start one execution flow.
pub(super) struct ExecuteInput<'a> {
    pub(super) method: Method,
    pub(super) original_uri: Uri,
    pub(super) headers: HeaderMap,
    pub(super) body: Option<RequestBody>,
    pub(super) version: Option<Version>,
    pub(super) timeouts: AttemptTimeouts,
    pub(super) read_timeout: Option<Duration>,
    pub(super) no_decompression: bool,
    pub(super) bypass_cache: bool,
    pub(super) force_addr: Option<SocketAddr>,
    pub(super) protocol_hint: ProtocolHint,
    pub(super) automatic_content_digest: bool,
    pub(super) original_fragment: Option<String>,
    pub(super) finalized_request: Option<&'a Mutex<FinalizedRequestState>>,
    pub(super) counter: Option<&'a RequestAttemptCounter>,
}

/// A finalized single-hop dispatch prepared by [`ExecuteMachine`].
pub(super) struct PreparedDispatch {
    pub(super) request: Request<PreparedBody>,
    pub(super) protocol_hint: ProtocolHint,
    pub(super) replay_bytes_for_stale: Option<Bytes>,
    pub(super) force_addr: Option<SocketAddr>,
    pub(super) body_replayability: BodyReplayability,
}

/// External asynchronous operation requested by [`ExecuteMachine::step`].
pub(super) enum ExecuteAction {
    /// Sign the prepared request using RFC 9421 message signatures.
    SignRequest {
        signature: PreparedAutomaticMessageSignature,
        deadline: Option<DispatchDeadline>,
    },
    /// Dispatch a single finalized request through the engine transport.
    Dispatch(PreparedDispatch),
    /// Drain and discard a superseded response body before continuing.
    ///
    /// The caller must wrap the async drain in `observer.cleanup(attempt)` so
    /// cleanup start/drain/abort events match the exact `.await` boundary.
    DiscardBody {
        response: Response,
        attempt: u64,
        deadline: Option<DispatchDeadline>,
    },
    /// Execution terminated with a response or an error.
    Finish(Result<PendingResponse, AioductError>),
}

/// Result fed back into [`ExecuteMachine::step`] after completing an action.
// Transient step input moved before every `.await`; avoid boxing `Response` on the hot path.
#[allow(clippy::large_enum_variant)]
pub(super) enum ExecuteEvent {
    Start,
    Signed(Result<MessageSignatureHeaders, AioductError>),
    Dispatched(Result<Response, AioductError>),
    BodyDiscarded(Result<u64, AioductError>),
}

struct HopState {
    body_for_replay: Option<RequestBody>,
    body_replayability: BodyReplayability,
    cache_entry: Option<CachedResponse>,
    stale_if_error: Option<Duration>,
    cache_request_headers: HeaderMap,
}

struct PreparedHop {
    request: Request<PreparedBody>,
    hop: HopState,
    finalized_cache_state: Option<FinalizedCacheState>,
}

enum FreshHopOutcome {
    Ready(PreparedHop),
    Finish(ExecuteAction),
}

/// State carried across draining and signing a Digest authentication replay.
struct DigestRetryState<'a> {
    hop: HopState,
    snapshot: FinalizedRequestSnapshot,
    permit: Option<RetryEligibilityPermit<'a>>,
    deadline: DispatchDeadline,
    selected_protocol_hint: ProtocolHint,
}

struct SigningInitialState {
    request: Request<PreparedBody>,
    hop: HopState,
    finalized_cache_state: Option<FinalizedCacheState>,
}

struct DrainingDigestState<'a> {
    retry: DigestRetryState<'a>,
    challenge: PreparedDigestChallenge,
}

struct SigningDigestState<'a> {
    retry: DigestRetryState<'a>,
    retry_request: Request<PreparedBody>,
}

enum Phase<'a> {
    Init {
        initial_error: Option<AioductError>,
    },
    SigningInitial(Box<SigningInitialState>),
    WaitingInitialDispatch {
        hop: HopState,
        finalized_snapshot: Option<Box<FinalizedRequestSnapshot>>,
        selected_protocol_hint: ProtocolHint,
    },
    DrainingStaleIfError {
        cached: CachedResponse,
    },
    DrainingDigestChallenge(Box<DrainingDigestState<'a>>),
    SigningDigestRetry(Box<SigningDigestState<'a>>),
    WaitingDigestDispatch {
        hop: HopState,
    },
    DrainingRedirect {
        next_uri: Uri,
        next_method: Method,
        next_body: Option<RequestBody>,
        next_fragment: Option<String>,
    },
    Finished,
}

/// Synchronous Sans-IO orchestration state machine shared by `execute_send`
/// and `execute_local`.
pub(super) struct ExecuteMachine<'a, B> {
    core: &'a HttpEngineCore<B>,
    version: Option<Version>,
    timeouts: AttemptTimeouts,
    read_timeout: Option<Duration>,
    no_decompression: bool,
    bypass_cache: bool,
    force_addr: Option<SocketAddr>,
    protocol_hint: ProtocolHint,
    automatic_content_digest: bool,
    original_fragment: Option<String>,
    finalized_request: Option<&'a Mutex<FinalizedRequestState>>,
    counter: Option<&'a RequestAttemptCounter>,
    site_for_cookies: String,
    current_uri: Uri,
    current_method: Method,
    current_body: Option<RequestBody>,
    current_headers: HeaderMap,
    replay_snapshot: Option<Box<FinalizedRequestSnapshot>>,
    needs_replay_snapshot: bool,
    redirects_remaining: Option<usize>,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    cache_alt_svc_enabled: bool,
    send_observer_extension: Option<SendAttemptObserver>,
    rejected_alias: Option<Arc<RejectedAlias>>,
    retry_token: Option<CoalescedRetryToken>,
    initial_sign_deadline: Option<DispatchDeadline>,
    phase: Phase<'a>,
}

impl<'a, B> ExecuteMachine<'a, B> {
    pub(super) fn new(
        core: &'a HttpEngineCore<B>,
        input: ExecuteInput<'a>,
        mode: ExecuteMode,
    ) -> Self {
        let ExecuteInput {
            method,
            original_uri,
            headers,
            body,
            version,
            timeouts,
            read_timeout,
            no_decompression,
            bypass_cache,
            mut force_addr,
            protocol_hint,
            automatic_content_digest,
            mut original_fragment,
            finalized_request,
            counter,
        } = input;

        let (
            is_send_mode,
            send_observer_extension,
            mut replay_snapshot,
            retry_token,
            rejected_alias,
            initial_sign_deadline,
            mut initial_error,
        ) = match mode {
            ExecuteMode::Send { observer_extension } => {
                let ((replay_snapshot, retry_token), rejected_alias) = finalized_request
                    .map(|state| {
                        let mut state = state.lock().unwrap_or_else(|error| error.into_inner());
                        (
                            state.take_send_replay(),
                            state
                                .rejected_alias
                                .as_ref()
                                .map(|(_, alias)| alias.clone()),
                        )
                    })
                    .unwrap_or_default();
                let recovery_deadline = (rejected_alias.is_some() && replay_snapshot.is_some())
                    .then(|| timeouts.request_deadline());
                let deadline_err = recovery_deadline.and_then(|deadline| deadline.check().err());
                (
                    true,
                    observer_extension,
                    replay_snapshot,
                    retry_token,
                    rejected_alias,
                    recovery_deadline,
                    deadline_err,
                )
            }
            ExecuteMode::Local => {
                let replay_snapshot = finalized_request.and_then(|state| {
                    state
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .take_pending_replay()
                });
                (false, None, replay_snapshot, None, None, None, None)
            }
        };

        if initial_error.is_none() {
            if let (Some(snapshot), Some(digest)) =
                (replay_snapshot.as_mut(), core.digest_auth.as_ref())
            {
                snapshot.refresh_digest_authorization(digest);
            }
            if let Some(snapshot) = replay_snapshot.as_ref() {
                force_addr = snapshot.force_addr;
                original_fragment = snapshot.fragment().map(str::to_owned);
            }
            let first_uri = replay_snapshot
                .as_ref()
                .map(FinalizedRequestSnapshot::effective_uri)
                .unwrap_or(&original_uri);
            if core.https_only && first_uri.scheme() != Some(&Scheme::HTTPS) {
                initial_error = Some(AioductError::HttpsOnly(
                    first_uri.scheme_str().unwrap_or("none").to_owned(),
                ));
            }
        }

        let site_for_cookies = original_uri
            .authority()
            .map(|authority| authority.host().to_owned())
            .unwrap_or_default();

        let current_uri = replay_snapshot
            .as_ref()
            .map(|snapshot| snapshot.effective_uri().clone())
            .unwrap_or_else(|| {
                if initial_error.is_none() {
                    core.maybe_upgrade_hsts(original_uri)
                } else {
                    original_uri
                }
            });
        let current_method = replay_snapshot
            .as_ref()
            .map(|snapshot| snapshot.method().clone())
            .unwrap_or(method);
        // When replaying from a snapshot, `prepare_hop` populates
        // `current_headers` directly from `snapshot.headers()`.
        let mut current_headers = if replay_snapshot.is_some() {
            HeaderMap::new()
        } else {
            headers
        };

        if initial_error.is_none() && replay_snapshot.is_none() {
            core.apply_default_headers_with(&mut current_headers, no_decompression);
        }

        // Transport recovery owns its own request. Only configured retries and
        // Digest authentication consume a finalized snapshot above dispatch.
        let needs_replay_snapshot = finalized_request.is_some() || core.digest_auth.is_some();
        let redirects_remaining = Some(core.redirect_policy.max_redirects());
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let _ = is_send_mode;

        Self {
            core,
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
            site_for_cookies,
            current_uri,
            current_method,
            current_body: body,
            current_headers,
            replay_snapshot: replay_snapshot.map(Box::new),
            needs_replay_snapshot,
            redirects_remaining,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            cache_alt_svc_enabled: is_send_mode,
            send_observer_extension,
            rejected_alias,
            retry_token,
            initial_sign_deadline,
            phase: Phase::Init { initial_error },
        }
    }

    /// Current hop's effective URI for transport dispatch.
    pub(super) fn current_uri(&self) -> &Uri {
        &self.current_uri
    }

    /// Advance the execution state machine with the outcome of the previous action.
    pub(super) fn step<O: AttemptExecutionObserver>(
        &mut self,
        event: ExecuteEvent,
        observer: &O,
    ) -> ExecuteAction {
        let action = self.step_inner(event, observer);
        if matches!(action, ExecuteAction::Finish(_)) {
            self.release_terminal_state();
        }
        action
    }

    fn release_terminal_state(&mut self) {
        self.retry_token = None;
        self.current_body = None;
        self.replay_snapshot = None;
        self.rejected_alias = None;
        self.send_observer_extension = None;
    }

    fn step_inner<O: AttemptExecutionObserver>(
        &mut self,
        event: ExecuteEvent,
        observer: &O,
    ) -> ExecuteAction {
        let phase = std::mem::replace(&mut self.phase, Phase::Finished);
        match (phase, event) {
            (Phase::Init { initial_error }, ExecuteEvent::Start) => {
                if let Some(error) = initial_error {
                    return ExecuteAction::Finish(Err(error));
                }
                self.prepare_hop()
            }
            (Phase::SigningInitial(state), ExecuteEvent::Signed(result)) => {
                let SigningInitialState {
                    mut request,
                    hop,
                    finalized_cache_state,
                } = *state;
                if let Err(error) = apply_signature_headers(result, request.headers_mut()) {
                    return ExecuteAction::Finish(Err(error));
                }
                self.finish_prepare_initial_dispatch(request, hop, finalized_cache_state)
            }
            (
                Phase::WaitingInitialDispatch {
                    hop,
                    finalized_snapshot,
                    selected_protocol_hint,
                },
                ExecuteEvent::Dispatched(result),
            ) => self.handle_initial_dispatch(
                result,
                hop,
                finalized_snapshot.map(|snapshot| *snapshot),
                selected_protocol_hint,
                observer,
            ),
            (Phase::DrainingStaleIfError { cached }, ExecuteEvent::BodyDiscarded(_)) => {
                self.finish_stale_if_error(cached)
            }
            (Phase::DrainingDigestChallenge(state), ExecuteEvent::BodyDiscarded(result)) => {
                let DrainingDigestState { retry, challenge } = *state;
                self.handle_digest_drained(result, retry, challenge)
            }
            (Phase::SigningDigestRetry(state), ExecuteEvent::Signed(result)) => {
                let SigningDigestState {
                    retry,
                    mut retry_request,
                } = *state;
                if let Err(error) = apply_signature_headers(result, retry_request.headers_mut()) {
                    return ExecuteAction::Finish(Err(error));
                }
                self.finish_prepare_digest_dispatch(retry, retry_request)
            }
            (Phase::WaitingDigestDispatch { hop }, ExecuteEvent::Dispatched(result)) => {
                let resp = match result {
                    Ok(resp) => resp,
                    Err(error) => return ExecuteAction::Finish(Err(error)),
                };
                self.maybe_cache_alt_svc(&self.current_uri, &resp);
                self.handle_post_execute(resp, hop, observer)
            }
            (
                Phase::DrainingRedirect {
                    next_uri,
                    next_method,
                    next_body,
                    next_fragment,
                },
                ExecuteEvent::BodyDiscarded(_),
            ) => {
                self.force_addr =
                    self.core
                        .redirected_force_addr(&self.current_uri, &next_uri, self.force_addr);
                self.current_uri = next_uri;
                self.current_method = next_method;
                self.current_body = next_body;
                self.original_fragment = next_fragment;
                self.prepare_hop()
            }
            _ => ExecuteAction::Finish(Err(AioductError::Other(
                "invalid execute state machine transition".into(),
            ))),
        }
    }

    fn current_attempt(&self) -> u64 {
        self.counter.map_or(0, RequestAttemptCounter::current)
    }

    fn maybe_cache_alt_svc(&self, uri: &Uri, resp: &Response) {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if self.cache_alt_svc_enabled && self.core.h3_endpoint.is_some() {
            self.core.cache_alt_svc(
                uri,
                resp.headers(),
                crate::alt_svc::RequestTime::delay(resp),
            );
        }
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let _ = (uri, resp);
    }

    fn finish_stale_if_error(&self, cached: CachedResponse) -> ExecuteAction {
        let http_resp = cached.into_http_response();
        let mut response = Response::from_boxed(http_resp, self.current_uri.clone());
        response.set_fragment(self.original_fragment.clone());
        ExecuteAction::Finish(Ok(PendingResponse::ready(
            response,
            ResponseSource::CacheStaleIfError,
        )))
    }

    fn prepare_hop(&mut self) -> ExecuteAction {
        let Some(remaining) = self.redirects_remaining else {
            return ExecuteAction::Finish(Err(AioductError::TooManyRedirects(
                self.core.redirect_policy.max_redirects(),
            )));
        };
        self.redirects_remaining = remaining.checked_sub(1);

        let PreparedHop {
            mut request,
            hop,
            finalized_cache_state,
        } = if let Some(snapshot) = self.replay_snapshot.take() {
            let prepared = self.prepare_replay_hop(&snapshot);
            self.replay_snapshot = Some(snapshot);
            prepared
        } else {
            match self.prepare_fresh_hop() {
                FreshHopOutcome::Ready(prepared) => prepared,
                FreshHopOutcome::Finish(action) => return action,
            }
        };

        match self
            .core
            .prepare_final_request_signature(&self.current_uri, &mut request)
        {
            Ok(Some(signature)) => {
                self.phase = Phase::SigningInitial(Box::new(SigningInitialState {
                    request,
                    hop,
                    finalized_cache_state,
                }));
                ExecuteAction::SignRequest {
                    signature,
                    deadline: self.initial_sign_deadline,
                }
            }
            Ok(None) => self.finish_prepare_initial_dispatch(request, hop, finalized_cache_state),
            Err(error) => ExecuteAction::Finish(Err(error)),
        }
    }

    fn prepare_replay_hop(&mut self, snapshot: &FinalizedRequestSnapshot) -> PreparedHop {
        self.current_uri = snapshot.effective_uri().clone();
        self.current_headers = snapshot.headers().clone();
        let applied_cookie_header = self.core.refresh_replay_headers(
            &self.current_uri,
            Some(&self.site_for_cookies),
            snapshot.applied_cookie_header(),
            &mut self.current_headers,
        );

        let req_body = PreparedBody::Buffered(snapshot.body_bytes());
        let finalized_cache_state = snapshot.cache_state();
        let cache_entry = finalized_cache_state.cache_entry();
        let stale_if_error = finalized_cache_state.stale_if_error();
        let mut cache_request_headers = finalized_cache_state.request_headers().clone();
        cache_request_headers.remove(COOKIE);
        for cookie in self.current_headers.get_all(COOKIE) {
            cache_request_headers.append(COOKIE, cookie.clone());
        }
        let mut request = snapshot.to_request(req_body);
        *request.headers_mut() = self.current_headers.clone();
        if let Some(applied_cookie_header) = applied_cookie_header {
            request
                .extensions_mut()
                .insert(AppliedCookieHeader(applied_cookie_header));
        }
        let body_for_replay = snapshot.stale_replay_bytes().map(RequestBody::Buffered);

        PreparedHop {
            request,
            hop: HopState {
                body_for_replay,
                body_replayability: snapshot.body_replayability(),
                cache_entry,
                stale_if_error,
                cache_request_headers,
            },
            finalized_cache_state: None,
        }
    }

    fn prepare_fresh_hop(&mut self) -> FreshHopOutcome {
        if let Some(finalized_request) = self.finalized_request {
            finalized_request
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clear_replay_snapshot();
        }
        let applied_cookie_header = self.core.prepare_request_headers_tracking(
            &self.current_uri,
            Some(&self.site_for_cookies),
            &mut self.current_headers,
        );

        let (req_body, body_for_replay, digest_body, body_replayability) =
            match self.current_body.take() {
                Some(RequestBody::Buffered(body)) => {
                    let body_clone = RequestBody::Buffered(body.clone());
                    let digest_body = ContentDigestBody::Buffered(body.clone());
                    (
                        PreparedBody::Buffered(body),
                        Some(body_clone),
                        digest_body,
                        BodyReplayability::Replayable,
                    )
                }
                Some(RequestBody::Streaming(stream)) => (
                    PreparedBody::Streaming(stream),
                    None,
                    ContentDigestBody::Unavailable,
                    BodyReplayability::OneShot,
                ),
                None => (
                    PreparedBody::Empty,
                    None,
                    ContentDigestBody::None,
                    BodyReplayability::Empty,
                ),
            };

        let req_uri: Uri = match self.current_uri.path_and_query() {
            Some(path_and_query) => Uri::from(path_and_query.clone()),
            None => Uri::from_static("/"),
        };
        let mut builder = Request::builder()
            .method(self.current_method.clone())
            .uri(req_uri);
        if let Some(version) = self.version {
            builder = builder.version(version);
        }

        let mut request = match builder.body(req_body) {
            Ok(request) => request,
            Err(error) => return FreshHopOutcome::Finish(ExecuteAction::Finish(Err(error.into()))),
        };
        *request.headers_mut() = self.current_headers.clone();
        if let Some(applied_cookie_header) = applied_cookie_header {
            request
                .extensions_mut()
                .insert(AppliedCookieHeader(applied_cookie_header));
        }
        if let Some(finalized_request) = self.finalized_request {
            finalized_request
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .record_finalized(self.current_method.clone(), body_replayability, None);
        }

        request.headers_mut().remove(TRANSFER_ENCODING);
        request.headers_mut().remove(CONTENT_LENGTH);
        if let Err(error) = self.core.apply_automatic_content_digest(
            self.automatic_content_digest,
            request.headers_mut(),
            &digest_body,
        ) {
            return FreshHopOutcome::Finish(ExecuteAction::Finish(Err(error)));
        }

        let (cache_state, stale_if_error) = if self.bypass_cache {
            (CacheLookupOutcome::Miss, None)
        } else {
            self.core.cache_lookup(
                &self.current_method,
                &self.current_uri,
                request.headers_mut(),
            )
        };
        let cache_entry = match cache_state {
            CacheLookupOutcome::Fresh(response) => {
                let mut response = *response;
                response.set_fragment(self.original_fragment.clone());
                return FreshHopOutcome::Finish(ExecuteAction::Finish(Ok(PendingResponse::ready(
                    response,
                    ResponseSource::CacheHit,
                ))));
            }
            CacheLookupOutcome::Stale(entry) => Some(entry),
            CacheLookupOutcome::Miss => None,
        };
        let cache_request_headers = request.headers().clone();
        let finalized_cache_state =
            (self.needs_replay_snapshot && body_replayability.can_reproduce()).then(|| {
                FinalizedCacheState::new(
                    cache_entry.clone(),
                    stale_if_error,
                    cache_request_headers.clone(),
                )
            });

        FreshHopOutcome::Ready(PreparedHop {
            request,
            hop: HopState {
                body_for_replay,
                body_replayability,
                cache_entry,
                stale_if_error,
                cache_request_headers,
            },
            finalized_cache_state,
        })
    }

    fn finish_prepare_initial_dispatch(
        &mut self,
        mut request: Request<PreparedBody>,
        hop: HopState,
        finalized_cache_state: Option<FinalizedCacheState>,
    ) -> ExecuteAction {
        if let Some(alias) = &self.rejected_alias {
            request.extensions_mut().insert(alias.clone());
        }
        if let Some(counter) = self.counter {
            request.extensions_mut().insert(counter.clone());
        }
        if let Some(observer) = &self.send_observer_extension {
            request.extensions_mut().insert(observer.clone());
        }
        let replay_bytes_for_stale = match hop.body_for_replay.as_ref() {
            Some(RequestBody::Buffered(bytes)) => Some(bytes.clone()),
            _ => None,
        };
        let finalized_snapshot = if let Some(mut snapshot) = self.replay_snapshot.take() {
            // Only a replay of this exact hop inherits its Digest challenge.
            snapshot.update_replay_head(&request);
            Some(*snapshot)
        } else {
            finalized_cache_state.and_then(|cache_state| {
                FinalizedRequestSnapshot::capture(
                    &request,
                    &self.current_uri,
                    self.force_addr,
                    replay_bytes_for_stale.clone(),
                    hop.body_replayability,
                    cache_state,
                    self.original_fragment.clone(),
                )
            })
        };
        let (snapshot_for_state, finalized_snapshot) = if self.core.digest_auth.is_some() {
            let for_state = self
                .finalized_request
                .is_some()
                .then(|| finalized_snapshot.clone())
                .flatten();
            (for_state, finalized_snapshot.map(Box::new))
        } else {
            (finalized_snapshot, None)
        };
        if let Some(finalized_request) = self.finalized_request {
            finalized_request
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .record_finalized(
                    self.current_method.clone(),
                    hop.body_replayability,
                    snapshot_for_state,
                );
        }

        if let Some(token) = &self.retry_token {
            request.extensions_mut().insert(token.dispatch.clone());
        }
        let selected_protocol_hint = select_protocol(
            self.core.auto_tune.as_ref(),
            self.version,
            self.protocol_hint,
            &request,
        );

        let dispatch = PreparedDispatch {
            request,
            protocol_hint: selected_protocol_hint,
            replay_bytes_for_stale,
            force_addr: self.force_addr,
            body_replayability: hop.body_replayability,
        };
        self.phase = Phase::WaitingInitialDispatch {
            hop,
            finalized_snapshot,
            selected_protocol_hint,
        };
        ExecuteAction::Dispatch(dispatch)
    }

    fn handle_initial_dispatch<O: AttemptExecutionObserver>(
        &mut self,
        result: Result<Response, AioductError>,
        mut hop: HopState,
        finalized_snapshot: Option<FinalizedRequestSnapshot>,
        selected_protocol_hint: ProtocolHint,
        observer: &O,
    ) -> ExecuteAction {
        let resp = match result {
            Ok(resp) => {
                // A redirect, retry, or cached representation may consume this response.
                self.maybe_cache_alt_svc(&self.current_uri, &resp);
                if resp.status().is_server_error()
                    && let Some(sie_duration) = hop.stale_if_error
                    && let Some(cached) = hop
                        .cache_entry
                        .take_if(|cached| cached.within_stale_window(sie_duration))
                {
                    let attempt = self.current_attempt();
                    observer.response_disposition(
                        attempt,
                        transport_response_info(&resp),
                        ResponseDisposition::StaleIfError,
                    );
                    self.phase = Phase::DrainingStaleIfError { cached };
                    return ExecuteAction::DiscardBody {
                        response: resp,
                        attempt,
                        deadline: None,
                    };
                }
                resp
            }
            Err(error) => {
                observer.failed(self.current_attempt(), &error);
                // A waiter can report the overall deadline before the outer timer polls.
                if self.timeouts.request_timed_out(&error) {
                    return ExecuteAction::Finish(Err(error));
                }
                if let Some(sie_duration) = hop.stale_if_error
                    && allows_stale_on_error(&error)
                    && let Some(cached) = hop.cache_entry
                    && cached.within_stale_window(sie_duration)
                {
                    return self.finish_stale_if_error(cached);
                }
                return ExecuteAction::Finish(Err(error));
            }
        };

        self.maybe_start_digest_retry(
            resp,
            hop,
            finalized_snapshot,
            selected_protocol_hint,
            observer,
        )
    }

    fn maybe_start_digest_retry<O: AttemptExecutionObserver>(
        &mut self,
        resp: Response,
        hop: HopState,
        finalized_snapshot: Option<FinalizedRequestSnapshot>,
        selected_protocol_hint: ProtocolHint,
        observer: &O,
    ) -> ExecuteAction {
        let Some(ref digest) = self.core.digest_auth else {
            return self.handle_post_execute(resp, hop, observer);
        };
        if !digest.needs_retry(resp.status(), resp.headers()) {
            return self.handle_post_execute(resp, hop, observer);
        }
        let Some(snapshot) = finalized_snapshot else {
            return self.handle_post_execute(resp, hop, observer);
        };

        let digest_response = transport_response_info(&resp);
        let Some(challenge) = digest.prepare(resp.headers()) else {
            return self.handle_post_execute(resp, hop, observer);
        };
        if !digest.can_authorize_prepared(snapshot.method(), snapshot.request_uri(), &challenge) {
            return self.handle_post_execute(resp, hop, observer);
        }
        let permit = if let Some(finalized_request) = self.finalized_request {
            let Some(permit) = RetryEligibilityPermit::try_new(finalized_request) else {
                return self.handle_post_execute(resp, hop, observer);
            };
            Some(permit)
        } else {
            None
        };

        let deadline = self.timeouts.request_deadline();
        if let Err(error) = deadline.check() {
            return ExecuteAction::Finish(Err(error));
        }
        let attempt = self.current_attempt();
        observer.response_disposition(
            attempt,
            digest_response,
            ResponseDisposition::AuthenticationReplay,
        );
        self.phase = Phase::DrainingDigestChallenge(Box::new(DrainingDigestState {
            retry: DigestRetryState {
                hop,
                snapshot,
                permit,
                deadline,
                selected_protocol_hint,
            },
            challenge,
        }));
        ExecuteAction::DiscardBody {
            response: resp,
            attempt,
            deadline: Some(deadline),
        }
    }

    fn handle_digest_drained(
        &mut self,
        result: Result<u64, AioductError>,
        mut retry: DigestRetryState<'a>,
        challenge: PreparedDigestChallenge,
    ) -> ExecuteAction {
        if let Err(error) = result {
            return ExecuteAction::Finish(Err(error));
        }
        if let Err(error) = retry.deadline.check() {
            return ExecuteAction::Finish(Err(error));
        }
        let Some(ref digest) = self.core.digest_auth else {
            return ExecuteAction::Finish(Err(AioductError::Other(
                "digest auth configuration unexpectedly missing".into(),
            )));
        };
        let Some(auth_value) = digest.authorize_prepared(
            retry.snapshot.method(),
            retry.snapshot.request_uri(),
            &challenge,
        ) else {
            return ExecuteAction::Finish(Err(AioductError::Other(
                "digest authorization failed after replay quiescence".into(),
            )));
        };

        self.current_headers
            .insert(AUTHORIZATION, auth_value.clone());
        retry.snapshot = retry
            .snapshot
            .with_digest_authorization(auth_value, challenge);
        let retry_body = PreparedBody::Buffered(retry.snapshot.body_bytes());
        let mut retry_request = retry.snapshot.to_request(retry_body);
        if let Some(observer) = &self.send_observer_extension {
            retry_request.extensions_mut().insert(observer.clone());
        }

        match self
            .core
            .prepare_final_request_signature(retry.snapshot.effective_uri(), &mut retry_request)
        {
            Ok(Some(signature)) => {
                let deadline = retry.deadline;
                self.phase = Phase::SigningDigestRetry(Box::new(SigningDigestState {
                    retry,
                    retry_request,
                }));
                ExecuteAction::SignRequest {
                    signature,
                    deadline: Some(deadline),
                }
            }
            Ok(None) => self.finish_prepare_digest_dispatch(retry, retry_request),
            Err(error) => ExecuteAction::Finish(Err(error)),
        }
    }

    fn finish_prepare_digest_dispatch(
        &mut self,
        retry: DigestRetryState<'a>,
        retry_request: Request<PreparedBody>,
    ) -> ExecuteAction {
        let DigestRetryState {
            hop,
            snapshot,
            permit,
            deadline,
            selected_protocol_hint,
        } = retry;

        if let Err(error) = deadline.check() {
            return ExecuteAction::Finish(Err(error));
        }
        let authenticated = snapshot.with_request_head_from(&retry_request);
        let method = authenticated.method().clone();
        let body_replayability = authenticated.body_replayability();
        let replay_bytes_for_stale = authenticated.stale_replay_bytes();
        let force_addr = authenticated.force_addr;
        if let Some(finalized_request) = self.finalized_request {
            finalized_request
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .record_finalized(method, body_replayability, Some(authenticated));
        }
        if let Some(permit) = permit {
            permit.commit();
        }

        self.phase = Phase::WaitingDigestDispatch { hop };
        ExecuteAction::Dispatch(PreparedDispatch {
            request: retry_request,
            protocol_hint: selected_protocol_hint,
            replay_bytes_for_stale,
            force_addr,
            body_replayability,
        })
    }

    fn handle_post_execute<O: AttemptExecutionObserver>(
        &mut self,
        resp: Response,
        mut hop: HopState,
        observer: &O,
    ) -> ExecuteAction {
        if let Some(value) = self.current_headers.get(AUTHORIZATION).cloned() {
            hop.cache_request_headers.insert(AUTHORIZATION, value);
        }

        let action = match self.core.post_execute(
            &resp,
            &self.current_method,
            &self.current_uri,
            &mut self.current_headers,
            hop.body_for_replay,
            self.original_fragment.as_deref(),
        ) {
            Ok(action) => action,
            Err(error) => return ExecuteAction::Finish(Err(error)),
        };

        match action {
            PostExecuteAction::Done => {
                if resp.status() == StatusCode::NOT_MODIFIED
                    && let Some(cached) = hop.cache_entry
                {
                    let attempt = self.current_attempt();
                    observer.response_disposition(
                        attempt,
                        transport_response_info(&resp),
                        ResponseDisposition::CacheRevalidation,
                    );
                    observer.stop_cleanup(attempt);
                    drop(resp);
                    let http_resp = cached.into_http_response();
                    let mut final_resp = Response::from_boxed(http_resp, self.current_uri.clone());
                    final_resp.set_fragment(self.original_fragment.take());
                    return ExecuteAction::Finish(Ok(PendingResponse::ready(
                        final_resp,
                        ResponseSource::CacheRevalidated,
                    )));
                }
                let mut final_resp = resp;
                final_resp.set_fragment(self.original_fragment.take());
                let awaiting_handoff = final_resp.status() == StatusCode::SWITCHING_PROTOCOLS
                    || (self.current_method == Method::CONNECT && final_resp.status().is_success());
                ExecuteAction::Finish(Ok(PendingResponse {
                    response: final_resp,
                    source: ResponseSource::Transport,
                    processing_timeout: None,
                    awaiting_handoff,
                    processing: Some(ResponseProcessing {
                        method: self.current_method.clone(),
                        uri: self.current_uri.clone(),
                        request_headers: hop.cache_request_headers,
                        read_timeout: self.read_timeout,
                        no_decompression: self.no_decompression,
                        bypass_cache: self.bypass_cache,
                    }),
                }))
            }
            PostExecuteAction::Redirect {
                uri,
                method,
                body,
                fragment,
            } => {
                let attempt = self.current_attempt();
                observer.response_disposition(
                    attempt,
                    transport_response_info(&resp),
                    ResponseDisposition::Redirect,
                );
                // Hop 0 already completed on the wire; do not carry its submitted
                // coalesced retry token into subsequent redirect hops.
                self.retry_token = None;
                self.phase = Phase::DrainingRedirect {
                    next_uri: uri,
                    next_method: method,
                    next_body: body,
                    next_fragment: fragment,
                };
                ExecuteAction::DiscardBody {
                    response: resp,
                    attempt,
                    deadline: None,
                }
            }
        }
    }
}

fn apply_signature_headers(
    result: Result<MessageSignatureHeaders, AioductError>,
    headers: &mut HeaderMap,
) -> Result<(), AioductError> {
    result?.insert_into(headers)
}

fn transport_response_info(resp: &Response) -> ResponseInfo {
    ResponseInfo {
        status: resp.status(),
        version: Some(resp.version()),
        source: ResponseSource::Transport,
    }
}
