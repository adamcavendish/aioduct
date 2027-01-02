//! Synchronous Sans-IO state machine for HTTP request execution.
//!
//! Unifies request preparation, cache lookup and revalidation, RFC 9421 signing,
//! Digest authentication replay, `stale-if-error` handling, and redirect hops
//! across the `Send` (`RuntimePoll`) and `Local` (`RuntimeLocal`) engines while
//! keeping async I/O, body boxing, and attempt observation inside the unified
//! driver shell in [`super::execute_driver`].

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, COOKIE, HeaderMap, RETRY_AFTER,
    TRANSFER_ENCODING,
};
use http::uri::Scheme;
use http::{Method, Request, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};

use super::auto_tune::select_protocol;
use super::replay::{
    AppliedCookieHeader, FinalizedCacheState, FinalizedRequestSnapshot, Recovery421RetryToken,
    RetryEligibilityPermit,
};
use super::request_flow::{CacheLookupOutcome, PostExecuteAction, RedirectReplayBody};
use super::{
    AttemptTimeouts, BodyReplayability, DispatchDeadline, FinalizedRequestState, HttpEngineCore,
    PendingResponse, ResponseProcessing, RetryAfterReceivedAt,
};
use crate::body::{RequestBody, StreamingBody};
use crate::cache::{CacheReceipt, CachedResponse, allows_stale_on_error};
use crate::core::time::MonoTime;
use crate::digest_auth::PreparedDigestChallenge;
use crate::digest_fields::ContentDigestBody;
use crate::error::AioductError;
use crate::message_signatures::{MessageSignatureHeaders, PreparedAutomaticMessageSignature};
use crate::mode::{ExecutionMode, SendMode};
use crate::observer::{ResponseDisposition, ResponseSource};
use crate::pool::{ProtocolHint, RejectedAlias, RetryPeers};
use crate::redirect::RedirectAuthContext;
use crate::response::{Response, ResponseBody};

/// Runtime-agnostic request body carrier owned by [`ExecuteMachine`].
///
/// Implements [`Body`] with exact `is_end_stream` and `size_hint` fidelity so
/// request-head capture and auto-tune protocol selection inspect the same body
/// metadata before the driver shell boxes the body for `Send` or `Local` I/O.
pub(super) enum PreparedBody<M: ExecutionMode = SendMode> {
    Empty,
    Buffered(Bytes),
    Streaming(StreamingBody<M>),
}

impl<M: ExecutionMode> Body for PreparedBody<M> {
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

/// All inputs required to start one execution flow.
pub(crate) struct ExecuteInput<'a, M: ExecutionMode = SendMode> {
    pub(crate) method: Method,
    pub(crate) original_uri: Uri,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Option<RequestBody<M>>,
    pub(crate) version: Option<Version>,
    pub(crate) timeouts: AttemptTimeouts,
    pub(crate) read_timeout: Option<Duration>,
    pub(crate) no_decompression: bool,
    pub(crate) bypass_cache: bool,
    pub(crate) force_addr: Option<SocketAddr>,
    pub(crate) protocol_hint: ProtocolHint,
    pub(crate) extended_connect_protocol: Option<crate::Protocol>,
    pub(crate) automatic_content_digest: bool,
    pub(crate) original_fragment: Option<String>,
    pub(crate) finalized_request: Option<&'a Mutex<FinalizedRequestState>>,
    pub(crate) retry_peers: Option<&'a mut RetryPeers>,
}

/// A finalized single-hop dispatch prepared by [`ExecuteMachine`].
pub(super) struct PreparedDispatch<M: ExecutionMode = SendMode> {
    pub(super) request: Request<PreparedBody<M>>,
    pub(super) protocol_hint: ProtocolHint,
    pub(super) replay_bytes_for_stale: Option<Bytes>,
    pub(super) force_addr: Option<SocketAddr>,
    pub(super) body_replayability: BodyReplayability,
}

/// Payload for [`ExecuteAction::SignRequest`].
pub(super) struct SignRequestAction {
    pub(super) signature: PreparedAutomaticMessageSignature,
    pub(super) deadline: Option<DispatchDeadline>,
}

/// Payload for [`ExecuteAction::DiscardBody`].
pub(super) struct DiscardBodyAction<M: ExecutionMode = SendMode> {
    pub(super) response: Response<ResponseBody<M>>,
    pub(super) disposition: ResponseDisposition,
    pub(super) deadline: Option<DispatchDeadline>,
}

/// Cold-path terminal observation facts reported by [`ExecuteMachine::step`]
/// for the driver shell to emit before returning.
pub(super) enum FinishObservation<M: ExecutionMode = SendMode> {
    /// Initial dispatch failed with the error carried in
    /// `ExecuteAction::Finish { result: Err(error), .. }`.
    AttemptFailed,
    /// Initial dispatch failed with this error before execution recovered via
    /// `stale-if-error` (returning `Ok(...)`).
    RecoveredAfterError(Box<AioductError>),
    /// A 304 Not Modified response revalidated a cached entry; the driver emits
    /// `CacheRevalidation` disposition and `Stopped` cleanup before dropping
    /// the superseded transport response.
    CacheRevalidated {
        superseded: Box<Response<ResponseBody<M>>>,
    },
}

/// External asynchronous operation requested by [`ExecuteMachine::step`].
pub(super) enum ExecuteAction<M: ExecutionMode = SendMode> {
    /// Sign the prepared request using RFC 9421 message signatures.
    SignRequest(Box<SignRequestAction>),
    /// Dispatch a single finalized request through the engine transport.
    Dispatch(PreparedDispatch<M>),
    /// Drain and discard a superseded response body before continuing.
    ///
    /// The caller emits `action.disposition` and wraps the async drain in
    /// cleanup observation around the `.await` boundary.
    DiscardBody(Box<DiscardBodyAction<M>>),
    /// Execution terminated with a response or an error.
    Finish {
        result: Result<PendingResponse<M>, AioductError>,
        observation: Option<FinishObservation<M>>,
    },
}

/// Result fed back into [`ExecuteMachine::step`] after completing an action.
// Transient step input moved before every `.await`; avoid boxing `Response` on the hot path.
#[allow(clippy::large_enum_variant)]
pub(super) enum ExecuteEvent<M: ExecutionMode = SendMode> {
    Start,
    Signed(Result<MessageSignatureHeaders, AioductError>),
    Dispatched(Result<Response<ResponseBody<M>>, AioductError>),
    BodyDiscarded(Result<u64, AioductError>),
}

struct CacheHopState {
    entry: Option<CachedResponse>,
    stale_if_error: Option<Duration>,
    request_headers: HeaderMap,
    request_at: MonoTime,
}

struct HopState {
    body_for_replay: Option<Bytes>,
    body_replayability: BodyReplayability,
    cache: Option<Box<CacheHopState>>,
}

struct PreparedHop<M: ExecutionMode> {
    request: Request<PreparedBody<M>>,
    hop: HopState,
    finalized_cache_state: Option<FinalizedCacheState>,
}

enum FreshHopOutcome<M: ExecutionMode> {
    Ready(PreparedHop<M>),
    Finish(ExecuteAction<M>),
}

/// State carried across draining and signing a Digest authentication replay.
struct DigestRetryState<'a> {
    hop: HopState,
    snapshot: FinalizedRequestSnapshot,
    permit: Option<RetryEligibilityPermit<'a>>,
    deadline: DispatchDeadline,
    selected_protocol_hint: ProtocolHint,
}

struct SigningInitialState<M: ExecutionMode> {
    request: Request<PreparedBody<M>>,
    hop: HopState,
    finalized_cache_state: Option<FinalizedCacheState>,
}

struct DrainingDigestState<'a> {
    retry: DigestRetryState<'a>,
    challenge: PreparedDigestChallenge,
}

struct SigningDigestState<'a, M: ExecutionMode> {
    retry: DigestRetryState<'a>,
    retry_request: Request<PreparedBody<M>>,
}

struct DrainingRedirectState {
    next_uri: Uri,
    next_method: Method,
    next_body: Option<Bytes>,
    next_fragment: Option<String>,
}

enum Phase<'a, M: ExecutionMode> {
    Init {
        initial_error: Option<Box<AioductError>>,
    },
    SigningInitial(Box<SigningInitialState<M>>),
    WaitingInitialDispatch {
        hop: HopState,
        finalized_snapshot: Option<Box<FinalizedRequestSnapshot>>,
        selected_protocol_hint: ProtocolHint,
    },
    DrainingStaleIfError(Box<CachedResponse>),
    DrainingDigestChallenge(Box<DrainingDigestState<'a>>),
    SigningDigestRetry(Box<SigningDigestState<'a, M>>),
    WaitingDigestDispatch {
        hop: HopState,
    },
    DrainingRedirect(Box<DrainingRedirectState>),
    Finished,
}

/// Synchronous Sans-IO orchestration state machine driven by the unified
/// `SendMode` / `LocalMode` executor in [`super::execute_driver`].
pub(super) struct ExecuteMachine<'a, B, M: ExecutionMode = SendMode> {
    core: &'a HttpEngineCore<B>,
    version: Option<Version>,
    timeouts: AttemptTimeouts,
    read_timeout: Option<Duration>,
    no_decompression: bool,
    bypass_cache: bool,
    defaults_deferred: bool,
    force_addr: Option<SocketAddr>,
    protocol_hint: ProtocolHint,
    extended_connect_protocol: Option<crate::Protocol>,
    automatic_content_digest: bool,
    original_fragment: Option<String>,
    finalized_request: Option<&'a Mutex<FinalizedRequestState>>,
    retry_peers: Option<&'a mut RetryPeers>,
    site_for_cookies: Option<Box<str>>,
    redirect_auth: RedirectAuthContext,
    current_uri: Uri,
    current_method: Method,
    current_body: Option<RequestBody<M>>,
    current_headers: HeaderMap,
    replay_snapshot: Option<Box<FinalizedRequestSnapshot>>,
    replay_hsts_upgraded: bool,
    needs_replay_snapshot: bool,
    redirects_remaining: Option<usize>,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    cache_alt_svc_enabled: bool,
    rejected_alias: Option<Arc<RejectedAlias>>,
    recovered_421: bool,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    forbid_zero_rtt: bool,
    retry_token: Option<Recovery421RetryToken>,
    initial_sign_deadline: Option<DispatchDeadline>,
    pending_digest_permit: Option<RetryEligibilityPermit<'a>>,
    pending_digest_deadline: Option<DispatchDeadline>,
    phase: Phase<'a, M>,
}

impl<'a, B, M: ExecutionMode> ExecuteMachine<'a, B, M> {
    pub(super) fn new(core: &'a HttpEngineCore<B>, input: ExecuteInput<'a, M>) -> Self {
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
            extended_connect_protocol,
            automatic_content_digest,
            mut original_fragment,
            finalized_request,
            mut retry_peers,
        } = input;

        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut forbid_zero_rtt = false;
        let ((mut replay_snapshot, retry_token), rejected_alias, recovered_421) = finalized_request
            .map(|state| {
                let mut state = state.lock().unwrap_or_else(|error| error.into_inner());
                #[cfg(all(feature = "http3", feature = "rustls"))]
                {
                    forbid_zero_rtt = state.forbids_zero_rtt();
                }
                (
                    state.take_replay(),
                    state.rejected_alias(),
                    state.is_421_recovered(),
                )
            })
            .unwrap_or_default();
        let initial_sign_deadline =
            (recovered_421 && replay_snapshot.is_some()).then(|| timeouts.request_deadline());
        let mut initial_error = initial_sign_deadline.and_then(|deadline| deadline.check().err());
        let mut replay_hsts_upgraded = false;

        if initial_error.is_none() {
            if let Some(snapshot) = replay_snapshot.as_mut() {
                force_addr = snapshot.force_addr;
                original_fragment = snapshot.fragment().map(str::to_owned);
                if core.hsts.is_some() {
                    let old_uri = snapshot.effective_uri().clone();
                    let upgraded_uri = core.maybe_upgrade_hsts(old_uri.clone());
                    if upgraded_uri != old_uri {
                        let next_force_addr =
                            core.redirected_force_addr(&old_uri, &upgraded_uri, force_addr);
                        force_addr = next_force_addr;
                        snapshot.prepare_hsts_upgrade(upgraded_uri, next_force_addr);
                        if core.client_side_load_balancing
                            && let Some(peers) = retry_peers.as_deref_mut()
                        {
                            *peers = RetryPeers::default();
                        }
                        replay_hsts_upgraded = true;
                    }
                }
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
            if initial_error.is_none()
                && let (Some(snapshot), Some(digest)) =
                    (replay_snapshot.as_mut(), core.digest_auth.as_ref())
                && let Err(error) = snapshot.refresh_digest_authorization(digest, core.fill_random)
            {
                initial_error = Some(error);
            }
        }

        let site_for_cookies = core.cookie_jar.is_some().then(|| {
            original_uri
                .authority()
                .map(|authority| authority.host())
                .unwrap_or_default()
                .into()
        });

        let redirect_auth = replay_snapshot.as_ref().map_or_else(
            RedirectAuthContext::default,
            FinalizedRequestSnapshot::redirect_auth,
        );

        let current_uri = replay_snapshot
            .as_ref()
            .map(|snapshot| snapshot.effective_uri().clone())
            .unwrap_or_else(|| {
                if initial_error.is_none() && core.hsts.is_some() {
                    core.maybe_upgrade_hsts(original_uri)
                } else {
                    original_uri
                }
            });
        let current_method = replay_snapshot
            .as_ref()
            .map(|snapshot| snapshot.method().clone())
            .unwrap_or(method);
        let needs_cache_headers = !bypass_cache
            && core.cache.is_some()
            && crate::cache::is_cacheable_method(&current_method);
        // When replaying from a snapshot, `prepare_hop` populates
        // `current_headers` directly from `snapshot.headers()`. On a plain
        // fresh hop with empty caller headers, defer populating
        // `current_headers` until a redirect actually needs mutable headers.
        let (mut current_headers, defaults_deferred) = if replay_snapshot.is_some() {
            (HeaderMap::new(), false)
        } else if initial_error.is_none()
            && headers.is_empty()
            && core.netrc.is_none()
            && core.cookie_jar.is_none()
            && core.message_signature.is_none()
            && core.digest_auth.is_none()
            && !needs_cache_headers
        {
            (HeaderMap::new(), true)
        } else {
            (headers, false)
        };

        if initial_error.is_none() && replay_snapshot.is_none() && !defaults_deferred {
            core.apply_default_headers_with(&mut current_headers, no_decompression);
        }

        // Transport recovery owns its own request. Only configured retries and
        // Digest authentication consume a finalized snapshot above dispatch.
        let needs_replay_snapshot = finalized_request.is_some() || core.digest_auth.is_some();
        let redirects_remaining = Some(core.redirect_policy.max_redirects());

        Self {
            core,
            version,
            timeouts,
            read_timeout,
            no_decompression,
            bypass_cache,
            defaults_deferred,
            force_addr,
            protocol_hint,
            extended_connect_protocol,
            automatic_content_digest,
            original_fragment,
            finalized_request,
            retry_peers: retry_peers.filter(|_| core.client_side_load_balancing),
            site_for_cookies,
            redirect_auth,
            current_uri,
            current_method,
            current_body: body,
            current_headers,
            replay_snapshot: replay_snapshot.map(Box::new),
            replay_hsts_upgraded,
            needs_replay_snapshot,
            redirects_remaining,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            cache_alt_svc_enabled: core.tls.as_ref().is_none_or(|tls| tls.config().enable_sni),
            rejected_alias,
            recovered_421,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            forbid_zero_rtt,
            retry_token,
            initial_sign_deadline,
            pending_digest_permit: None,
            pending_digest_deadline: None,
            phase: Phase::Init {
                initial_error: initial_error.map(Box::new),
            },
        }
    }

    /// Only a configured replay of the finalized hop inherits its history.
    pub(super) fn dispatch_target(&mut self) -> (&Uri, Option<&mut RetryPeers>) {
        (&self.current_uri, self.retry_peers.as_deref_mut())
    }

    /// Returns whether the active dispatch phase tracks RFC 9111 cache timing
    /// and needs the wire send timestamp stamped on the winning response.
    #[inline]
    pub(super) fn needs_cache_request_time(&self) -> bool {
        matches!(
            &self.phase,
            Phase::WaitingInitialDispatch { hop, .. } | Phase::WaitingDigestDispatch { hop }
                if hop.cache.is_some()
        )
    }

    #[cfg(test)]
    pub(super) fn current_uri(&self) -> &Uri {
        &self.current_uri
    }

    #[inline]
    fn cache_enabled(&self) -> bool {
        !self.bypass_cache && self.core.cache.is_some()
    }

    #[inline]
    fn cache_storage_enabled(&self) -> bool {
        self.cache_enabled() && crate::cache::is_cacheable_method(&self.current_method)
    }

    #[inline]
    fn cache_now(&self) -> MonoTime {
        self.core
            .cache
            .as_ref()
            .map_or(MonoTime::ZERO, crate::cache::HttpCache::now)
    }

    #[cold]
    #[inline(never)]
    fn materialize_deferred_defaults(&mut self) {
        self.defaults_deferred = false;
        let defaults = self.core.default_headers_for(self.no_decompression);
        if !defaults.is_empty() {
            self.current_headers = defaults.clone();
        }
    }

    /// Advance the execution state machine with the outcome of the previous action.
    #[inline]
    pub(super) fn step(&mut self, event: ExecuteEvent<M>) -> ExecuteAction<M> {
        let action = self.step_inner(event);
        if matches!(action, ExecuteAction::Finish { .. }) {
            self.release_terminal_state();
        }
        action
    }

    #[inline]
    fn finish(result: Result<PendingResponse<M>, AioductError>) -> ExecuteAction<M> {
        ExecuteAction::Finish {
            result,
            observation: None,
        }
    }

    fn release_terminal_state(&mut self) {
        self.retry_token = None;
        self.pending_digest_permit = None;
        self.pending_digest_deadline = None;
        self.current_body = None;
        self.replay_snapshot = None;
        self.replay_hsts_upgraded = false;
        self.rejected_alias = None;
        self.recovered_421 = false;
    }

    fn step_inner(&mut self, event: ExecuteEvent<M>) -> ExecuteAction<M> {
        let phase = std::mem::replace(&mut self.phase, Phase::Finished);
        match (phase, event) {
            (Phase::Init { initial_error }, ExecuteEvent::Start) => {
                if let Some(error) = initial_error {
                    return Self::finish(Err(*error));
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
                    return Self::finish(Err(error));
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
            ),
            (Phase::DrainingStaleIfError(cached), ExecuteEvent::BodyDiscarded(_)) => {
                Self::finish(Ok(self.build_stale_if_error(*cached)))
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
                    return Self::finish(Err(error));
                }
                self.finish_prepare_digest_dispatch(retry, retry_request)
            }
            (Phase::WaitingDigestDispatch { hop }, ExecuteEvent::Dispatched(result)) => {
                let mut resp = match result {
                    Ok(resp) => resp,
                    Err(error) => return Self::finish(Err(error)),
                };
                self.maybe_cache_alt_svc(&self.current_uri, &mut resp);
                self.handle_post_execute(resp, hop)
            }
            (Phase::DrainingRedirect(state), ExecuteEvent::BodyDiscarded(_)) => {
                let DrainingRedirectState {
                    next_uri,
                    next_method,
                    next_body,
                    next_fragment,
                } = *state;
                self.redirect_auth.record_hop(&self.current_uri, &next_uri);
                self.force_addr =
                    self.core
                        .redirected_force_addr(&self.current_uri, &next_uri, self.force_addr);
                // A redirect selects a new target, even if the two origins
                // happen to resolve to the same address and generation.
                if let Some(peers) = self.retry_peers.as_deref_mut() {
                    *peers = RetryPeers::default();
                }
                self.current_uri = next_uri;
                self.current_method = next_method;
                self.current_body = next_body.map(RequestBody::Buffered);
                self.original_fragment = next_fragment;
                self.prepare_hop()
            }
            _ => Self::finish(Err(AioductError::Internal {
                message: "invalid execute state machine transition",
            })),
        }
    }

    #[inline]
    fn maybe_cache_alt_svc<RB>(&self, uri: &Uri, resp: &mut Response<RB>) {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        {
            // Strip internal markers unconditionally so they never leak on the
            // returned Response, and ignore Alt-Svc on proxied hops.
            let was_proxied = resp
                .extensions_mut()
                .remove::<crate::client::ProxiedResponse>()
                .is_some();
            let delay = crate::alt_svc::RequestTime::take_delay(resp);
            //= references/rfc/rfc7838.txt#section-6
            //# An Alt-Svc header field in a 421 (Misdirected Request) response MUST
            //# be ignored.
            if !was_proxied
                && self.cache_alt_svc_enabled
                && self.core.h3_mode.is_enabled()
                && resp.status() != StatusCode::MISDIRECTED_REQUEST
            {
                self.core.cache_alt_svc(uri, resp.headers(), delay);
            }
        }
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let _ = (uri, resp);
    }

    #[cold]
    #[inline(never)]
    fn build_stale_if_error(&self, cached: CachedResponse) -> PendingResponse<M> {
        let http_resp = cached.into_http_response_at::<M>(self.cache_now());
        let mut response = Response::from_boxed(http_resp, self.current_uri.clone());
        response.set_fragment(self.original_fragment.clone());
        let received_at = self.capture_retry_after_received_at(&mut response, false);
        let mut pending = PendingResponse::ready(response, ResponseSource::CacheStaleIfError);
        pending.received_at = received_at;
        pending
    }

    fn prepare_hop(&mut self) -> ExecuteAction<M> {
        let Some(remaining) = self.redirects_remaining else {
            return Self::finish(Err(AioductError::TooManyRedirects(
                self.core.redirect_policy.max_redirects(),
            )));
        };
        self.redirects_remaining = remaining.checked_sub(1);
        self.prepare_current_hop()
    }

    fn prepare_current_hop(&mut self) -> ExecuteAction<M> {
        let PreparedHop {
            mut request,
            hop,
            finalized_cache_state,
        } = if let Some(snapshot) = self.replay_snapshot.take() {
            let hsts_upgraded = std::mem::take(&mut self.replay_hsts_upgraded);
            match self.prepare_replay_hop(&snapshot, hsts_upgraded) {
                FreshHopOutcome::Ready(prepared) => {
                    self.replay_snapshot = Some(snapshot);
                    prepared
                }
                FreshHopOutcome::Finish(action) => return action,
            }
        } else {
            match self.prepare_fresh_hop() {
                FreshHopOutcome::Ready(prepared) => prepared,
                FreshHopOutcome::Finish(action) => return action,
            }
        };

        if self.core.message_signature.is_some() {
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
                    return ExecuteAction::SignRequest(Box::new(SignRequestAction {
                        signature,
                        deadline: self.pending_digest_deadline.or(self.initial_sign_deadline),
                    }));
                }
                Ok(None) => {}
                Err(error) => return Self::finish(Err(error)),
            }
        }

        self.finish_prepare_initial_dispatch(request, hop, finalized_cache_state)
    }

    #[cold]
    #[inline(never)]
    fn prepare_replay_hop(
        &mut self,
        snapshot: &FinalizedRequestSnapshot,
        hsts_upgraded: bool,
    ) -> FreshHopOutcome<M> {
        self.defaults_deferred = false;
        self.current_uri = snapshot.effective_uri().clone();
        self.current_headers = snapshot.headers().clone();
        let applied_cookie_header = self.core.refresh_replay_headers(
            &self.current_uri,
            self.site_for_cookies.as_deref(),
            self.redirect_auth,
            snapshot.applied_cookie_header(),
            &mut self.current_headers,
        );

        let req_body = PreparedBody::Buffered(snapshot.body_bytes());
        let needs_cache_headers = self.cache_storage_enabled();
        let mut request = snapshot.to_request(req_body);
        *request.headers_mut() = if self.redirects_remaining.is_none()
            && self.core.digest_auth.is_none()
            && !needs_cache_headers
        {
            std::mem::take(&mut self.current_headers)
        } else {
            self.current_headers.clone()
        };
        if let Some(applied_cookie_header) = applied_cookie_header {
            request
                .extensions_mut()
                .insert(AppliedCookieHeader(applied_cookie_header));
        }

        let (cache, finalized_cache_state) = if hsts_upgraded {
            // Re-evaluate the HTTP cache strictly under the upgraded HTTPS URI
            // so cleartext cached entries or validators can never satisfy or
            // revalidate an HTTPS retry. Strip any stale cleartext automatic
            // signature label before cache lookup so `cache.request_headers`
            // matches a fresh hop.
            if let Some(ref message_signature) = self.core.message_signature
                && let Err(error) = message_signature.remove_existing_label(request.headers_mut())
            {
                return FreshHopOutcome::Finish(Self::finish(Err(error)));
            }
            let (cache_entry, stale_if_error, applied_validators) = if needs_cache_headers {
                let (cache_state, stale_if_error, applied_validators) =
                    self.core.cache_lookup::<M>(
                        &self.current_method,
                        &self.current_uri,
                        request.headers_mut(),
                    );
                let cache_entry = match cache_state {
                    CacheLookupOutcome::Fresh(response) => {
                        let mut response = *response;
                        response.set_fragment(self.original_fragment.clone());
                        return FreshHopOutcome::Finish(Self::finish(Ok(PendingResponse::ready(
                            response,
                            ResponseSource::CacheHit,
                        ))));
                    }
                    CacheLookupOutcome::Stale(entry) => Some(entry),
                    CacheLookupOutcome::Miss => None,
                };
                (cache_entry, stale_if_error, applied_validators)
            } else {
                (None, None, crate::cache::AppliedCacheValidators::default())
            };
            let cache = needs_cache_headers.then(|| {
                Box::new(CacheHopState {
                    entry: cache_entry,
                    stale_if_error,
                    request_headers: request.headers().clone(),
                    request_at: self.cache_now(),
                })
            });
            let updated_cache_state = match cache.as_deref() {
                Some(cache) => FinalizedCacheState::new(
                    cache.entry.clone(),
                    cache.stale_if_error,
                    cache.request_headers.clone(),
                )
                .with_applied_validators(applied_validators),
                None => FinalizedCacheState::new(None, None, HeaderMap::new()),
            };
            (cache, Some(updated_cache_state))
        } else {
            let finalized_cache_state = snapshot.cache_state();
            let cache_entry = finalized_cache_state.cache_entry();
            let stale_if_error = finalized_cache_state.stale_if_error();
            let cache = (needs_cache_headers || cache_entry.is_some() || stale_if_error.is_some())
                .then(|| {
                    let request_headers = if needs_cache_headers {
                        let mut headers = finalized_cache_state.request_headers().clone();
                        headers.remove(COOKIE);
                        for cookie in self.current_headers.get_all(COOKIE) {
                            headers.append(COOKIE, cookie.clone());
                        }
                        headers
                    } else {
                        HeaderMap::new()
                    };
                    Box::new(CacheHopState {
                        entry: cache_entry,
                        stale_if_error,
                        request_headers,
                        request_at: self.cache_now(),
                    })
                });
            (cache, None)
        };
        let body_for_replay = snapshot.stale_replay_bytes();

        FreshHopOutcome::Ready(PreparedHop {
            request,
            hop: HopState {
                body_for_replay,
                body_replayability: snapshot.body_replayability(),
                cache,
            },
            finalized_cache_state,
        })
    }

    fn prepare_fresh_hop(&mut self) -> FreshHopOutcome<M> {
        if let Some(finalized_request) = self.finalized_request {
            finalized_request
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clear_replay_snapshot();
        }
        let applied_cookie_header = if self.core.netrc.is_some()
            || self.core.cookie_jar.is_some()
            || self.core.message_signature.is_some()
        {
            self.core.prepare_request_headers_tracking(
                &self.current_uri,
                self.site_for_cookies.as_deref(),
                self.redirect_auth,
                &mut self.current_headers,
            )
        } else {
            None
        };

        let (req_body, body_for_replay, body_replayability) = match self.current_body.take() {
            Some(RequestBody::Buffered(body)) => {
                let body_clone = body.clone();
                (
                    PreparedBody::Buffered(body),
                    Some(body_clone),
                    BodyReplayability::Replayable,
                )
            }
            Some(RequestBody::Streaming(stream)) => (
                PreparedBody::Streaming(stream),
                None,
                BodyReplayability::OneShot,
            ),
            None => (PreparedBody::Empty, None, BodyReplayability::Empty),
        };

        let mut request = Request::new(req_body);
        if self.current_method != Method::GET {
            *request.method_mut() = self.current_method.clone();
        }
        *request.uri_mut() = match self.current_uri.path_and_query() {
            Some(path_and_query) => Uri::from(path_and_query.clone()),
            None => Uri::from_static("/"),
        };
        if let Some(version) = self.version {
            *request.version_mut() = version;
        }
        if self.current_method == Method::CONNECT
            && let Some(protocol) = &self.extended_connect_protocol
        {
            request.extensions_mut().insert(protocol.clone());
        }

        let needs_cache_headers = self.cache_storage_enabled();
        let skip_framing_strip = if self.defaults_deferred {
            let defaults = self.core.default_headers_for(self.no_decompression);
            if !defaults.is_empty() {
                *request.headers_mut() = defaults.clone();
            }
            !self.core.default_headers_has_framing
        } else {
            *request.headers_mut() = if self.redirects_remaining.is_none()
                && self.core.digest_auth.is_none()
                && !needs_cache_headers
            {
                std::mem::take(&mut self.current_headers)
            } else {
                self.current_headers.clone()
            };
            false
        };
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

        if !skip_framing_strip {
            request.headers_mut().remove(TRANSFER_ENCODING);
            request.headers_mut().remove(CONTENT_LENGTH);
        }
        if self.automatic_content_digest && self.current_method != Method::CONNECT {
            let digest_body = match request.body() {
                PreparedBody::Empty => ContentDigestBody::None,
                PreparedBody::Buffered(bytes) => ContentDigestBody::Buffered(bytes.clone()),
                PreparedBody::Streaming(_) => ContentDigestBody::Unavailable,
            };
            if let Err(error) =
                self.core
                    .apply_automatic_content_digest(true, request.headers_mut(), &digest_body)
            {
                return FreshHopOutcome::Finish(Self::finish(Err(error)));
            }
        }

        let (cache_entry, stale_if_error, applied_validators) = if needs_cache_headers {
            let (cache_state, stale_if_error, applied_validators) = self.core.cache_lookup::<M>(
                &self.current_method,
                &self.current_uri,
                request.headers_mut(),
            );
            let cache_entry = match cache_state {
                CacheLookupOutcome::Fresh(response) => {
                    let mut response = *response;
                    response.set_fragment(self.original_fragment.clone());
                    return FreshHopOutcome::Finish(Self::finish(Ok(PendingResponse::ready(
                        response,
                        ResponseSource::CacheHit,
                    ))));
                }
                CacheLookupOutcome::Stale(entry) => Some(entry),
                CacheLookupOutcome::Miss => None,
            };
            (cache_entry, stale_if_error, applied_validators)
        } else {
            (None, None, crate::cache::AppliedCacheValidators::default())
        };
        let cache = needs_cache_headers.then(|| {
            Box::new(CacheHopState {
                entry: cache_entry,
                stale_if_error,
                request_headers: request.headers().clone(),
                request_at: self.cache_now(),
            })
        });
        let finalized_cache_state =
            (self.needs_replay_snapshot && body_replayability.can_reproduce()).then(|| {
                let (entry, stale, headers) = match cache.as_deref() {
                    Some(cache) => (
                        cache.entry.clone(),
                        cache.stale_if_error,
                        cache.request_headers.clone(),
                    ),
                    None => (None, None, HeaderMap::new()),
                };
                FinalizedCacheState::new(entry, stale, headers)
                    .with_applied_validators(applied_validators)
            });

        FreshHopOutcome::Ready(PreparedHop {
            request,
            hop: HopState {
                body_for_replay,
                body_replayability,
                cache,
            },
            finalized_cache_state,
        })
    }

    fn finish_prepare_initial_dispatch(
        &mut self,
        mut request: Request<PreparedBody<M>>,
        mut hop: HopState,
        finalized_cache_state: Option<FinalizedCacheState>,
    ) -> ExecuteAction<M> {
        if let Some(deadline) = self.pending_digest_deadline.take()
            && let Err(error) = deadline.check()
        {
            return Self::finish(Err(error));
        }
        if let Some(alias) = &self.rejected_alias {
            request.extensions_mut().insert(alias.clone());
        }
        if self.recovered_421 {
            request.extensions_mut().insert(super::replay::Recovery421);
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if self.forbid_zero_rtt {
            request
                .extensions_mut()
                .insert(super::replay::ForbidZeroRtt);
        }
        let replay_bytes_for_stale = if self.core.redirect_policy.is_none() {
            hop.body_for_replay.take()
        } else {
            hop.body_for_replay.clone()
        };
        let finalized_snapshot = if let Some(mut snapshot) = self.replay_snapshot.take() {
            // Only a replay of this exact hop inherits its Digest challenge.
            snapshot.update_replay_state(&request, finalized_cache_state);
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
                .map(|snapshot| snapshot.with_redirect_auth(self.redirect_auth))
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
        // The prepared request has only the path. Recheck the effective
        // scheme after HSTS and every redirect, before choosing a pool key.
        let hint = match self.protocol_hint {
            ProtocolHint::AdaptiveH2c if self.current_uri.scheme() != Some(&Scheme::HTTP) => {
                ProtocolHint::Auto
            }
            hint => hint,
        };
        let selected_protocol_hint =
            select_protocol(self.core.auto_tune.as_ref(), self.version, hint, &request);
        #[cfg(unix)]
        if let Err(error) = self.core.validate_h2c_transport(selected_protocol_hint) {
            return Self::finish(Err(error));
        }

        if let Some(permit) = self.pending_digest_permit.take() {
            permit.commit();
        }
        if let Some(cache) = hop.cache.as_deref_mut() {
            cache.request_at = self.cache_now();
        }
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

    fn handle_initial_dispatch(
        &mut self,
        result: Result<Response<ResponseBody<M>>, AioductError>,
        mut hop: HopState,
        finalized_snapshot: Option<FinalizedRequestSnapshot>,
        selected_protocol_hint: ProtocolHint,
    ) -> ExecuteAction<M> {
        let resp = match result {
            Ok(mut resp) => {
                // A redirect, retry, or cached representation may consume this response.
                self.maybe_cache_alt_svc(&self.current_uri, &mut resp);
                //= references/rfc/rfc5861.txt#section-4
                //# The stale-if-error Cache-Control extension indicates that when an
                //# error is encountered, a cached stale response MAY be used to satisfy
                //# the request, regardless of other freshness information.
                if let Some(ref mut cache) = hop.cache
                    && crate::cache::is_stale_if_error_status(resp.status())
                    && let Some(sie_duration) = cache.stale_if_error
                    && let Some(cached) = cache.entry.take_if(|cached| {
                        cached.within_stale_window_at(sie_duration, self.cache_now())
                    })
                {
                    self.phase = Phase::DrainingStaleIfError(Box::new(cached));
                    return ExecuteAction::DiscardBody(Box::new(DiscardBodyAction {
                        response: resp,
                        disposition: ResponseDisposition::StaleIfError,
                        deadline: None,
                    }));
                }
                resp
            }
            Err(error) => {
                // A waiter can report the overall deadline before the outer timer polls.
                if self.timeouts.request_timed_out(&error) {
                    return ExecuteAction::Finish {
                        result: Err(error),
                        observation: Some(FinishObservation::AttemptFailed),
                    };
                }
                if let Some(cache) = hop.cache
                    && let Some(sie_duration) = cache.stale_if_error
                    && allows_stale_on_error(&error)
                    && let Some(cached) = cache.entry
                    && cached.within_stale_window_at(sie_duration, self.cache_now())
                {
                    return ExecuteAction::Finish {
                        result: Ok(self.build_stale_if_error(cached)),
                        observation: Some(FinishObservation::RecoveredAfterError(Box::new(error))),
                    };
                }
                return ExecuteAction::Finish {
                    result: Err(error),
                    observation: Some(FinishObservation::AttemptFailed),
                };
            }
        };

        if self.core.digest_auth.is_some() {
            return self.maybe_start_digest_retry(
                resp,
                hop,
                finalized_snapshot,
                selected_protocol_hint,
            );
        }

        self.handle_post_execute(resp, hop)
    }

    #[cold]
    #[inline(never)]
    fn maybe_start_digest_retry(
        &mut self,
        resp: Response<ResponseBody<M>>,
        hop: HopState,
        finalized_snapshot: Option<FinalizedRequestSnapshot>,
        selected_protocol_hint: ProtocolHint,
    ) -> ExecuteAction<M> {
        if self.redirect_auth.crossed_origin() {
            return self.handle_post_execute(resp, hop);
        }
        let Some(ref digest) = self.core.digest_auth else {
            return self.handle_post_execute(resp, hop);
        };
        if !digest.needs_retry(resp.status(), resp.headers()) {
            return self.handle_post_execute(resp, hop);
        }
        let Some(snapshot) = finalized_snapshot else {
            return self.handle_post_execute(resp, hop);
        };

        let Some(challenge) = digest.prepare(resp.headers()) else {
            return self.handle_post_execute(resp, hop);
        };
        if !digest.can_authorize_prepared(snapshot.method(), snapshot.effective_uri(), &challenge) {
            return self.handle_post_execute(resp, hop);
        }
        let permit = if let Some(finalized_request) = self.finalized_request {
            let Some(permit) = RetryEligibilityPermit::try_new(finalized_request) else {
                return self.handle_post_execute(resp, hop);
            };
            Some(permit)
        } else {
            None
        };

        let deadline = self.timeouts.request_deadline();
        if let Err(error) = deadline.check() {
            return Self::finish(Err(error));
        }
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
        ExecuteAction::DiscardBody(Box::new(DiscardBodyAction {
            response: resp,
            disposition: ResponseDisposition::AuthenticationReplay,
            deadline: Some(deadline),
        }))
    }

    #[cold]
    #[inline(never)]
    fn upgrade_digest_retry_for_hsts(
        &mut self,
        mut retry: DigestRetryState<'a>,
        old_uri: Uri,
        upgraded_uri: Uri,
    ) -> ExecuteAction<M> {
        let next_force_addr =
            self.core
                .redirected_force_addr(&old_uri, &upgraded_uri, retry.snapshot.force_addr);
        self.force_addr = next_force_addr;
        if let Some(peers) = self.retry_peers.as_deref_mut() {
            *peers = RetryPeers::default();
        }
        retry
            .snapshot
            .prepare_hsts_upgrade(upgraded_uri, next_force_addr);
        self.replay_snapshot = Some(Box::new(retry.snapshot));
        self.replay_hsts_upgraded = true;
        self.pending_digest_permit = retry.permit;
        self.pending_digest_deadline = Some(retry.deadline);
        self.prepare_current_hop()
    }

    #[cold]
    #[inline(never)]
    fn handle_digest_drained(
        &mut self,
        result: Result<u64, AioductError>,
        mut retry: DigestRetryState<'a>,
        challenge: PreparedDigestChallenge,
    ) -> ExecuteAction<M> {
        if let Err(error) = result {
            return Self::finish(Err(error));
        }
        if let Err(error) = retry.deadline.check() {
            return Self::finish(Err(error));
        }
        if self.core.hsts.is_some() {
            let old_uri = retry.snapshot.effective_uri().clone();
            let upgraded_uri = self.core.maybe_upgrade_hsts(old_uri.clone());
            if upgraded_uri != old_uri {
                // Discard the cleartext 401 Digest challenge rather than
                // carrying it across an HTTP-to-HTTPS transport boundary
                // (RFC 6797 §8.3, RFC 9110 §11.6.1).
                return self.upgrade_digest_retry_for_hsts(retry, old_uri, upgraded_uri);
            }
        }
        let Some(ref digest) = self.core.digest_auth else {
            return Self::finish(Err(AioductError::Internal {
                message: "digest auth configuration unexpectedly missing",
            }));
        };
        let auth_value = match digest.authorize_prepared_with_entropy(
            retry.snapshot.method(),
            retry.snapshot.effective_uri(),
            &challenge,
            self.core.fill_random,
        ) {
            Ok(Some(value)) => value,
            Ok(None) => {
                return Self::finish(Err(AioductError::Internal {
                    message: "digest authorization failed after replay quiescence",
                }));
            }
            Err(error) => return Self::finish(Err(error)),
        };

        self.current_headers
            .insert(AUTHORIZATION, auth_value.clone());
        retry.snapshot = retry
            .snapshot
            .with_digest_authorization(auth_value, challenge);
        let retry_body = PreparedBody::Buffered(retry.snapshot.body_bytes());
        let mut retry_request = retry.snapshot.to_request(retry_body);

        if self.core.message_signature.is_some() {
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
                    return ExecuteAction::SignRequest(Box::new(SignRequestAction {
                        signature,
                        deadline: Some(deadline),
                    }));
                }
                Ok(None) => {}
                Err(error) => return Self::finish(Err(error)),
            }
        }

        self.finish_prepare_digest_dispatch(retry, retry_request)
    }

    #[cold]
    #[inline(never)]
    fn finish_prepare_digest_dispatch(
        &mut self,
        retry: DigestRetryState<'a>,
        retry_request: Request<PreparedBody<M>>,
    ) -> ExecuteAction<M> {
        let DigestRetryState {
            mut hop,
            snapshot,
            permit,
            deadline,
            selected_protocol_hint,
        } = retry;

        if let Err(error) = deadline.check() {
            return Self::finish(Err(error));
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
        if let Some(cache) = hop.cache.as_deref_mut() {
            cache.request_at = self.cache_now();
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

    #[inline]
    fn capture_retry_after_received_at<RB>(
        &self,
        resp: &mut Response<RB>,
        has_cached_retry_after: bool,
    ) -> Option<MonoTime> {
        let pre_captured = resp
            .extensions_mut()
            .remove::<RetryAfterReceivedAt>()
            .map(|stamp| stamp.0);
        if self.finalized_request.is_some()
            && (resp.headers().contains_key(RETRY_AFTER)
                || (resp.status() == StatusCode::NOT_MODIFIED && has_cached_retry_after))
        {
            Some(pre_captured.unwrap_or_else(|| self.timeouts.now()))
        } else {
            None
        }
    }

    fn handle_post_execute(
        &mut self,
        mut resp: Response<ResponseBody<M>>,
        mut hop: HopState,
    ) -> ExecuteAction<M> {
        let stamped_receipt = resp.extensions_mut().remove::<CacheReceipt>();
        if let (Some(receipt), Some(cache)) = (stamped_receipt, hop.cache.as_deref_mut()) {
            cache.request_at = receipt.request_at;
        }
        let has_cached_retry_after = resp.status() == StatusCode::NOT_MODIFIED
            && hop
                .cache
                .as_ref()
                .and_then(|cache_hop| cache_hop.entry.as_ref())
                .is_some_and(|cached| cached.headers.contains_key(RETRY_AFTER));
        let received_at = self.capture_retry_after_received_at(&mut resp, has_cached_retry_after);
        let cache_storage_enabled = self.cache_storage_enabled();
        if cache_storage_enabled
            && let Some(value) = self.current_headers.get(AUTHORIZATION).cloned()
        {
            let request_at = stamped_receipt.map_or_else(|| self.cache_now(), |r| r.request_at);
            hop.cache
                .get_or_insert_with(|| {
                    Box::new(CacheHopState {
                        entry: None,
                        stale_if_error: None,
                        request_headers: HeaderMap::new(),
                        request_at,
                    })
                })
                .request_headers
                .insert(AUTHORIZATION, value);
        }

        if self.defaults_deferred
            && resp.status().is_redirection()
            && resp.status() != StatusCode::NOT_MODIFIED
            && !self.core.redirect_policy.is_none()
        {
            self.materialize_deferred_defaults();
        }

        let redirect_body = match (hop.body_for_replay, hop.body_replayability) {
            (Some(body), _) => RedirectReplayBody::Buffered(body),
            (None, BodyReplayability::Empty) => RedirectReplayBody::Empty,
            (None, BodyReplayability::OneShot | BodyReplayability::Replayable) => {
                RedirectReplayBody::OneShot
            }
        };

        let action = match self.core.post_execute(
            &resp,
            &self.current_method,
            &self.current_uri,
            &mut self.current_headers,
            redirect_body,
            self.original_fragment.as_deref(),
        ) {
            Ok(action) => action,
            Err(error) => return Self::finish(Err(error)),
        };

        match action {
            PostExecuteAction::Done => {
                if resp.status() == StatusCode::NOT_MODIFIED
                    && let Some(cache_hop) = hop.cache.as_mut()
                    && let Some(cached) = cache_hop.entry.take()
                {
                    let cached = if let Some(cache) = &self.core.cache {
                        let receipt = stamped_receipt.unwrap_or_else(|| CacheReceipt {
                            request_at: cache_hop.request_at,
                            received_at: cache.now(),
                            received_wall: self.core.wall_now_unix(),
                        });
                        cache.revalidate_at(
                            &self.current_method,
                            &self.current_uri,
                            cached,
                            resp.headers(),
                            &cache_hop.request_headers,
                            receipt,
                        )
                    } else {
                        cached
                    };
                    let http_resp = cached.into_http_response_at::<M>(self.cache_now());
                    let mut final_resp = Response::from_boxed(http_resp, self.current_uri.clone());
                    final_resp.set_fragment(self.original_fragment.take());
                    let mut pending =
                        PendingResponse::ready(final_resp, ResponseSource::CacheRevalidated);
                    pending.received_at =
                        received_at.filter(|_| pending.headers().contains_key(RETRY_AFTER));
                    return ExecuteAction::Finish {
                        result: Ok(pending),
                        observation: Some(FinishObservation::CacheRevalidated {
                            superseded: Box::new(resp),
                        }),
                    };
                }
                let mut final_resp = resp;
                final_resp.set_fragment(self.original_fragment.take());
                let awaiting_handoff = final_resp.status() == StatusCode::SWITCHING_PROTOCOLS
                    || (self.current_method == Method::CONNECT && final_resp.status().is_success());
                let needs_decompress = !awaiting_handoff
                    && !self.no_decompression
                    && !self.core.accept_encoding.is_empty()
                    && self.current_method != Method::HEAD
                    && final_resp.headers().contains_key(CONTENT_ENCODING);
                let processing = (!awaiting_handoff
                    && (needs_decompress
                        || self.read_timeout.is_some()
                        || self.core.bandwidth_limiter.is_some()
                        || cache_storage_enabled))
                    .then(|| {
                        let (request_headers, cache_receipt) = if cache_storage_enabled {
                            let (request_headers, request_at) = hop.cache.map_or_else(
                                || (HeaderMap::new(), self.cache_now()),
                                |cache| (cache.request_headers, cache.request_at),
                            );
                            let receipt = stamped_receipt.unwrap_or_else(|| CacheReceipt {
                                request_at,
                                received_at: self.cache_now(),
                                received_wall: self.core.wall_now_unix(),
                            });
                            (request_headers, Some(receipt))
                        } else {
                            (HeaderMap::new(), None)
                        };
                        Box::new(ResponseProcessing {
                            method: std::mem::replace(&mut self.current_method, Method::GET),
                            uri: std::mem::take(&mut self.current_uri),
                            request_headers,
                            cache_receipt,
                            read_timeout: self.read_timeout,
                            no_decompression: self.no_decompression,
                            bypass_cache: self.bypass_cache,
                        })
                    });
                let transport_received_at =
                    received_at.filter(|_| final_resp.headers().contains_key(RETRY_AFTER));
                Self::finish(Ok(PendingResponse {
                    response: final_resp,
                    source: ResponseSource::Transport,
                    processing_deadline: None,
                    received_at: transport_received_at,
                    awaiting_handoff,
                    processing,
                }))
            }
            PostExecuteAction::Redirect {
                uri,
                method,
                body,
                fragment,
            } => {
                // Hop 0 already completed on the wire; do not carry its submitted
                // 421 recovery retry token into subsequent redirect hops.
                self.retry_token = None;
                self.phase = Phase::DrainingRedirect(Box::new(DrainingRedirectState {
                    next_uri: uri,
                    next_method: method,
                    next_body: body,
                    next_fragment: fragment,
                }));
                ExecuteAction::DiscardBody(Box::new(DiscardBodyAction {
                    response: resp,
                    disposition: ResponseDisposition::Redirect,
                    deadline: None,
                }))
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

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::collections::HashSet;
    use std::io;
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use http::header::{
        AUTHORIZATION, CACHE_CONTROL, COOKIE, ETAG, HeaderMap, HeaderName, HeaderValue, LOCATION,
        PROXY_AUTHORIZATION, SET_COOKIE, WWW_AUTHENTICATE,
    };
    use http::{Method, StatusCode, Uri, Version};

    use super::{ExecuteAction, ExecuteEvent, ExecuteInput, ExecuteMachine};
    use crate::address_family::AddressFamily;
    use crate::body::{RequestBody, StreamingBody};
    use crate::cache::HttpCache;
    use crate::client::replay::{
        FinalizedCacheState, FinalizedRequestSnapshot, ReplayReason, RequestReplayPolicy,
        StaleReplayBudget,
    };
    use crate::client::{
        AttemptTimeouts, BodyReplayability, FinalizedRequestState, HttpEngineCore,
    };
    use crate::cookie::CookieJar;
    use crate::core::time::MonoTime;
    use crate::decompress::AcceptEncoding;
    use crate::digest_auth::DigestAuth;
    use crate::error::AioductError;
    use crate::h2c_probe::H2cProbeCache;
    use crate::hsts::HstsStore;
    use crate::mode::{ExecutionMode, LocalMode, SendMode};
    use crate::pool::{ConnectionPool, ProtocolHint, RejectedAlias};
    use crate::redirect::RedirectPolicy;
    use crate::response::{Response, ResponseBody};
    use crate::retry::{RetryBudget, is_idempotent};
    use crate::runtime::time::MonoClock;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FuzzBodySpec {
        Empty,
        Buffered,
        StreamingOneShot,
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzCacheSeed {
        None,
        Fresh,
        StaleWithEtagAndStaleIfError,
    }

    #[derive(Clone, Debug)]
    pub enum FuzzHopResponse {
        Ok {
            status: u16,
            location: Option<String>,
            www_authenticate: Option<String>,
            cache_control: Option<String>,
            set_cookie: Option<String>,
        },
        TransportTimeout,
        TransportIoReset,
    }

    #[derive(Clone, Debug)]
    pub struct FuzzExecuteConfig {
        pub https_only: bool,
        pub referer: bool,
        pub automatic_content_digest: bool,
        pub redirect_limit: Option<usize>,
        pub cache_seed: FuzzCacheSeed,
        pub enable_cookies: bool,
        pub enable_hsts: bool,
        pub enable_digest: bool,
        pub bypass_cache: bool,
        pub local_mode: bool,
        pub include_auth_and_secret_headers: bool,
        pub original_fragment: Option<String>,
        pub discard_fails: bool,
    }

    const FUZZ_WALL_SECS: i64 = 1_700_000_000;
    const FUZZ_ENTROPY_SEED: u64 = 0xE8EC_F022_0000_0001;

    thread_local! {
        static FUZZ_RNG: std::cell::Cell<crate::core::entropy::SplitMix64> =
            const { std::cell::Cell::new(crate::core::entropy::SplitMix64::new(FUZZ_ENTROPY_SEED)) };
    }

    fn fuzz_deterministic_random(dest: &mut [u8]) -> Result<(), AioductError> {
        FUZZ_RNG.with(|cell| {
            let mut rng = cell.get();
            rng.fill_bytes(dest);
            cell.set(rng);
        });
        Ok(())
    }

    fn build_core(cfg: &FuzzExecuteConfig, seed_uri: &Uri) -> HttpEngineCore<()> {
        let mut sensitive_headers = HashSet::new();
        sensitive_headers.insert(HeaderName::from_static("x-custom-secret"));

        FUZZ_RNG.with(|cell| cell.set(crate::core::entropy::SplitMix64::new(FUZZ_ENTROPY_SEED)));
        let fuzz_wall = crate::core::time::UnixTime::from_secs(FUZZ_WALL_SECS);
        let fuzz_clock = MonoClock::from_mono_fn(|| MonoTime::ZERO);
        let fuzz_receipt = crate::cache::CacheReceipt {
            request_at: MonoTime::ZERO,
            received_at: MonoTime::ZERO,
            received_wall: fuzz_wall,
        };
        let cache = match cfg.cache_seed {
            FuzzCacheSeed::None => None,
            FuzzCacheSeed::Fresh => {
                let c = HttpCache::with_clock(crate::cache::CacheConfig::default(), fuzz_clock)
                    .into_attached();
                let mut hdrs = HeaderMap::new();
                hdrs.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
                c.store_at(
                    &Method::GET,
                    seed_uri,
                    StatusCode::OK,
                    &hdrs,
                    &Bytes::from_static(b"fresh-cached"),
                    &HeaderMap::new(),
                    fuzz_receipt,
                );
                Some(c)
            }
            FuzzCacheSeed::StaleWithEtagAndStaleIfError => {
                let c = HttpCache::with_clock(crate::cache::CacheConfig::default(), fuzz_clock)
                    .into_attached();
                let mut hdrs = HeaderMap::new();
                hdrs.insert(
                    CACHE_CONTROL,
                    HeaderValue::from_static("max-age=0, stale-if-error=60"),
                );
                hdrs.insert(ETAG, HeaderValue::from_static("\"v1\""));
                c.store_at(
                    &Method::GET,
                    seed_uri,
                    StatusCode::OK,
                    &hdrs,
                    &Bytes::from_static(b"stale-cached"),
                    &HeaderMap::new(),
                    fuzz_receipt,
                );
                Some(c)
            }
        };

        let cookie_jar = cfg.enable_cookies.then(|| {
            let jar = CookieJar::new();
            let mut cookie_headers = HeaderMap::new();
            cookie_headers.insert(
                SET_COOKIE,
                HeaderValue::from_static("sid=jar-secret; Path=/"),
            );
            jar.store_from_response_at(
                seed_uri.host().unwrap_or("example.com"),
                seed_uri.path(),
                &cookie_headers,
                fuzz_wall,
            );
            jar
        });

        let hsts = cfg.enable_hsts.then(|| {
            let store =
                HstsStore::<crate::clock::SystemClock>::with_clock(fuzz_clock).into_attached();
            let mut hsts_headers = HeaderMap::new();
            hsts_headers.insert(
                http::header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600; includeSubDomains"),
            );
            store.store_from_response("example.com", &hsts_headers);
            store
        });

        let redirect_policy = match cfg.redirect_limit {
            None => RedirectPolicy::none(),
            Some(limit) => RedirectPolicy::limited(limit.min(5)),
        };

        let lazy_clock = crate::clock::LazyMonoClock::fixed(fuzz_clock);
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let alt_svc_cache = crate::alt_svc::AltSvcCache::new_with_clock(lazy_clock.clone());
        HttpEngineCore {
            clock: lazy_clock.clone(),
            pool: ConnectionPool::from_lazy_clock(lazy_clock.clone()),
            wall_now: || {
                std::time::SystemTime::UNIX_EPOCH
                    + std::time::Duration::from_secs(FUZZ_WALL_SECS as u64)
            },
            fill_random: fuzz_deterministic_random,
            base_url: None,
            address_family: AddressFamily::default(),
            redirect_policy,
            timeout: None,
            connect_timeout: None,
            read_timeout: None,
            write_timeout: None,
            tcp_keepalive: None,
            tcp_keepalive_interval: None,
            tcp_keepalive_retries: None,
            local_address: None,
            #[cfg(target_os = "linux")]
            interface: None,
            #[cfg(unix)]
            unix_socket: None,
            https_only: cfg.https_only,
            https_service_binding: true,
            referer: cfg.referer,
            no_connection_reuse: false,
            tcp_fast_open: false,
            accept_encoding: AcceptEncoding::default(),
            accept_encoding_header: None,
            default_headers: HeaderMap::new(),
            default_headers_with_accept_encoding: None,
            default_headers_has_framing: false,
            retry: None,
            cookie_jar,
            proxy: None,
            proxy_chain: None,
            client_side_load_balancing: false,
            resolver: None,
            auto_tune: None,
            http2: None,
            netrc: None,
            rate_limiter: None,
            bandwidth_limiter: None,
            digest_auth: cfg
                .enable_digest
                .then(|| DigestAuth::new("alice".to_string(), "digest-secret".to_string())),
            message_signature: None,
            automatic_content_digest: cfg.automatic_content_digest,
            cache,
            hsts,
            adaptive_h2c: false,
            h2c_probe_cache: H2cProbeCache::new_with_clock(lazy_clock),
            connection_coalescing: false,
            sensitive_headers,
            #[cfg(feature = "rustls")]
            tls: None,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_mode: crate::http3::Http3Mode::Disabled,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            alt_svc_cache,
        }
    }

    pub fn run_execute_machine_sequence(
        method: Method,
        initial_uri: Uri,
        body_spec: FuzzBodySpec,
        cfg: &FuzzExecuteConfig,
        hops: &[FuzzHopResponse],
    ) {
        if cfg.local_mode {
            run_execute_machine_sequence_for::<LocalMode>(
                method,
                initial_uri,
                body_spec,
                cfg,
                hops,
            );
        } else {
            run_execute_machine_sequence_for::<SendMode>(method, initial_uri, body_spec, cfg, hops);
        }
    }

    fn run_execute_machine_sequence_for<M: ExecutionMode>(
        method: Method,
        initial_uri: Uri,
        body_spec: FuzzBodySpec,
        cfg: &FuzzExecuteConfig,
        hops: &[FuzzHopResponse],
    ) {
        let core = build_core(cfg, &initial_uri);

        let mut headers = HeaderMap::new();
        if cfg.include_auth_and_secret_headers {
            headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer top-secret"));
            headers.insert(COOKIE, HeaderValue::from_static("req=secret"));
            headers.insert(
                PROXY_AUTHORIZATION,
                HeaderValue::from_static("Basic proxy-secret"),
            );
            headers.insert("x-custom-secret", HeaderValue::from_static("custom-secret"));
        }

        let body = match body_spec {
            FuzzBodySpec::Empty => None,
            FuzzBodySpec::Buffered => Some(RequestBody::Buffered(Bytes::from_static(b"payload"))),
            FuzzBodySpec::StreamingOneShot => Some(RequestBody::Streaming(
                StreamingBody::<M>::from_box_body(M::empty_body()),
            )),
        };
        let body_replayability = match body_spec {
            FuzzBodySpec::Empty => BodyReplayability::Empty,
            FuzzBodySpec::Buffered => BodyReplayability::Replayable,
            FuzzBodySpec::StreamingOneShot => BodyReplayability::OneShot,
        };
        let finalized_state = Mutex::new(FinalizedRequestState::new(
            method.clone(),
            body_replayability,
            2,
            Some(RetryBudget::new(4, 1)),
        ));

        let input = ExecuteInput::<M> {
            method: method.clone(),
            original_uri: initial_uri.clone(),
            headers,
            body,
            version: None,
            timeouts: AttemptTimeouts::with_clock(core.clock.resolve(), None, None),
            read_timeout: None,
            no_decompression: false,
            bypass_cache: cfg.bypass_cache,
            force_addr: None,
            protocol_hint: ProtocolHint::Auto,
            extended_connect_protocol: None,
            automatic_content_digest: cfg.automatic_content_digest,
            original_fragment: cfg.original_fragment.clone(),
            finalized_request: Some(&finalized_state),
            retry_peers: None,
        };

        let mut machine = ExecuteMachine::<_, M>::new(&core, input);
        let mut event = ExecuteEvent::Start;
        let mut hop_idx = 0usize;
        let mut dispatches = 0usize;
        let mut finished = false;
        let max_allowed_dispatches = cfg.redirect_limit.unwrap_or(0).min(5) + 4;

        for _ in 0..32 {
            match machine.step(event) {
                ExecuteAction::SignRequest(_) => {
                    event = ExecuteEvent::Signed(Err(AioductError::Unsupported(
                        "no fuzz signer".into(),
                    )));
                }
                ExecuteAction::Dispatch(prepared) => {
                    dispatches += 1;
                    assert!(
                        dispatches <= max_allowed_dispatches,
                        "ExecuteMachine exceeded bounded dispatch count ({dispatches} > {max_allowed_dispatches})"
                    );
                    if cfg.https_only {
                        assert_ne!(
                            machine.current_uri.scheme_str(),
                            Some("http"),
                            "https_only machine dispatched cleartext HTTP URI: {}",
                            machine.current_uri
                        );
                    }
                    if dispatches > 1 && machine.redirect_auth.crossed_origin() {
                        assert!(
                            !prepared.request.headers().contains_key(AUTHORIZATION),
                            "cross-origin redirect leaked Authorization"
                        );
                        assert!(
                            !prepared.request.headers().contains_key(PROXY_AUTHORIZATION),
                            "cross-origin redirect leaked Proxy-Authorization"
                        );
                        assert!(
                            !prepared.request.headers().contains_key("x-custom-secret"),
                            "cross-origin redirect leaked custom sensitive header"
                        );
                    }
                    if dispatches == 1 && body_spec == FuzzBodySpec::StreamingOneShot {
                        assert_eq!(
                            prepared.body_replayability,
                            BodyReplayability::OneShot,
                            "initial StreamingOneShot dispatch must retain OneShot replayability"
                        );
                    }
                    if prepared.body_replayability == BodyReplayability::OneShot {
                        assert!(
                            prepared.replay_bytes_for_stale.is_none(),
                            "OneShot dispatch must never carry stale replay bytes"
                        );
                        assert!(
                            !finalized_state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .has_replay_snapshot(),
                            "OneShot streaming body must never record a replay snapshot"
                        );
                    }

                    let hop = hops.get(hop_idx);
                    hop_idx = hop_idx.saturating_add(1);
                    event = match hop {
                        Some(FuzzHopResponse::Ok {
                            status,
                            location,
                            www_authenticate,
                            cache_control,
                            set_cookie,
                        }) => {
                            let status_code =
                                StatusCode::from_u16(*status).unwrap_or(StatusCode::OK);
                            let mut builder = http::Response::builder().status(status_code);
                            if let Some(loc) = location
                                && let Ok(v) = HeaderValue::from_str(loc)
                            {
                                builder = builder.header(LOCATION, v);
                            }
                            if let Some(wa) = www_authenticate
                                && let Ok(v) = HeaderValue::from_str(wa)
                            {
                                builder = builder.header(WWW_AUTHENTICATE, v);
                            }
                            if let Some(cc) = cache_control
                                && let Ok(v) = HeaderValue::from_str(cc)
                            {
                                builder = builder.header(CACHE_CONTROL, v);
                            }
                            if let Some(sc) = set_cookie
                                && let Ok(v) = HeaderValue::from_str(sc)
                            {
                                builder = builder.header(SET_COOKIE, v);
                            }
                            let resp_uri = prepared.request.uri().clone();
                            match builder.body(ResponseBody::<M>::from_boxed(M::empty_body())) {
                                Ok(raw) => {
                                    ExecuteEvent::Dispatched(Ok(Response::new(raw, resp_uri)))
                                }
                                Err(_) => ExecuteEvent::Dispatched(Err(AioductError::Timeout)),
                            }
                        }
                        Some(FuzzHopResponse::TransportTimeout) => {
                            ExecuteEvent::Dispatched(Err(AioductError::Timeout))
                        }
                        Some(FuzzHopResponse::TransportIoReset) => ExecuteEvent::Dispatched(Err(
                            AioductError::Io(crate::error::IoError::new(
                                io::ErrorKind::ConnectionReset,
                                "fuzz reset",
                            )),
                        )),
                        None => {
                            let resp_uri = prepared.request.uri().clone();
                            match http::Response::builder()
                                .status(StatusCode::OK)
                                .body(ResponseBody::<M>::from_boxed(M::empty_body()))
                            {
                                Ok(raw) => {
                                    ExecuteEvent::Dispatched(Ok(Response::new(raw, resp_uri)))
                                }
                                Err(_) => ExecuteEvent::Dispatched(Err(AioductError::Timeout)),
                            }
                        }
                    };
                }
                ExecuteAction::DiscardBody(_) => {
                    event = if cfg.discard_fails {
                        ExecuteEvent::BodyDiscarded(Err(AioductError::Timeout))
                    } else {
                        ExecuteEvent::BodyDiscarded(Ok(0))
                    };
                }
                ExecuteAction::Finish { .. } => {
                    finished = true;
                    break;
                }
            }
        }

        assert!(
            finished,
            "ExecuteMachine failed to terminate within 32 steps"
        );
    }

    pub fn check_replay_policy_and_budget_invariants(
        method: Method,
        body_spec: FuzzBodySpec,
        max_retries: u32,
        budget_tokens: u32,
        submit_coalesced_token: bool,
        version_is_h2: bool,
    ) {
        let body = match body_spec {
            FuzzBodySpec::Empty => BodyReplayability::Empty,
            FuzzBodySpec::Buffered => BodyReplayability::Replayable,
            FuzzBodySpec::StreamingOneShot => BodyReplayability::OneShot,
        };
        let policy = RequestReplayPolicy::new(&method, body);
        assert!(
            policy.permits(ReplayReason::ExactRequestRecovered),
            "ExactRequestRecovered must always be permitted"
        );
        if body == BodyReplayability::OneShot {
            assert!(!policy.permits(ReplayReason::Configured {
                method_authorized: true,
            }));
            assert!(!policy.permits(ReplayReason::AmbiguousTransportFailure));
            assert!(!policy.permits(ReplayReason::ProvenUnprocessed));
        } else {
            assert!(policy.permits(ReplayReason::ProvenUnprocessed));
            assert_eq!(
                policy.permits(ReplayReason::AmbiguousTransportFailure),
                is_idempotent(&method)
            );
            assert!(policy.permits(ReplayReason::Configured {
                method_authorized: true,
            }));
            assert!(!policy.permits(ReplayReason::Configured {
                method_authorized: false,
            }));
        }

        // Single-use StaleReplayBudget invariants.
        let mut stale = StaleReplayBudget::default();
        let first = stale.claim(policy, ReplayReason::ProvenUnprocessed);
        assert_eq!(first, body != BodyReplayability::OneShot);
        if first {
            assert!(
                !stale.claim(policy, ReplayReason::AmbiguousTransportFailure),
                "StaleReplayBudget::claim must succeed at most once"
            );
        }

        let mut returned_budget = StaleReplayBudget::default();
        let ver = if version_is_h2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        assert!(returned_budget.claim_returned(policy, ver));
        if version_is_h2 {
            assert!(
                !returned_budget.claim_returned(policy, Version::HTTP_2),
                "H2 claim_returned must succeed at most once"
            );
        }

        // HTTP/3 matches HTTP/2: one returned-request readmission even after a prior
        // replay reason was claimed, and a second multiplex claim is rejected.
        let mut h3_returned_budget = StaleReplayBudget::default();
        assert!(h3_returned_budget.claim(policy, ReplayReason::ExactRequestRecovered));
        assert!(h3_returned_budget.claim_returned(policy, Version::HTTP_3));
        assert!(
            !h3_returned_budget.claim_returned(policy, Version::HTTP_3),
            "H3 claim_returned must succeed at most once"
        );

        // FinalizedRequestState snapshot + 421 take_replay & token refund invariant.
        let cap = budget_tokens.clamp(1, 8);
        let budget = RetryBudget::new(cap, 0);
        let mut state = FinalizedRequestState::new(
            method.clone(),
            body,
            max_retries.min(4),
            Some(budget.clone()),
        );
        if let Ok(uri) = "https://example.com/item".parse::<Uri>()
            && let Ok(req) = http::Request::builder()
                .method(method.clone())
                .uri("/item")
                .body(http_body_util::Full::new(Bytes::new()))
        {
            let replay_bytes =
                (body == BodyReplayability::Replayable).then_some(Bytes::from_static(b"payload"));
            let snap = FinalizedRequestSnapshot::capture(
                &req,
                &uri,
                None,
                replay_bytes,
                body,
                FinalizedCacheState::new(None, None, HeaderMap::new()),
                None,
            );
            assert_eq!(snap.is_some(), body != BodyReplayability::OneShot);
            state.record_finalized(method, body, snap);
            assert_eq!(
                state.has_replay_snapshot(),
                body != BodyReplayability::OneShot
            );
            if let Some(attempt) = state.try_start_configured_retry() {
                let after_withdraw = budget.available();
                state.record_421_recovery(
                    attempt,
                    Some(Arc::new(RejectedAlias::for_test("alt.example"))),
                );
                let (replay, tok) = state.take_replay();
                assert!(replay.is_some());
                let Some(token) = tok else {
                    return;
                };
                if submit_coalesced_token {
                    assert!(token.dispatch.hand_to_hyper());
                    assert!(!token.dispatch.hand_to_hyper());
                    drop(token);
                    assert_eq!(
                        budget.available(),
                        after_withdraw,
                        "submitted Recovery421RetryToken must not refund budget on drop"
                    );
                } else {
                    assert!(token.dispatch.hand_to_hyper());
                    token.dispatch.returned_intact();
                    drop(token);
                    assert_eq!(
                        budget.available(),
                        after_withdraw + 1,
                        "unsubmitted/intact Recovery421RetryToken must refund budget on drop"
                    );
                }
            }
        }
    }
}
