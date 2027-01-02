use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use http::header::{AUTHORIZATION, HOST, HeaderValue};
use http::{HeaderMap, Method, Uri};
use http_body::Body;

use super::request_replay::ReplayableRequestHead;
use crate::cache::AppliedCacheValidators;
use crate::error::AioductError;
use crate::pool::{PooledConnection, RecoveryPeers, RetryPeers};
use crate::redirect::RedirectAuthContext;

/// Whether the bytes in a request body can be reproduced for another dispatch.
///
/// This classification deliberately says nothing about whether sending the
/// complete request again is safe. [`RequestReplayPolicy`] combines the body
/// state with request semantics and the evidence from the failed dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BodyReplayability {
    Empty,
    Replayable,
    OneShot,
}

/// Marks a request that must not begin dispatch on a pooled connection.
///
/// Forwarded one-shot bodies use this stronger constraint because their source
/// may already be coupled to a downstream connection. A fresh upstream
/// connection can still enter the pool after the response completes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FreshConnectionRequired;

/// Marks a request that must not initiate HTTP/3 0-RTT early data or
/// automatic `425 Too Early` recovery (RFC 8470 §§4, 5.2).
///
/// Inserted by `ForwardBuilder` (so intermediaries do not silently initiate
/// 0-RTT on forwarded requests and preserve `Early-Data: 1` / `425`
/// passthrough) and by automatic 1-RTT retries after 0-RTT rejection or
/// `425 Too Early`.
#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ForbidZeroRtt;

/// Returns `true` when `request` is eligible to be sent in HTTP/3 0-RTT early
/// data per RFC 8470 §4 and RFC 9110 §9.2.1: safe method (`GET`, `HEAD`,
/// `OPTIONS`, `TRACE`), reproducible body (`Empty` or `Replayable`), and not
/// carrying [`ForbidZeroRtt`].
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) fn request_eligible_for_h3_zero_rtt<B>(
    request: &http::Request<B>,
    body_replayability: BodyReplayability,
) -> bool {
    if request.extensions().get::<ForbidZeroRtt>().is_some() {
        return false;
    }
    if !body_replayability.can_reproduce() {
        return false;
    }
    matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    )
}

#[derive(Clone, Debug)]
pub(crate) struct AppliedCookieHeader(pub(crate) HeaderValue);

/// Replay-relevant state after preparation has finalized the wire request.
///
/// Retry policy and replay both use the method, body state, and immutable head
/// that were actually dispatched. The retained builder is not replay input.
#[derive(Clone)]
pub(crate) struct FinalizedRequestSnapshot {
    effective_uri: Uri,
    pub(super) force_addr: Option<SocketAddr>,
    head: ReplayableRequestHead,
    body: Bytes,
    body_replayability: BodyReplayability,
    cache_state: FinalizedCacheState,
    fragment: Option<String>,
    digest_challenge: Option<crate::digest_auth::PreparedDigestChallenge>,
    applied_cookie_header: Option<HeaderValue>,
    redirect_auth: RedirectAuthContext,
}

#[derive(Clone)]
pub(crate) struct FinalizedCacheState {
    cache_entry: Option<crate::cache::CachedResponse>,
    stale_if_error: Option<std::time::Duration>,
    request_headers: HeaderMap,
    applied_validators: AppliedCacheValidators,
}

impl FinalizedCacheState {
    pub(crate) fn new(
        cache_entry: Option<crate::cache::CachedResponse>,
        stale_if_error: Option<std::time::Duration>,
        request_headers: HeaderMap,
    ) -> Self {
        Self {
            cache_entry,
            stale_if_error,
            request_headers,
            applied_validators: AppliedCacheValidators::default(),
        }
    }

    pub(crate) fn with_applied_validators(
        mut self,
        applied_validators: AppliedCacheValidators,
    ) -> Self {
        self.applied_validators = applied_validators;
        self
    }

    pub(crate) fn cache_entry(&self) -> Option<crate::cache::CachedResponse> {
        self.cache_entry.clone()
    }

    pub(crate) fn stale_if_error(&self) -> Option<std::time::Duration> {
        self.stale_if_error
    }

    pub(crate) fn request_headers(&self) -> &HeaderMap {
        &self.request_headers
    }

    pub(crate) fn applied_validators(&self) -> AppliedCacheValidators {
        self.applied_validators
    }
}

fn reconcile_hsts_upgraded_host(headers: &mut HeaderMap, old_uri: &Uri, upgraded_uri: &Uri) {
    let (Some(old_authority), Some(new_authority)) =
        (old_uri.authority(), upgraded_uri.authority())
    else {
        return;
    };
    if old_authority == new_authority {
        return;
    }
    let mut hosts = headers.get_all(HOST).iter();
    let Some(existing) = hosts.next() else {
        return;
    };
    if hosts.next().is_some() {
        return;
    }
    if existing
        .to_str()
        .is_ok_and(|value| value.eq_ignore_ascii_case(old_authority.as_str()))
        && let Ok(updated) = new_authority.as_str().parse()
    {
        headers.insert(HOST, updated);
    }
}

impl FinalizedRequestSnapshot {
    pub(crate) fn capture<B>(
        request: &http::Request<B>,
        effective_uri: &Uri,
        force_addr: Option<SocketAddr>,
        replay_body: Option<Bytes>,
        body_replayability: BodyReplayability,
        cache_state: FinalizedCacheState,
        fragment: Option<String>,
    ) -> Option<Self>
    where
        B: Body,
    {
        let body = match body_replayability {
            BodyReplayability::Empty
                if request.body().is_end_stream()
                    && request.body().size_hint().exact() == Some(0) =>
            {
                Bytes::new()
            }
            BodyReplayability::Replayable => replay_body?,
            BodyReplayability::Empty | BodyReplayability::OneShot => return None,
        };
        let body_replayability = if body.is_empty() {
            BodyReplayability::Empty
        } else {
            BodyReplayability::Replayable
        };

        Some(Self {
            effective_uri: effective_uri.clone(),
            force_addr,
            head: ReplayableRequestHead::capture(request),
            body,
            body_replayability,
            cache_state,
            fragment,
            digest_challenge: None,
            applied_cookie_header: request
                .extensions()
                .get::<AppliedCookieHeader>()
                .map(|applied| applied.0.clone()),
            redirect_auth: RedirectAuthContext::default(),
        })
    }

    pub(crate) fn with_redirect_auth(mut self, redirect_auth: RedirectAuthContext) -> Self {
        self.redirect_auth = redirect_auth;
        self
    }

    pub(crate) fn redirect_auth(&self) -> RedirectAuthContext {
        self.redirect_auth
    }

    pub(crate) fn effective_uri(&self) -> &Uri {
        &self.effective_uri
    }

    pub(crate) fn method(&self) -> &Method {
        self.head.method()
    }

    pub(crate) fn headers(&self) -> &HeaderMap {
        self.head.headers()
    }

    pub(crate) fn body_replayability(&self) -> BodyReplayability {
        self.body_replayability
    }

    pub(crate) fn body_bytes(&self) -> Bytes {
        self.body.clone()
    }

    pub(crate) fn cache_state(&self) -> &FinalizedCacheState {
        &self.cache_state
    }

    pub(crate) fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    pub(crate) fn applied_cookie_header(&self) -> Option<&HeaderValue> {
        self.applied_cookie_header.as_ref()
    }

    pub(crate) fn stale_replay_bytes(&self) -> Option<Bytes> {
        (self.body_replayability == BodyReplayability::Replayable).then(|| self.body.clone())
    }

    pub(crate) fn with_digest_authorization(
        &self,
        value: HeaderValue,
        challenge: crate::digest_auth::PreparedDigestChallenge,
    ) -> Self {
        let mut snapshot = self.clone();
        snapshot
            .head
            .headers_mut()
            .insert(AUTHORIZATION, value.clone());
        snapshot
            .cache_state
            .request_headers
            .insert(AUTHORIZATION, value);
        snapshot.digest_challenge = Some(challenge);
        snapshot
    }

    /// Reconcile a finalized cleartext hop snapshot after HSTS upgrades its
    /// effective target to HTTPS (RFC 6797 §8.3).
    ///
    /// Drops cleartext-originated Digest challenge state and HTTP cache state
    /// (including cache-injected conditional validators) while preserving
    /// caller-supplied headers, and updates `Host` when port `:80` maps to
    /// `:443` and the existing `Host` matches the pre-upgrade authority.
    pub(crate) fn prepare_hsts_upgrade(
        &mut self,
        upgraded_uri: Uri,
        next_force_addr: Option<SocketAddr>,
    ) {
        let old_uri = std::mem::replace(&mut self.effective_uri, upgraded_uri);
        self.force_addr = next_force_addr;
        if self.digest_challenge.take().is_some() {
            self.head.headers_mut().remove(AUTHORIZATION);
        }
        self.cache_state
            .applied_validators()
            .remove_from(self.head.headers_mut());
        self.cache_state = FinalizedCacheState::new(None, None, HeaderMap::new());
        reconcile_hsts_upgraded_host(self.head.headers_mut(), &old_uri, &self.effective_uri);
    }

    pub(crate) fn update_replay_state<B: Body>(
        &mut self,
        request: &http::Request<B>,
        cache_state: Option<FinalizedCacheState>,
    ) {
        self.head = ReplayableRequestHead::capture(request);
        self.applied_cookie_header = request
            .extensions()
            .get::<AppliedCookieHeader>()
            .map(|applied| applied.0.clone());
        if let Some(cache_state) = cache_state {
            self.cache_state = cache_state;
        }
    }

    pub(crate) fn with_request_head_from<B: Body>(mut self, request: &http::Request<B>) -> Self {
        self.head = ReplayableRequestHead::capture(request);
        self
    }

    /// Refresh credentials only for a configured replay. Transport recovery
    /// retains the exact serialized authorization because the prior attempt is
    /// known or assumed not to have consumed its nonce count.
    ///
    /// Fails closed with [`AioductError::Entropy`] if `fill_random` fails while
    /// generating a fresh `cnonce`.
    pub(crate) fn refresh_digest_authorization(
        &mut self,
        digest: &crate::digest_auth::DigestAuth,
        fill_random: fn(&mut [u8]) -> Result<(), AioductError>,
    ) -> Result<(), AioductError> {
        let Some(challenge) = self.digest_challenge.as_ref() else {
            return Ok(());
        };
        let Some(value) = digest.authorize_prepared_with_entropy(
            self.method(),
            self.effective_uri(),
            challenge,
            fill_random,
        )?
        else {
            return Ok(());
        };
        self.head.headers_mut().insert(AUTHORIZATION, value.clone());
        self.cache_state
            .request_headers
            .insert(AUTHORIZATION, value);
        Ok(())
    }

    pub(crate) fn to_request<B>(&self, body: B) -> http::Request<B> {
        self.head.clone().into_request(body)
    }
}

/// Clones follow transparent transport recovery. Only the logical request owns
/// the refund, so a transport retaining the request cannot delay it.
#[derive(Clone, Default)]
pub(crate) struct RetryDispatch(Arc<AtomicBool>);

impl RetryDispatch {
    pub(super) fn is_submitted(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn submitted(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Hyper may return an intact request. Only undo this handoff if it was
    /// the first one for the logical retry.
    pub(super) fn hand_to_hyper(&self) -> bool {
        !self.0.swap(true, Ordering::AcqRel)
    }

    pub(super) fn returned_intact(&self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(super) struct Recovery421RetryToken {
    pub(super) dispatch: RetryDispatch,
    budget: crate::retry::RetryBudget,
}

impl Drop for Recovery421RetryToken {
    fn drop(&mut self) {
        if !self.dispatch.is_submitted() {
            self.budget.refund();
        }
    }
}

/// Internal response-extension marker attached when an `Alt-Svc` HTTP/3
/// exchange receives `421 Misdirected Request` (RFC 7838 §6).
#[derive(Clone, Copy, Debug)]
pub(crate) struct AltSvcMisdirected;

/// Internal request-extension marker indicating that the current attempt is a
/// `421 Misdirected Request` recovery retry (coalesced or `Alt-Svc`) so
/// dispatch activates the inherited recovery deadline even when no
/// `RejectedAlias` is present.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Recovery421;

struct Recovered421 {
    attempt: u32,
    rejected_alias: Option<Arc<crate::pool::RejectedAlias>>,
}

pub(crate) struct FinalizedRequestState {
    /// The attempt reserved for a 421 recovery retry (coalesced or `Alt-Svc`)
    /// and any coalesced alias to avoid thereafter.
    recovered_421: Option<Recovered421>,
    /// RFC 8470 §5.2: once `425 Too Early` triggers a configured retry, all
    /// subsequent retry attempts MUST NOT be sent in QUIC 0-RTT early data.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    forbid_zero_rtt: bool,
    method: Method,
    body: BodyReplayability,
    snapshot: Option<FinalizedRequestSnapshot>,
    pending_replay: Option<FinalizedRequestSnapshot>,
    retry_attempt: u32,
    pending_retry_eligibility: bool,
    pending_retry_reservation: Option<u32>,
    max_retries: u32,
    retry_budget: Option<crate::retry::RetryBudget>,
    retry_budget_denied: bool,
}

impl FinalizedRequestState {
    pub(crate) fn new(
        method: Method,
        body: BodyReplayability,
        max_retries: u32,
        retry_budget: Option<crate::retry::RetryBudget>,
    ) -> Self {
        Self {
            method,
            body,
            snapshot: None,
            pending_replay: None,
            recovered_421: None,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            forbid_zero_rtt: false,
            retry_attempt: 0,
            pending_retry_eligibility: false,
            pending_retry_reservation: None,
            max_retries,
            retry_budget,
            retry_budget_denied: false,
        }
    }

    /// Continue a download part after a prefix or a retried body read.
    /// Previously spent retries count against this request's limit too.
    pub(crate) fn with_retry_attempt(mut self, attempt: u32) -> Self {
        self.retry_attempt = attempt;
        self
    }

    pub(crate) fn record_finalized(
        &mut self,
        method: Method,
        body: BodyReplayability,
        snapshot: Option<FinalizedRequestSnapshot>,
    ) {
        self.method = method;
        self.body = body;
        self.snapshot = snapshot;
    }

    pub(crate) fn method(&self) -> &Method {
        &self.method
    }

    pub(crate) fn body(&self) -> BodyReplayability {
        self.snapshot
            .as_ref()
            .map(FinalizedRequestSnapshot::body_replayability)
            .unwrap_or(self.body)
    }

    pub(crate) fn has_replay_snapshot(&self) -> bool {
        self.snapshot.is_some()
    }

    pub(crate) fn clear_replay_snapshot(&mut self) {
        self.snapshot = None;
    }

    pub(crate) fn record_421_recovery(
        &mut self,
        attempt: u32,
        rejected_alias: Option<Arc<crate::pool::RejectedAlias>>,
    ) {
        self.recovered_421 = Some(Recovered421 {
            attempt,
            rejected_alias,
        });
    }

    pub(crate) fn is_421_recovered(&self) -> bool {
        self.recovered_421.is_some()
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn record_forbid_zero_rtt(&mut self) {
        self.forbid_zero_rtt = true;
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn forbids_zero_rtt(&self) -> bool {
        self.forbid_zero_rtt
    }

    pub(crate) fn rejected_alias(&self) -> Option<Arc<crate::pool::RejectedAlias>> {
        self.recovered_421
            .as_ref()
            .and_then(|recovered| recovered.rejected_alias.clone())
    }

    #[cfg(test)]
    pub(crate) fn recovered_421_attempt(&self) -> Option<u32> {
        self.recovered_421
            .as_ref()
            .map(|recovered| recovered.attempt)
    }

    /// Transfer responsibility for a reserved 421 retry token to the sending
    /// future while it signs, acquires a connection and waits for stream credit.
    pub(super) fn take_replay(
        &mut self,
    ) -> (
        Option<FinalizedRequestSnapshot>,
        Option<Recovery421RetryToken>,
    ) {
        let is_421_recovery = self
            .recovered_421
            .as_ref()
            .is_some_and(|recovered| Some(recovered.attempt) == self.pending_retry_reservation);
        let replay = self.take_pending_replay();
        let token = if is_421_recovery && replay.is_some() {
            self.retry_budget
                .clone()
                .map(|budget| Recovery421RetryToken {
                    dispatch: RetryDispatch::default(),
                    budget,
                })
        } else {
            None
        };
        (replay, token)
    }

    pub(crate) fn take_pending_replay(&mut self) -> Option<FinalizedRequestSnapshot> {
        let replay = self.pending_replay.take();
        if replay.is_some() {
            self.commit_retry_reservation();
        }
        replay
    }

    /// The zero-based wire-attempt index that has most recently started.
    pub(crate) fn retry_attempt(&self) -> u32 {
        self.retry_attempt
    }

    /// Reserve one configured retry before dispatching it.
    ///
    /// Digest authentication and the outer retry loop share this state so all
    /// extra wire attempts honor the same count and token budget.
    pub(crate) fn try_start_retry(&mut self) -> Option<u32> {
        self.retry_budget_denied = false;
        debug_assert!(
            !self.pending_retry_eligibility,
            "retry eligibility must be committed or released before reserving an attempt"
        );
        debug_assert!(
            self.pending_retry_reservation.is_none(),
            "a retry reservation must be committed or cancelled before reserving another"
        );
        if self.pending_retry_eligibility || self.pending_retry_reservation.is_some() {
            return None;
        }
        if self.retry_attempt >= self.max_retries {
            return None;
        }
        if let Some(budget) = &self.retry_budget
            && !budget.try_withdraw()
        {
            self.retry_budget_denied = true;
            return None;
        }

        self.retry_attempt += 1;
        self.pending_retry_reservation = Some(self.retry_attempt);
        Some(self.retry_attempt)
    }

    /// Reserve a configured retry and queue the exact finalized request for
    /// the next execute call. The retained builder is deliberately ignored.
    pub(crate) fn try_start_configured_retry(&mut self) -> Option<u32> {
        let snapshot = self.snapshot.as_ref()?;
        let snapshot = snapshot.clone();
        let attempt = self.try_start_retry()?;
        self.pending_replay = Some(snapshot);
        Some(attempt)
    }

    pub(crate) fn retry_budget_denied(&self) -> bool {
        self.retry_budget_denied
    }

    pub(crate) fn commit_retry_reservation(&mut self) {
        self.pending_retry_reservation = None;
    }

    #[cfg(test)]
    pub(crate) fn cancel_retry_reservation(&mut self) {
        let Some(reserved_attempt) = self.pending_retry_reservation.take() else {
            return;
        };
        debug_assert_eq!(reserved_attempt, self.retry_attempt);
        self.retry_attempt -= 1;
        if let Some(budget) = &self.retry_budget {
            budget.refund();
        }
        self.retry_budget_denied = false;
    }
}

/// Holds retry-budget eligibility while draining and signing a Digest replay.
///
/// The logical attempt and observer-visible retry state are committed only
/// when the prepared request is dispatched. Dropping the permit earlier restores the budget.
pub(crate) struct RetryEligibilityPermit<'a> {
    state: &'a std::sync::Mutex<FinalizedRequestState>,
    committed: bool,
}

impl<'a> RetryEligibilityPermit<'a> {
    pub(crate) fn try_new(state: &'a std::sync::Mutex<FinalizedRequestState>) -> Option<Self> {
        let mut finalized = state.lock().unwrap_or_else(|error| error.into_inner());
        finalized.retry_budget_denied = false;
        if finalized.pending_retry_eligibility
            || finalized.pending_retry_reservation.is_some()
            || finalized.retry_attempt >= finalized.max_retries
        {
            return None;
        }
        if let Some(budget) = &finalized.retry_budget
            && !budget.try_withdraw()
        {
            finalized.retry_budget_denied = true;
            return None;
        }
        finalized.pending_retry_eligibility = true;
        Some(Self {
            state,
            committed: false,
        })
    }

    pub(crate) fn commit(mut self) {
        let mut finalized = self.state.lock().unwrap_or_else(|error| error.into_inner());
        debug_assert!(finalized.pending_retry_eligibility);
        debug_assert!(finalized.pending_retry_reservation.is_none());
        finalized.pending_retry_eligibility = false;
        finalized.retry_attempt += 1;
        self.committed = true;
    }
}

impl Drop for RetryEligibilityPermit<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut finalized = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if finalized.pending_retry_eligibility {
            finalized.pending_retry_eligibility = false;
            if let Some(budget) = &finalized.retry_budget {
                budget.refund();
            }
            finalized.retry_budget_denied = false;
        }
    }
}

impl Drop for FinalizedRequestState {
    fn drop(&mut self) {
        if self.pending_retry_eligibility
            && let Some(budget) = &self.retry_budget
        {
            budget.refund();
        }
        if self.pending_retry_reservation.take().is_some()
            && let Some(budget) = &self.retry_budget
        {
            budget.refund();
        }
    }
}

impl BodyReplayability {
    /// Generic forwarded bodies are one-shot unless they are already empty.
    /// Request-builder paths mark buffered bodies as replayable explicitly.
    pub(crate) fn for_forwarded_body<B>(body: &B) -> Self
    where
        B: http_body::Body + ?Sized,
    {
        if body.is_end_stream() {
            Self::Empty
        } else {
            Self::OneShot
        }
    }

    pub(crate) fn can_reproduce(self) -> bool {
        matches!(self, Self::Empty | Self::Replayable)
    }
}

/// Why dispatch is considering sending a request again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReplayReason {
    /// A configured retry rule selected another attempt. The caller records
    /// whether the method was authorized by the built-in or custom policy.
    Configured { method_authorized: bool },
    /// The transport failed without proving whether the peer processed the
    /// request.
    AmbiguousTransportFailure,
    /// The transport proved that the peer did not process the request.
    ProvenUnprocessed,
    /// HTTP/3 instructed the client to use an earlier HTTP version. Normal
    /// method and body replay safety still applies.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    VersionFallback,
    /// The transport returned the intact request with proof of zero submission or peer rejection.
    ExactRequestRecovered,
}

/// Private replay contract for a complete request.
///
/// State transition:
///
/// ```text
/// retained request
///   |-- exact request returned --------------------> replay permitted
///   |-- body reproducible + policy/evidence allows -> replay permitted
///   `-- body consumed or evidence is ambiguous ----> terminal outcome
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RequestReplayPolicy {
    body: BodyReplayability,
    method_is_idempotent: bool,
}

/// Single-use budget for transport-triggered request replay.
///
/// Dispatch has several pooled and fresh-connection branches. Claiming one
/// shared budget keeps all of them subject to the same one-replay invariant.
#[derive(Debug, Default)]
pub(crate) struct StaleReplayBudget {
    pub(super) peers: RecoveryPeers,
    reason: Option<ReplayReason>,
    multiplex_request_returned: bool,
}

impl StaleReplayBudget {
    pub(super) fn for_dispatch(configured: Option<&RetryPeers>) -> Self {
        Self {
            peers: configured.map(RetryPeers::previous).unwrap_or_default(),
            ..Self::default()
        }
    }

    /// Record the actual sender before awaiting I/O. An outer timeout can
    /// cancel this dispatch without returning a response or an address.
    pub(super) fn sending<B>(
        &mut self,
        conn: &PooledConnection<B>,
        configured: Option<&mut RetryPeers>,
    ) {
        if let Some(configured) = configured {
            configured.sending(conn, &mut self.peers);
        }
    }

    pub(super) fn reason(&self) -> Option<ReplayReason> {
        self.reason
    }

    pub(super) fn claim_returned(
        &mut self,
        policy: RequestReplayPolicy,
        version: http::Version,
    ) -> bool {
        if self.multiplex_request_returned {
            return false;
        }
        match version {
            http::Version::HTTP_2 | http::Version::HTTP_3 => {
                // A replay can itself encounter GOAWAY or pre-submit close before
                // submission on a multiplexed HTTP/2 or HTTP/3 connection.
                // Readmit that same request once, preserving any prior replay decision.
                self.multiplex_request_returned = true;
                self.reason
                    .get_or_insert(ReplayReason::ExactRequestRecovered);
                true
            }
            http::Version::HTTP_11 => true,
            _ => self.claim(policy, ReplayReason::ExactRequestRecovered),
        }
    }

    pub(crate) fn claim(&mut self, policy: RequestReplayPolicy, reason: ReplayReason) -> bool {
        if self.reason.is_some() || !policy.permits(reason) {
            return false;
        }
        self.reason = Some(reason);
        true
    }
}

impl RequestReplayPolicy {
    pub(crate) fn new(method: &Method, body: BodyReplayability) -> Self {
        Self {
            body,
            method_is_idempotent: crate::retry::is_idempotent(method),
        }
    }

    pub(crate) fn permits(self, reason: ReplayReason) -> bool {
        if reason == ReplayReason::ExactRequestRecovered {
            return true;
        }
        if !self.body.can_reproduce() {
            return false;
        }

        match reason {
            ReplayReason::Configured { method_authorized } => method_authorized,
            ReplayReason::AmbiguousTransportFailure => self.method_is_idempotent,
            ReplayReason::ProvenUnprocessed => true,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            ReplayReason::VersionFallback => self.method_is_idempotent,
            ReplayReason::ExactRequestRecovered => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::ProtocolHint;
    use http::Version;

    #[tokio::test]
    async fn cancelling_an_already_returned_hyper_request_preserves_the_421_budget() {
        use crate::body::BoxBodySend;
        use crate::client::HttpEngineCore;
        use crate::client::connection_lifecycle::PooledSendOutcome;
        use crate::runtime::test_runtime::DevPollRuntime;
        use aioduct_test_server::TokioIo;
        use http_body_util::BodyExt;

        for (poll_result, prior_submission) in [(true, false), (false, false), (false, true)] {
            let (io, peer) = tokio::io::duplex(65536);
            let server = tokio::spawn(async move {
                let mut peer = h2::server::handshake(peer).await.unwrap();
                assert!(
                    !matches!(peer.accept().await, Some(Ok(_))),
                    "peer received a stream"
                );
            });
            let (sender, mut driver) = crate::h2_transport::handshake::<
                DevPollRuntime,
                _,
                crate::pool::H2Body<BoxBodySend>,
            >(TokioIo::new(io), None);
            let control = std::sync::Arc::clone(sender.control());
            // Drive the handshake inline until peer SETTINGS arrives, then
            // stop polling `driver` so `send` stays queued until `drop(driver)`.
            let mut wait_preface = std::pin::pin!(
                control.wait_preface_within::<DevPollRuntime>(std::time::Duration::from_secs(1))
            );
            std::future::poll_fn(|cx| {
                if let std::task::Poll::Ready(res) = wait_preface.as_mut().poll(cx) {
                    return std::task::Poll::Ready(res);
                }
                let _ = std::pin::Pin::new(&mut driver).poll(cx);
                wait_preface.as_mut().poll(cx)
            })
            .await
            .unwrap();
            let mut pooled = crate::pool::PooledConnection::new_h2(sender);
            let budget = crate::RetryBudget::new(1, 0);
            assert!(budget.try_withdraw());
            let token = Recovery421RetryToken {
                dispatch: RetryDispatch::default(),
                budget: budget.clone(),
            };
            if prior_submission {
                assert!(token.dispatch.hand_to_hyper());
            }
            let uri: Uri = "https://example.test/upload".parse().unwrap();
            let request = http::Request::post(uri.clone())
                .extension(token.dispatch.clone())
                .body(crate::body::box_send_body(
                    http_body_util::Full::new(Bytes::from_static(b"intact"))
                        .map_err(|never| match never {}),
                ))
                .unwrap();
            let mut send =
                Box::pin(
                    HttpEngineCore::<BoxBodySend>::try_send_on_pooled_connection::<
                        crate::mode::SendMode,
                    >(&mut pooled, request, uri),
                );
            assert!(futures_util::poll!(&mut send).is_pending());
            assert!(token.dispatch.is_submitted());
            drop(driver); // Hyper returns the enqueued request without opening a stream.
            if poll_result {
                let Err(PooledSendOutcome::Recovered { request, .. }) = send.await else {
                    panic!("expected the original upload back")
                };
                assert_eq!(
                    request.into_body().collect().await.unwrap().to_bytes(),
                    "intact"
                );
            } else {
                drop(send);
            }
            drop(token);
            assert_eq!(budget.available(), u32::from(!prior_submission));
            drop(pooled);
            server.await.unwrap();
        }
    }

    #[test]
    fn configured_retry_requires_body_and_method_authorization() {
        for body in [BodyReplayability::Empty, BodyReplayability::Replayable] {
            let get = RequestReplayPolicy::new(&Method::GET, body);
            let post = RequestReplayPolicy::new(&Method::POST, body);

            assert!(get.permits(ReplayReason::Configured {
                method_authorized: true,
            }));
            assert!(post.permits(ReplayReason::Configured {
                method_authorized: true,
            }));
            assert!(!get.permits(ReplayReason::Configured {
                method_authorized: false,
            }));
        }

        let streaming = RequestReplayPolicy::new(&Method::GET, BodyReplayability::OneShot);
        assert!(!streaming.permits(ReplayReason::Configured {
            method_authorized: true,
        }));
    }

    #[test]
    fn configured_retry_queues_the_exact_finalized_snapshot() {
        let effective_uri: Uri = "https://example.test/final?x=1".parse().unwrap();
        let mut request = http::Request::builder()
            .method(Method::POST)
            .uri("/final?x=1")
            .version(Version::HTTP_2)
            .header("x-finalized", "yes")
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        request.extensions_mut().insert(42_u32);
        request.extensions_mut().insert(ProtocolHint::H2c);
        let snapshot = FinalizedRequestSnapshot::capture(
            &request,
            &effective_uri,
            None,
            None,
            BodyReplayability::Empty,
            FinalizedCacheState::new(None, None, HeaderMap::new()),
            None,
        )
        .unwrap();
        let mut state = FinalizedRequestState::new(Method::GET, BodyReplayability::Empty, 1, None);

        assert!(!state.has_replay_snapshot());
        state.record_finalized(Method::POST, BodyReplayability::Empty, Some(snapshot));
        assert_eq!(state.try_start_configured_retry(), Some(1));
        let replay = state.take_pending_replay().unwrap();
        let replayed = replay.to_request(());

        assert_eq!(state.method(), Method::POST);
        assert_eq!(state.body(), BodyReplayability::Empty);
        assert_eq!(replay.effective_uri(), &effective_uri);
        assert_eq!(replayed.method(), Method::POST);
        assert_eq!(replayed.uri(), "/final?x=1");
        assert_eq!(replayed.version(), Version::HTTP_2);
        assert_eq!(replayed.headers()["x-finalized"], "yes");
        assert!(replayed.extensions().get::<u32>().is_none());
        assert_eq!(
            replayed.extensions().get::<ProtocolHint>(),
            Some(&ProtocolHint::H2c)
        );
        assert!(state.take_pending_replay().is_none());
    }

    #[test]
    fn one_shot_request_has_no_finalized_snapshot() {
        let request = http::Request::new(http_body_util::Full::new(Bytes::from_static(b"body")));
        let snapshot = FinalizedRequestSnapshot::capture(
            &request,
            &Uri::from_static("http://example.test/"),
            None,
            None,
            BodyReplayability::OneShot,
            FinalizedCacheState::new(None, None, HeaderMap::new()),
            None,
        );

        assert!(snapshot.is_none());
    }

    #[test]
    fn finalized_state_shares_retry_count_and_token_budget() {
        let budget = crate::retry::RetryBudget::new(2, 0);
        let mut state = FinalizedRequestState::new(
            Method::GET,
            BodyReplayability::Empty,
            2,
            Some(budget.clone()),
        );

        assert_eq!(state.try_start_retry(), Some(1));
        state.commit_retry_reservation();
        assert_eq!(state.try_start_retry(), Some(2));
        state.commit_retry_reservation();
        assert_eq!(state.try_start_retry(), None);
        assert_eq!(state.retry_attempt(), 2);
        assert_eq!(budget.available(), 0);
        assert!(!state.retry_budget_denied());
    }

    #[test]
    fn finalized_state_does_not_advance_when_retry_budget_is_empty() {
        let budget = crate::retry::RetryBudget::new(0, 0);
        let mut state =
            FinalizedRequestState::new(Method::GET, BodyReplayability::Empty, 2, Some(budget));

        assert_eq!(state.try_start_retry(), None);
        assert_eq!(state.retry_attempt(), 0);
        assert!(state.retry_budget_denied());
    }

    #[test]
    fn cancelling_an_undispatched_retry_refunds_exactly_one_budget_token() {
        let budget = crate::retry::RetryBudget::new(1, 0);
        let mut state = FinalizedRequestState::new(
            Method::GET,
            BodyReplayability::Empty,
            1,
            Some(budget.clone()),
        );

        assert_eq!(state.try_start_retry(), Some(1));
        assert_eq!(budget.available(), 0);
        state.cancel_retry_reservation();

        assert_eq!(state.retry_attempt(), 0);
        assert_eq!(budget.available(), 1);
    }

    #[test]
    fn cancelling_a_dispatched_retry_does_not_refund_or_rewind_it() {
        let budget = crate::retry::RetryBudget::new(1, 0);
        let mut state = FinalizedRequestState::new(
            Method::GET,
            BodyReplayability::Empty,
            1,
            Some(budget.clone()),
        );

        assert_eq!(state.try_start_retry(), Some(1));
        state.commit_retry_reservation();
        state.cancel_retry_reservation();

        assert_eq!(state.retry_attempt(), 1);
        assert_eq!(budget.available(), 0);
    }

    #[test]
    fn dropping_an_undispatched_retry_refunds_its_budget_token() {
        let budget = crate::retry::RetryBudget::new(1, 0);
        {
            let mut state = FinalizedRequestState::new(
                Method::GET,
                BodyReplayability::Empty,
                1,
                Some(budget.clone()),
            );
            assert_eq!(state.try_start_retry(), Some(1));
            assert_eq!(budget.available(), 0);
        }

        assert_eq!(budget.available(), 1);
    }

    #[test]
    fn dropping_retry_eligibility_does_not_advance_or_spend_the_retry() {
        let budget = crate::retry::RetryBudget::new(1, 0);
        let state = std::sync::Mutex::new(FinalizedRequestState::new(
            Method::GET,
            BodyReplayability::Empty,
            1,
            Some(budget.clone()),
        ));

        let permit = RetryEligibilityPermit::try_new(&state).unwrap();
        assert_eq!(budget.available(), 0);
        drop(permit);

        let state = state.lock().unwrap();
        assert_eq!(state.retry_attempt(), 0);
        assert_eq!(budget.available(), 1);
        assert!(!state.retry_budget_denied());
    }

    #[test]
    fn dispatching_a_prepared_digest_replay_spends_one_attempt_and_token() {
        let budget = crate::retry::RetryBudget::new(1, 0);
        let state = std::sync::Mutex::new(FinalizedRequestState::new(
            Method::GET,
            BodyReplayability::Empty,
            2,
            Some(budget.clone()),
        ));

        let permit = RetryEligibilityPermit::try_new(&state).unwrap();
        permit.commit();

        let state = state.lock().unwrap();
        assert_eq!(state.retry_attempt(), 1);
        assert_eq!(budget.available(), 0);
        assert_eq!(state.pending_retry_reservation, None);
    }

    #[test]
    fn ambiguous_failures_require_idempotent_reproducible_requests() {
        for body in [BodyReplayability::Empty, BodyReplayability::Replayable] {
            assert!(
                RequestReplayPolicy::new(&Method::GET, body)
                    .permits(ReplayReason::AmbiguousTransportFailure)
            );
            assert!(
                RequestReplayPolicy::new(&Method::PUT, body)
                    .permits(ReplayReason::AmbiguousTransportFailure)
            );
            assert!(
                !RequestReplayPolicy::new(&Method::POST, body)
                    .permits(ReplayReason::AmbiguousTransportFailure)
            );
        }

        assert!(
            !RequestReplayPolicy::new(&Method::GET, BodyReplayability::OneShot)
                .permits(ReplayReason::AmbiguousTransportFailure)
        );
    }

    #[test]
    fn proven_unprocessed_still_requires_reproducible_body() {
        assert!(
            RequestReplayPolicy::new(&Method::POST, BodyReplayability::Replayable)
                .permits(ReplayReason::ProvenUnprocessed)
        );
        assert!(
            !RequestReplayPolicy::new(&Method::POST, BodyReplayability::OneShot)
                .permits(ReplayReason::ProvenUnprocessed)
        );
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[test]
    fn version_fallback_requires_idempotent_reproducible_request() {
        assert!(
            RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty)
                .permits(ReplayReason::VersionFallback)
        );
        assert!(
            RequestReplayPolicy::new(&Method::PUT, BodyReplayability::Replayable)
                .permits(ReplayReason::VersionFallback)
        );
        assert!(
            !RequestReplayPolicy::new(&Method::POST, BodyReplayability::Replayable)
                .permits(ReplayReason::VersionFallback)
        );
        assert!(
            !RequestReplayPolicy::new(&Method::GET, BodyReplayability::OneShot)
                .permits(ReplayReason::VersionFallback)
        );
    }

    #[test]
    fn exact_request_recovery_preserves_one_shot_requests() {
        assert!(
            RequestReplayPolicy::new(&Method::POST, BodyReplayability::OneShot)
                .permits(ReplayReason::ExactRequestRecovered)
        );
    }

    #[test]
    fn stale_replay_budget_allows_only_one_transport_replay() {
        let policy = RequestReplayPolicy::new(&Method::POST, BodyReplayability::Replayable);
        let mut budget = StaleReplayBudget::default();

        assert!(budget.claim(policy, ReplayReason::ProvenUnprocessed));
        assert!(!budget.claim(policy, ReplayReason::ProvenUnprocessed));
    }

    #[test]
    fn stale_replay_budget_does_not_claim_for_an_unsafe_request() {
        let policy = RequestReplayPolicy::new(&Method::POST, BodyReplayability::OneShot);
        let mut budget = StaleReplayBudget::default();

        assert!(!budget.claim(policy, ReplayReason::ProvenUnprocessed));
        assert!(!budget.claim(policy, ReplayReason::AmbiguousTransportFailure));
        assert!(budget.claim(
            RequestReplayPolicy::new(&Method::POST, BodyReplayability::Replayable),
            ReplayReason::ProvenUnprocessed,
        ));
    }

    #[test]
    fn stale_replay_budget_grants_one_time_returned_request_readmission_for_h2_and_h3() {
        let policy = RequestReplayPolicy::new(&Method::POST, BodyReplayability::Replayable);
        for version in [http::Version::HTTP_2, http::Version::HTTP_3] {
            let mut budget = StaleReplayBudget::default();
            assert!(budget.claim(policy, ReplayReason::ProvenUnprocessed));
            assert!(
                budget.claim_returned(policy, version),
                "expected one-time returned-request readmission for {version:?}"
            );
            assert_eq!(budget.reason(), Some(ReplayReason::ProvenUnprocessed));
            assert!(
                !budget.claim_returned(policy, version),
                "second returned-request readmission must be denied for {version:?}"
            );
        }
    }
}
