//! Establish a direct HTTP/3 connection or accept a warm handoff from the
//! candidate race across both `SendMode` and `LocalMode`. Only the winner of a
//! new handshake publishes a sender.

use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, Uri};
use http_body::Body as _;

use crate::AioductError;
use crate::ServiceBindingAnswer;
use crate::h3_transport::{
    self, DialTarget, FreshZeroRttH3, H3Acquisition, H3Connection, H3ReplayEvidence,
    SentInEarlyData, ZeroRttKey, ZeroRttStore, replay_evidence,
};
use crate::mode::ExecutionMode;
use crate::observer::{AttemptObserver, ConnectionAcquisitionPhase, ConnectionObservationOwner};
use crate::pool::{
    ActiveReservation, ActiveStreamPermit, DialCandidates, HttpConnection, PoolKey,
    PooledConnection, RejectedAlias, RetryPeers, TcpAdmission, TcpReuse,
};
use crate::runtime::RuntimeCompletion;
use crate::timeout::{FirstByte, race_deadline};
use crate::tls::{RustlsConnector, server_name_host};

use super::super::connection_lifecycle::{
    ConnectionSource, PooledSendOutcome, observe_connection_acquired, observe_transport_retry,
};
use super::super::dispatch_common::{
    AltSvcRouteGuard, DispatchTransportMode, ServiceBindingDialer, ServiceBindingTierOutcome,
    ThreeTierOutcome, apply_alt_used, check_candidate_deadline, observe_h3_alt_svc_response,
    restore_alt_used, run_three_tier_service_binding,
};
use super::super::replay::{ForbidZeroRtt, ReplayReason, RequestReplayPolicy, StaleReplayBudget};
use super::super::request_replay::ReplayableRequestHead;
use super::super::service_binding::{ServiceBindingCandidate, should_propagate_candidate_error};
use super::super::{
    AttemptTimeouts, BodyReplayability, ConnectionDeadline, DispatchDeadline,
    FreshConnectionRequired, HttpEngineCore, HttpEngineInner, RetryAfterReceipt,
};
use super::{DirectRoute, DispatchOutcome};

/// A withdrawn route returns the unsent request to dispatch. Keep both the
/// acquisition deadline and any requirement to replace a failed sender.
pub(super) fn reroute<B, M: ExecutionMode>(
    mut request: Request<B>,
    deadline: ConnectionDeadline,
    fresh_after_pooled_recovery: bool,
) -> DispatchOutcome<B, M> {
    request.extensions_mut().insert(deadline);
    if fresh_after_pooled_recovery {
        request.extensions_mut().insert(FreshConnectionRequired);
    }
    DispatchOutcome::Retry(request)
}

pub(super) struct Dial<'a, M: ExecutionMode> {
    key: &'a PoolKey,
    endpoint: &'a M::H3Endpoints,
    server_name: &'a str,
    zero_rtt_key: ZeroRttKey,
    allow_zero_rtt: bool,
    addrs: &'a [SocketAddr],
    advertised: bool,
    deadline: ConnectionDeadline,
    observer: Option<&'a AttemptObserver>,
}

/// Private, unpublished 0-RTT HTTP/3 connection held out of the shared pool
/// and `san_index` until 1-RTT confirmation (`Event::Connected`, ALPN check,
/// and RFC 9114 §7.2.4.2 / RFC 9204 §3.2.3 `SETTINGS` compatibility) completes.
pub(super) struct PendingZeroRttH3<M: ExecutionMode> {
    // Declare `first` before `state` so dropping an abandoned handle releases
    // its stream permit before `PendingZeroRttState::drop` retires the group.
    first: PooledConnection<M::BoxBody>,
    state: PendingZeroRttState<M>,
}

struct PendingZeroRttState<M: ExecutionMode> {
    base: Option<PooledConnection<M::BoxBody>>,
    active: ActiveReservation<M::BoxBody>,
    key: PoolKey,
    allow_reuse: bool,
    retain_peer_chain: bool,
    zero_rtt_key: ZeroRttKey,
    zero_rtt_store: Arc<ZeroRttStore>,
    dial_deadline: ConnectionDeadline,
}

impl<M: ExecutionMode> PendingZeroRttState<M> {
    fn populate_tls_metadata(&mut self, first: &mut PooledConnection<M::BoxBody>) {
        let HttpConnection::H3(h3) = &first.conn else {
            return;
        };
        let peer_certs = h3.peer_certificates();
        let leaf_cert = peer_certs
            .as_deref()
            .and_then(|chain| chain.first())
            .map(|cert| cert.as_ref().to_vec());
        let tls_info = Some(Arc::new(crate::tls::TlsInfo::from_quic(leaf_cert)));
        let peer_chain = if self.retain_peer_chain {
            peer_certs.map(Arc::from)
        } else {
            None
        };
        first.tls_info = tls_info.clone();
        first.peer_chain = peer_chain.clone();
        if let Some(base) = self.base.as_mut() {
            base.tls_info = tls_info;
            base.peer_chain = peer_chain;
        }
    }

    fn reserve_retry_permit(&self) -> Option<ActiveStreamPermit> {
        self.base
            .as_ref()
            .and_then(PooledConnection::reserve_zero_rtt_retry_permit)
    }

    fn publish<R: RuntimeCompletion>(
        mut self,
        core: &HttpEngineCore<M::BoxBody>,
        first: &PooledConnection<M::BoxBody>,
        connection_still_ready: bool,
    ) where
        M: DispatchTransportMode<R>,
    {
        if let Some(base) = self.base.take() {
            M::publish_deferred_multiplex(
                core,
                &self.key,
                base,
                first,
                &mut self.active,
                self.allow_reuse && connection_still_ready,
            );
        }
    }
}

impl<M: ExecutionMode> Drop for PendingZeroRttState<M> {
    fn drop(&mut self) {
        if let Some(base) = self.base.take() {
            base.withdraw_unshared_multiplex();
        }
    }
}

/// Dispatch-layer acquisition returned by [`HttpEngineInner::dial_h3`].
pub(super) enum AcquiredH3<M: ExecutionMode> {
    Fresh(PooledConnection<M::BoxBody>),
    FreshZeroRtt(Box<PendingZeroRttH3<M>>),
    Reuse(PooledConnection<M::BoxBody>),
}

/// Outcome returned by [`HttpEngineInner::send_acquired_h3`].
#[allow(
    clippy::large_enum_variant,
    reason = "Return DispatchOutcome directly without extra heap allocation on the hot path"
)]
pub(super) enum SendAcquiredH3Outcome<M: ExecutionMode> {
    Done(DispatchOutcome<M::BoxBody, M>),
    /// An unconfirmed opportunistic 0-RTT connection failed before completing
    /// its 1-RTT QUIC handshake (e.g. UDP blackhole / `ConnectTimeout`) and
    /// rebuilt the request with [`ForbidZeroRtt`] for TCP / lower-priority
    /// fallback.
    PreHandshakeFallback {
        request: Request<M::BoxBody>,
        error: AioductError,
    },
}

impl DirectRoute<'_> {
    pub(super) fn prepare_h3_dial<'a, M: ExecutionMode>(
        &'a self,
        key: &'a PoolKey,
        endpoint: &'a M::H3Endpoints,
        addrs: &'a [SocketAddr],
        advertised: bool,
        allow_zero_rtt: bool,
        deadline: ConnectionDeadline,
    ) -> Dial<'a, M> {
        //= references/rfc/rfc9460.txt#section-9.4
        //# Note that the TLS SNI (and also the HTTP "Host" or ":authority") will
        //# indicate the origin, not the TargetName.
        let server_name = server_name_host(self.destination.authority().host());
        let zero_rtt_key = if let Some(addr) = key.forced_addr {
            ZeroRttKey::new(server_name, &addr.ip().to_string(), addr.port())
        } else if let Some((host, port)) = &key.h3_endpoint {
            ZeroRttKey::new(server_name, host, *port)
        } else {
            ZeroRttKey::new(
                server_name,
                self.destination.authority().host(),
                self.destination.effective_port(),
            )
        };
        Dial {
            key,
            endpoint,
            server_name,
            zero_rtt_key,
            allow_zero_rtt,
            addrs,
            advertised,
            deadline,
            observer: self.observer,
        }
    }
}

impl<R: RuntimeCompletion, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    pub(super) async fn dial_h3(
        &self,
        dial: Dial<'_, M>,
        dials: &mut DialCandidates<PooledConnection<M::BoxBody>>,
        mut active: ActiveReservation<M::BoxBody>,
        observation: Option<ConnectionObservationOwner>,
        is_current: impl Fn() -> bool + Send + Sync,
    ) -> Result<Option<AcquiredH3<M>>, AioductError>
    where
        M: DispatchTransportMode<R>,
    {
        let establishment = observation
            .as_ref()
            .and_then(ConnectionObservationOwner::establishment_scope);
        let mut phase = dial
            .observer
            .and_then(|o| o.acquisition_scope(ConnectionAcquisitionPhase::QuicConnect));
        if dials.member_address().is_some()
            && let (Some(request), Some(owner)) = (dial.observer, observation.as_ref())
        {
            request.link_dial(owner);
        }
        let watch_advertisement = dial.advertised && dials.member_address().is_some();
        let retain_chain = dials.member_address().is_none()
            && self.core.connection_coalescing
            && self
                .core
                .tls
                .as_ref()
                .is_some_and(|tls| tls.can_verify_coalesced());
        let result = {
            let connect = M::connect_h3_addrs(
                dial.endpoint,
                dials,
                &mut active,
                DialTarget {
                    addrs: dial.addrs,
                    server_name: dial.server_name,
                    is_current,
                    deadline: dial.deadline.acquisition_deadline(),
                    zero_rtt_key: Some(dial.zero_rtt_key),
                    allow_zero_rtt: dial.allow_zero_rtt,
                },
                retain_chain,
                observation,
                || {
                    if let Some(phase) = &mut phase {
                        phase.complete();
                    }
                },
            );
            let connect = pin!(connect);
            let bounded = dial.deadline.run::<R, _, _>(connect);
            if watch_advertisement {
                let withdrawn = self
                    .core
                    .alt_svc_cache
                    .origin_h3_withdrawn::<R>(&dial.key.origin);
                race_deadline(pin!(bounded), withdrawn)
                    .await
                    .unwrap_or(Ok(None))
            } else {
                bounded.await
            }
        };
        if matches!(result, Ok(None)) {
            return Ok(None);
        }
        if let Some(phase) = &mut phase {
            phase.result(&result);
        }
        if let Some(establishment) = &establishment {
            establishment.result(&result);
        }
        match result? {
            None => Ok(None),
            Some(H3Acquisition::Reuse(conn)) => Ok(Some(AcquiredH3::Reuse(conn))),
            Some(H3Acquisition::Fresh(mut pooled)) => {
                pooled.alternative_service = dial.advertised;
                self.core
                    .pool
                    .attach_active_reservation(&mut pooled, &mut active);
                let first = M::publish_multiplex(
                    &self.core,
                    dial.key,
                    pooled,
                    &mut active,
                    !self.core.no_connection_reuse,
                );
                Ok(Some(AcquiredH3::Fresh(first)))
            }
            Some(H3Acquisition::FreshZeroRtt(fresh)) => {
                let FreshZeroRttH3 {
                    mut pooled,
                    retain_peer_chain,
                    zero_rtt_key,
                    zero_rtt_store,
                } = *fresh;
                pooled.alternative_service = dial.advertised;
                self.core
                    .pool
                    .attach_active_reservation(&mut pooled, &mut active);
                let (first, base) = self.core.prepare_deferred_multiplex(dial.key, pooled);
                Ok(Some(AcquiredH3::FreshZeroRtt(Box::new(PendingZeroRttH3 {
                    first,
                    state: PendingZeroRttState {
                        base: Some(base),
                        active,
                        key: dial.key.clone(),
                        allow_reuse: !self.core.no_connection_reuse,
                        retain_peer_chain,
                        zero_rtt_key,
                        zero_rtt_store,
                        dial_deadline: dial.deadline,
                    },
                }))))
            }
        }
    }
}

/// Outcome of attempting to establish (or reuse) one QUIC RFC 9460 candidate.
pub(super) enum ServiceBindingH3Attempt<M: ExecutionMode> {
    Fresh(Box<PooledConnection<M::BoxBody>>),
    FreshZeroRtt(Box<PendingZeroRttH3<M>>),
    Reused(Box<PooledConnection<M::BoxBody>>),
    Reroute,
    Failed {
        error: AioductError,
        authoritative_target_attempted: bool,
    },
}

/// Inputs for attempting one `Quic` [`ServiceBindingCandidate`] via
/// [`HttpEngine::try_establish_service_binding_h3_candidate`].
pub(super) struct ServiceBindingH3Context<'a, M: ExecutionMode> {
    pub(super) candidate: &'a ServiceBindingCandidate,
    pub(super) answer: &'a ServiceBindingAnswer,
    pub(super) cand_key: &'a PoolKey,
    pub(super) alt_match_key: Option<&'a PoolKey>,
    pub(super) endpoint: &'a M::H3Endpoints,
    pub(super) direct: &'a DirectRoute<'a>,
    pub(super) reuse: bool,
    pub(super) allow_zero_rtt: bool,
    pub(super) alias_tls: Option<&'a RustlsConnector>,
    pub(super) excluded: Option<&'a RejectedAlias>,
    pub(super) pool_miss_recorded: &'a mut bool,
    pub(super) connection_deadline: &'a mut ConnectionDeadline,
}

/// Inputs for sending a request over an acquired HTTP/3 connection via
/// [`HttpEngine::send_acquired_h3`].
pub(super) struct SendAcquiredH3Context<'a> {
    pub(super) pool_key: PoolKey,
    pub(super) alt_svc_match_key: Option<&'a PoolKey>,
    pub(super) used_alt_svc: bool,
    pub(super) opportunistic_h3: bool,
    pub(super) allow_h3_version_fallback: bool,
    pub(super) original_uri: &'a Uri,
    pub(super) replay_body: Option<&'a Bytes>,
    pub(super) timeouts: AttemptTimeouts,
    pub(super) write_timeout: Option<Duration>,
    pub(super) first_byte_timeout: Option<&'a FirstByte>,
    pub(super) sign_stale_retries: bool,
    pub(super) body_replayability: BodyReplayability,
    pub(super) replay_policy: RequestReplayPolicy,
    pub(super) attempt_observer: Option<&'a AttemptObserver>,
    pub(super) budget: &'a mut StaleReplayBudget,
    pub(super) retry_peers: Option<&'a mut RetryPeers>,
    pub(super) recovery: DispatchDeadline,
    pub(super) capture_retry_after_receipt: bool,
    pub(super) capture_cache_request_time: bool,
}

#[inline]
fn service_binding_h3_route_is_current(
    is_alt_svc: bool,
    alt_match_key: Option<&PoolKey>,
    route_guard: AltSvcRouteGuard<'_>,
) -> bool {
    if is_alt_svc && let Some(match_key) = alt_match_key {
        route_guard.still_selects(match_key, true)
    } else {
        true
    }
}

struct H3ServiceBindingDialer<'a, R, C, M: ExecutionMode> {
    engine: &'a HttpEngineInner<R, C, M>,
    candidate: &'a ServiceBindingCandidate,
    cand_key: &'a PoolKey,
    alt_match_key: Option<&'a PoolKey>,
    route_guard: AltSvcRouteGuard<'a>,
    endpoint: &'a M::H3Endpoints,
    direct: &'a DirectRoute<'a>,
    reuse: bool,
    allow_zero_rtt: bool,
    alias_tls: Option<&'a RustlsConnector>,
    excluded: Option<&'a RejectedAlias>,
    pool_miss_recorded: &'a mut bool,
}

impl<R: RuntimeCompletion, C, M: ExecutionMode> H3ServiceBindingDialer<'_, R, C, M> {
    fn route_is_current(&self) -> bool {
        service_binding_h3_route_is_current(
            self.candidate.is_alt_svc,
            self.alt_match_key,
            self.route_guard,
        )
    }
}

impl<R, C, M> ServiceBindingDialer<R> for H3ServiceBindingDialer<'_, R, C, M>
where
    R: RuntimeCompletion,
    M: DispatchTransportMode<R>,
{
    type Outcome = ServiceBindingH3Attempt<M>;

    fn route_lost_outcome(&self) -> Option<Self::Outcome> {
        (!self.route_is_current()).then_some(ServiceBindingH3Attempt::Reroute)
    }

    async fn attempt_addrs(
        &mut self,
        addrs: Vec<SocketAddr>,
        connection_deadline: &mut ConnectionDeadline,
    ) -> Result<ServiceBindingTierOutcome<Self::Outcome>, AioductError> {
        if let Some(expired) = check_candidate_deadline(*connection_deadline)? {
            return Ok(ServiceBindingTierOutcome::Failed(expired));
        }
        if !self.route_is_current() {
            return Ok(ServiceBindingTierOutcome::Done(
                ServiceBindingH3Attempt::Reroute,
            ));
        }
        if self.reuse
            && let Some(tls) = self.alias_tls
            && let Some(conn) = self.engine.core.pool.checkout_verified_alias(
                self.cand_key,
                &addrs,
                self.candidate.is_alt_svc,
                self.excluded,
                tls,
            )
        {
            if let Some(expired) = check_candidate_deadline(*connection_deadline)? {
                return Ok(ServiceBindingTierOutcome::Failed(expired));
            }
            return Ok(ServiceBindingTierOutcome::Done(
                ServiceBindingH3Attempt::Reused(Box::new(conn)),
            ));
        }

        if !self.route_is_current() {
            return Ok(ServiceBindingTierOutcome::Done(
                ServiceBindingH3Attempt::Reroute,
            ));
        }

        let mut needs_end_pool_wait = false;
        let acquired = if self.reuse && self.engine.core.pool.has_physical_limit() {
            match self
                .engine
                .core
                .pool
                .acquire_tcp::<R>(
                    self.cand_key,
                    TcpReuse::from(true),
                    connection_deadline,
                    self.direct.observer,
                )
                .await
            {
                Ok(TcpAdmission::Reuse(conn)) => {
                    if !self.route_is_current() {
                        return Ok(ServiceBindingTierOutcome::Done(
                            ServiceBindingH3Attempt::Reroute,
                        ));
                    }
                    return Ok(ServiceBindingTierOutcome::Done(
                        ServiceBindingH3Attempt::Reused(Box::new(conn)),
                    ));
                }
                Ok(TcpAdmission::Dial(dials, active)) => {
                    needs_end_pool_wait = true;
                    Ok((dials, *active))
                }
                Err(error) => Err(error),
            }
        } else if M::is_shared_h3_endpoint(self.endpoint) {
            Ok(self.engine.core.pool.shared_h3_dials(self.cand_key))
        } else {
            let res = self
                .engine
                .core
                .pool
                .acquire_fresh_dial::<R>(self.cand_key, connection_deadline, self.direct.observer)
                .await;
            if res.is_ok() {
                needs_end_pool_wait = true;
            }
            res
        };

        let (mut dials, active) = match acquired {
            Ok(pair) => {
                if !self.route_is_current() {
                    return Ok(ServiceBindingTierOutcome::Done(
                        ServiceBindingH3Attempt::Reroute,
                    ));
                }
                if needs_end_pool_wait {
                    connection_deadline.end_pool_wait();
                }
                if let Some(expired) = check_candidate_deadline(*connection_deadline)? {
                    return Ok(ServiceBindingTierOutcome::Failed(expired));
                }
                pair
            }
            Err(error) => {
                if should_propagate_candidate_error(&error) {
                    return Err(error);
                }
                return Ok(ServiceBindingTierOutcome::Failed(error));
            }
        };

        let observation = self.engine.begin_connection_observation();
        let dial = self.direct.prepare_h3_dial::<M>(
            self.cand_key,
            self.endpoint,
            &addrs,
            self.candidate.is_alt_svc,
            self.allow_zero_rtt,
            *connection_deadline,
        );
        let is_alt_svc = self.candidate.is_alt_svc;
        let alt_match_key = self.alt_match_key;
        let route_guard = self.route_guard;
        let outcome = Box::pin(self.engine.dial_h3(
            dial,
            &mut dials,
            active,
            observation,
            move || service_binding_h3_route_is_current(is_alt_svc, alt_match_key, route_guard),
        ))
        .await;
        // Record the checkout miss only after `dial_h3` settles on a fresh
        // handshake or error so warm handoffs (`Reuse`) and withdrawn-route
        // reroutes (`Ok(None)`) never double-count `checkout_misses`.
        let mut record_miss = || {
            if !*self.pool_miss_recorded {
                self.engine.core.pool.record_checkout_miss();
                *self.pool_miss_recorded = true;
            }
        };
        match outcome {
            Ok(Some(AcquiredH3::Fresh(conn))) => {
                record_miss();
                Ok(ServiceBindingTierOutcome::Done(
                    ServiceBindingH3Attempt::Fresh(Box::new(conn)),
                ))
            }
            Ok(Some(AcquiredH3::FreshZeroRtt(pending))) => {
                record_miss();
                Ok(ServiceBindingTierOutcome::Done(
                    ServiceBindingH3Attempt::FreshZeroRtt(pending),
                ))
            }
            Ok(Some(AcquiredH3::Reuse(conn))) => Ok(ServiceBindingTierOutcome::Done(
                ServiceBindingH3Attempt::Reused(Box::new(conn)),
            )),
            Ok(None) => Ok(ServiceBindingTierOutcome::Done(
                ServiceBindingH3Attempt::Reroute,
            )),
            Err(error) => {
                record_miss();
                if should_propagate_candidate_error(&error)
                    || (self.candidate.is_alt_svc && !h3_transport::permits_tcp_fallback(&error))
                {
                    Err(error)
                } else {
                    if let Err(disposal_err) =
                        dials.wait_for_disposal::<R>(*connection_deadline).await
                        && should_propagate_candidate_error(&disposal_err)
                    {
                        return Err(disposal_err);
                    }
                    Ok(ServiceBindingTierOutcome::Failed(error))
                }
            }
        }
    }
}

impl<R: RuntimeCompletion, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    /// Attempt to establish (or reuse) an HTTP/3 connection for one RFC 9460
    /// `Quic` candidate across Additional glue, `A`/`AAAA`, and IP hints.
    pub(super) async fn try_establish_service_binding_h3_candidate(
        &self,
        context: ServiceBindingH3Context<'_, M>,
    ) -> Result<ServiceBindingH3Attempt<M>, AioductError>
    where
        M: DispatchTransportMode<R>,
    {
        let ServiceBindingH3Context {
            candidate,
            answer,
            cand_key,
            alt_match_key,
            endpoint,
            direct,
            reuse,
            allow_zero_rtt,
            alias_tls,
            excluded,
            pool_miss_recorded,
            connection_deadline,
        } = context;

        let route_guard = AltSvcRouteGuard::new(
            &self.core,
            direct.uri,
            direct.destination.authority().host(),
        );
        let dialer = H3ServiceBindingDialer {
            engine: self,
            candidate,
            cand_key,
            alt_match_key,
            route_guard,
            endpoint,
            direct,
            reuse,
            allow_zero_rtt,
            alias_tls,
            excluded,
            pool_miss_recorded,
        };
        match run_three_tier_service_binding::<R, _, _>(
            &self.core,
            answer,
            candidate,
            direct.observer,
            connection_deadline,
            dialer,
        )
        .await?
        {
            ThreeTierOutcome::Done(attempt) => Ok(attempt),
            ThreeTierOutcome::Failed {
                error,
                authoritative_target_attempted,
            } => Ok(ServiceBindingH3Attempt::Failed {
                error,
                authoritative_target_attempted,
            }),
        }
    }

    /// Send `request` on an acquired HTTP/3 connection, handling 0-RTT
    /// handshake confirmation, transparent 1-RTT recovery on early-data
    /// rejection or `425 Too Early` (RFC 8470 §5.2), `421` `Alt-Svc`
    /// eviction, `ProvenUnprocessed` replay, and `H3_VERSION_FALLBACK`.
    pub(super) async fn send_acquired_h3(
        &self,
        acquired: AcquiredH3<M>,
        mut request: Request<M::BoxBody>,
        context: SendAcquiredH3Context<'_>,
    ) -> Result<SendAcquiredH3Outcome<M>, AioductError>
    where
        M: DispatchTransportMode<R>,
    {
        let SendAcquiredH3Context {
            pool_key,
            alt_svc_match_key,
            used_alt_svc,
            opportunistic_h3,
            allow_h3_version_fallback,
            original_uri,
            replay_body,
            timeouts,
            write_timeout,
            first_byte_timeout,
            sign_stale_retries,
            body_replayability,
            replay_policy,
            attempt_observer,
            budget,
            mut retry_peers,
            mut recovery,
            capture_retry_after_receipt,
            capture_cache_request_time,
        } = context;

        // Declare `pending_zero_rtt` BEFORE `pooled` so Rust's reverse drop
        // order always drops `pooled` (releasing its `H3Lease`) before
        // `PendingZeroRttState::drop` retires the unpublished connection group.
        let mut pending_zero_rtt;
        let (mut pooled, source) = match acquired {
            AcquiredH3::Fresh(conn) => {
                pending_zero_rtt = None;
                (conn, ConnectionSource::Fresh)
            }
            AcquiredH3::FreshZeroRtt(pending) => {
                let PendingZeroRttH3 { first, state } = *pending;
                pending_zero_rtt = Some(state);
                (first, ConnectionSource::Fresh)
            }
            AcquiredH3::Reuse(conn) => {
                pending_zero_rtt = None;
                (conn, ConnectionSource::Reused)
            }
        };
        let reused = matches!(source, ConnectionSource::Reused);
        observe_connection_acquired(&pooled, source, attempt_observer);
        budget.sending(&pooled, retry_peers.take());

        let rebuild_1rtt = |saved_head: ReplayableRequestHead, deadline: DispatchDeadline| async move {
            let mut rebuilt = self
                .rebuild_request(
                    saved_head,
                    replay_body,
                    original_uri,
                    attempt_observer,
                    sign_stale_retries,
                    deadline,
                )
                .await?;
            rebuilt.extensions_mut().insert(ForbidZeroRtt);
            Ok::<_, AioductError>(rebuilt)
        };

        loop {
            let forbid_zero_rtt = request.extensions().get::<ForbidZeroRtt>().is_some();
            let saved_request = body_replayability
                .can_reproduce()
                .then(|| ReplayableRequestHead::capture(&request));
            let req_method = request.method().clone();
            let req_body_empty = request.body().is_end_stream();
            recovery.guard_h3_opening(&mut request);
            let saved_alt_used = apply_alt_used(
                &mut request,
                alt_svc_match_key.unwrap_or(&pool_key),
                used_alt_svc,
            );
            let sent_at = capture_cache_request_time
                .then(|| self.core.cache.as_ref().map(crate::cache::HttpCache::now))
                .flatten();

            let h3_handle = match &pooled.conn {
                HttpConnection::H3(h3) => h3.clone(),
                _ => unreachable!("send_acquired_h3 requires an HTTP/3 connection"),
            };

            let result = if let Some(zstate) = pending_zero_rtt.as_ref() {
                let acq_deadline = zstate.dial_deadline.acquisition_deadline();
                if !h3_handle.is_quic_connected()
                    && let Err(expired) = acq_deadline.check()
                {
                    Err(PooledSendOutcome::Failed(expired))
                } else {
                    let send_fut = self.try_send_on_pooled_connection_with_first_byte_timeout(
                        &mut pooled,
                        request,
                        original_uri.clone(),
                        write_timeout,
                        first_byte_timeout,
                    );
                    let guard_fut =
                        wait_zero_rtt_connect_timeout::<R, _>(h3_handle.clone(), acq_deadline);
                    match race_deadline(pin!(send_fut), pin!(guard_fut)).await {
                        Some(res) => res,
                        None => {
                            if let Some(clock) = first_byte_timeout {
                                clock.clear();
                            }
                            Err(PooledSendOutcome::Failed(acq_deadline.timeout_error()))
                        }
                    }
                }
            } else {
                self.try_send_on_pooled_connection_with_first_byte_timeout(
                    &mut pooled,
                    request,
                    original_uri.clone(),
                    write_timeout,
                    first_byte_timeout,
                )
                .await
            };

            let (error, original, had_pending_zero_rtt) = match result {
                Ok(mut resp) => {
                    drop(saved_alt_used);
                    let sent_in_early_data =
                        resp.extensions_mut().remove::<SentInEarlyData>().is_some();

                    if let Some(mut zstate) = pending_zero_rtt.take() {
                        // QUIC 1-RTT handshake already completed (1-RTT headers
                        // arrived), so `connect_timeout` is disarmed; bound
                        // post-handshake SETTINGS validation by the request and
                        // first-byte deadlines only.
                        let wait_deadline = timeouts.recovery_deadline(first_byte_timeout);
                        if let Err(err) = race_dispatch_deadline::<R, _, _>(
                            wait_deadline,
                            h3_handle.wait_1rtt_ready(),
                        )
                        .await
                        {
                            drop(resp);
                            drop(pooled);
                            drop(zstate);
                            return Err(err);
                        }
                        zstate.populate_tls_metadata(&mut pooled);
                        zstate.publish::<R>(&self.core, &pooled, h3_handle.is_ready());
                    }

                    //= references/rfc/rfc8470.txt#section-5.2
                    //# A 425 (Too Early) status code indicates that the server is unwilling
                    //# to risk processing a request that might be replayed.
                    //#
                    //# User agents that send a request in early data are expected to retry
                    //# the request when receiving a 425 (Too Early) response status code.  A
                    //# user agent SHOULD retry automatically, but any retries MUST NOT be
                    //# sent in early data.
                    if sent_in_early_data
                        && resp.status() == StatusCode::TOO_EARLY
                        && !forbid_zero_rtt
                        && let Some(saved_head) = saved_request
                    {
                        let retry_deadline = timeouts.recovery_deadline(first_byte_timeout);
                        let discard_outcome =
                            retry_deadline.before_dispatch(resp.discard_body()).await;
                        drop(resp);
                        drop(pooled);
                        let _ = discard_outcome?;
                        retry_deadline.check()?;
                        let rebuilt = rebuild_1rtt(saved_head, retry_deadline).await?;
                        return Ok(SendAcquiredH3Outcome::Done(DispatchOutcome::Retry(rebuilt)));
                    }

                    let cache_receipt = sent_at.map(|request_at| crate::cache::CacheReceipt {
                        request_at,
                        received_at: self
                            .core
                            .cache
                            .as_ref()
                            .map_or(request_at, crate::cache::HttpCache::now),
                        received_wall: self.core.wall_now_unix(),
                    });
                    observe_h3_alt_svc_response(
                        &self.core,
                        alt_svc_match_key.unwrap_or(&pool_key),
                        used_alt_svc,
                        &mut resp,
                    );
                    resp.set_remote_addr(pooled.remote_addr);
                    resp.set_tls_info(pooled.tls_info.clone());
                    let mut resp = self
                        .finish_response_with_receipt(
                            pool_key,
                            pooled,
                            resp,
                            &req_method,
                            req_body_empty,
                            RetryAfterReceipt::from_bool(capture_retry_after_receipt),
                        )
                        .await;
                    if let Some(receipt) = cache_receipt {
                        resp.extensions_mut().insert(receipt);
                    }
                    return Ok(SendAcquiredH3Outcome::Done(DispatchOutcome::Response(resp)));
                }
                Err(PooledSendOutcome::ZeroRttRejected) => {
                    drop(saved_alt_used);
                    let Some(mut zstate) = pending_zero_rtt.take() else {
                        return Err(PooledSendOutcome::<M::BoxBody>::ZeroRttRejected.into_error());
                    };
                    // `ZeroRttRejected` fires after `Event::Connected`, so
                    // `connect_timeout` is already disarmed; bound 1-RTT
                    // control-stream recovery by the request/first-byte budget.
                    let wait_deadline = timeouts.recovery_deadline(first_byte_timeout);
                    if let Err(err) = race_dispatch_deadline::<R, _, _>(
                        wait_deadline,
                        h3_handle.wait_1rtt_ready(),
                    )
                    .await
                    {
                        drop(pooled);
                        drop(zstate);
                        return Err(err);
                    }
                    zstate.populate_tls_metadata(&mut pooled);
                    let Some(saved_head) = saved_request else {
                        drop(pooled);
                        drop(zstate);
                        return Err(PooledSendOutcome::<M::BoxBody>::ZeroRttRejected.into_error());
                    };
                    let retry_deadline = timeouts.recovery_deadline(first_byte_timeout);
                    if let Err(err) = retry_deadline.check() {
                        drop(pooled);
                        drop(zstate);
                        return Err(err);
                    }
                    if h3_handle.is_ready()
                        && let Some(permit) = zstate.reserve_retry_permit()
                    {
                        pooled.active_stream_permit = Some(permit);
                        zstate.publish::<R>(&self.core, &pooled, true);
                        request = rebuild_1rtt(saved_head, retry_deadline).await?;
                        recovery = retry_deadline;
                        continue;
                    }
                    // Member/route was withdrawn or server closed gracefully
                    // after rejecting 0-RTT; retire unpublished and retry at
                    // 1-RTT on a fresh connection.
                    drop(pooled);
                    drop(zstate);
                    let rebuilt = rebuild_1rtt(saved_head, retry_deadline).await?;
                    return Ok(SendAcquiredH3Outcome::Done(DispatchOutcome::Retry(rebuilt)));
                }
                Err(
                    PooledSendOutcome::PreSubmitRejected { error, mut request }
                    | PooledSendOutcome::Recovered { error, mut request },
                ) => {
                    restore_alt_used(&mut request, saved_alt_used);
                    let had_pending = pending_zero_rtt.is_some();
                    (error, Some(request), had_pending)
                }
                Err(PooledSendOutcome::Failed(error)) => {
                    drop(saved_alt_used);
                    if pending_zero_rtt.is_some() && !h3_handle.is_quic_connected() {
                        let zstate = pending_zero_rtt
                            .take()
                            .unwrap_or_else(|| unreachable!("checked pending_zero_rtt.is_some()"));
                        zstate.zero_rtt_store.clear_last_addr(&zstate.zero_rtt_key);
                        let dial_deadline = zstate.dial_deadline;
                        budget.peers.record(&pooled);
                        drop(pooled);
                        drop(zstate);
                        if opportunistic_h3
                            && h3_transport::permits_tcp_fallback(&error)
                            && let Some(saved_head) = saved_request
                        {
                            let fallback_deadline = timeouts.request_deadline();
                            fallback_deadline.check()?;
                            let rebuilt = rebuild_1rtt(saved_head, fallback_deadline).await?;
                            return Ok(SendAcquiredH3Outcome::PreHandshakeFallback {
                                request: rebuilt,
                                error,
                            });
                        }
                        if !matches!(
                            error.unwrap_context(),
                            AioductError::ConnectTimeout
                                | AioductError::Timeout
                                | AioductError::ReadTimeout
                        ) && h3_transport::permits_tcp_fallback(&error)
                            && let Some(saved_head) = saved_request
                            && dial_deadline.check().is_ok()
                        {
                            let retry_deadline = timeouts.recovery_deadline(first_byte_timeout);
                            retry_deadline.check()?;
                            let mut rebuilt = rebuild_1rtt(saved_head, retry_deadline).await?;
                            rebuilt.extensions_mut().insert(dial_deadline);
                            return Ok(SendAcquiredH3Outcome::Done(DispatchOutcome::Retry(
                                rebuilt,
                            )));
                        }
                        return Err(error);
                    }
                    // 1-RTT connected before the stream/connection failed (or
                    // this was a regular 1-RTT/pooled connection); keep
                    // `pending_zero_rtt` intact until after `drop(pooled)` so
                    // drop order always releases `H3Lease` before `base`.
                    let had_pending = pending_zero_rtt.is_some();
                    (error, None, had_pending)
                }
            };

            let evidence = replay_evidence(&error);
            if HttpEngineCore::should_evict_after_send_failure(&pooled, &error) {
                pooled.retire_multiplex_transport();
            }
            let reason = match evidence {
                Some(H3ReplayEvidence::VersionFallback) if allow_h3_version_fallback => {
                    ReplayReason::VersionFallback
                }
                Some(H3ReplayEvidence::VersionFallback) => return Err(error),
                _ if original.is_some() => ReplayReason::ExactRequestRecovered,
                Some(H3ReplayEvidence::ProvenUnprocessed) => ReplayReason::ProvenUnprocessed,
                _ => return Err(error),
            };
            let claimed = match reason {
                ReplayReason::ExactRequestRecovered => {
                    budget.claim_returned(replay_policy, pooled.version())
                }
                other => budget.claim(replay_policy, other),
            };
            if !claimed {
                return Err(error);
            }
            budget.peers.record(&pooled);
            drop(pooled);
            drop(pending_zero_rtt.take());
            recovery = timeouts.recovery_deadline(first_byte_timeout);
            recovery.check()?;
            if let Some(mut original) = original {
                if had_pending_zero_rtt {
                    original.extensions_mut().insert(ForbidZeroRtt);
                }
                if reused {
                    self.core.pool.record_stale_reuse_retry();
                }
                observe_transport_retry(&error, budget.reason(), attempt_observer);
                return Ok(SendAcquiredH3Outcome::Done(DispatchOutcome::Retry(
                    *original,
                )));
            }
            let Some(saved_request) = saved_request else {
                return Err(error);
            };
            if reused {
                self.core.pool.record_stale_reuse_retry();
            }
            observe_transport_retry(&error, budget.reason(), attempt_observer);
            request = self
                .rebuild_request(
                    saved_request,
                    replay_body,
                    original_uri,
                    attempt_observer,
                    sign_stale_retries,
                    recovery,
                )
                .await?;
            if had_pending_zero_rtt {
                request.extensions_mut().insert(ForbidZeroRtt);
            }
            return Ok(SendAcquiredH3Outcome::Done(DispatchOutcome::Retry(request)));
        }
    }
}

async fn race_dispatch_deadline<R, F, T>(
    deadline: DispatchDeadline,
    future: F,
) -> Result<T, AioductError>
where
    R: RuntimeCompletion,
    F: std::future::Future<Output = Result<T, AioductError>>,
{
    deadline.check()?;
    match deadline.clock_and_end() {
        Some((clock, end)) => crate::runtime::time::RaceDeadline::<R, _>::new(clock, end, future)
            .await
            .unwrap_or_else(|| Err(deadline.timeout_error())),
        None => future.await,
    }
}

async fn wait_zero_rtt_connect_timeout<R: RuntimeCompletion, B>(
    h3: H3Connection<B>,
    deadline: DispatchDeadline,
) {
    let Some((clock, end)) = deadline.clock_and_end() else {
        return std::future::pending().await;
    };
    if h3.is_quic_connected() {
        return std::future::pending().await;
    }
    let Ok(wait) = h3.wait_quic_connected() else {
        return std::future::pending().await;
    };
    match crate::runtime::time::RaceDeadline::<R, _>::new(clock, end, wait).await {
        Some(_) => std::future::pending().await,
        None => {
            if h3.is_quic_connected() {
                std::future::pending().await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::client::AttemptTimeouts;
    use crate::mode::SendMode;

    #[test]
    fn route_loss_preserves_fresh_admission_and_the_original_connect_deadline() {
        let deadline = AttemptTimeouts::new(Some(Duration::from_secs(1)), None).start_connection();
        for (forwarded, recovered) in [(false, false), (false, true), (true, false)] {
            let mut request = Request::new(());
            if forwarded {
                request.extensions_mut().insert(FreshConnectionRequired);
            }
            let DispatchOutcome::Retry(request) =
                reroute::<(), SendMode>(request, deadline, recovered)
            else {
                panic!("route withdrawal must return the unsent request");
            };
            assert_eq!(
                request
                    .extensions()
                    .get::<FreshConnectionRequired>()
                    .is_some(),
                forwarded || recovered
            );
            let resumed = request.extensions().get::<ConnectionDeadline>().unwrap();
            assert_eq!(
                resumed.acquisition_deadline().connect_end(),
                deadline.acquisition_deadline().connect_end()
            );
        }
    }
}
