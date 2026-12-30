//! Establish a direct HTTP/3 connection or accept a warm handoff from the
//! candidate race. Only the winner of a new handshake publishes a sender.

use std::net::SocketAddr;
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri};
use http_body::Body as _;

use crate::AioductError;
use crate::ServiceBindingAnswer;
use crate::body::BoxBodySend;
use crate::h3_transport::{
    self, DialTarget, Endpoints, H3Acquisition, H3ReplayEvidence, replay_evidence,
};
use crate::observer::{
    AttemptObserver, ConnectionAcquisitionPhase, ConnectionObservationOwner, Observer,
};
use crate::pool::{
    ActiveReservation, DialCandidates, PoolKey, PooledConnection, RejectedAlias, RetryPeers,
    TcpAdmission, TcpReuse,
};
use crate::runtime::{ConnectorSend, RuntimePoll};
use crate::timeout::{FirstByte, race_deadline};
use crate::tls::{RustlsConnector, server_name_host};

use super::super::connection_lifecycle::{
    ConnectionSource, PooledSendOutcome, observe_connection_acquired, observe_transport_retry,
};
use super::super::dispatch_common::{
    ServiceBindingDialer, ServiceBindingTierOutcome, ThreeTierOutcome, apply_alt_used,
    check_candidate_deadline, observe_h3_alt_svc_response, restore_alt_used,
    run_three_tier_service_binding,
};
use super::super::replay::{ReplayReason, RequestReplayPolicy, StaleReplayBudget};
use super::super::request_replay::ReplayableRequestHead;
use super::super::service_binding::{ServiceBindingCandidate, should_propagate_candidate_error};
use super::super::{
    AttemptTimeouts, BodyReplayability, ConnectionDeadline, DispatchDeadline,
    FreshConnectionRequired, HttpEngineCore, HttpEngineSend, RetryAfterReceipt,
};
use super::{DirectRoute, DispatchOutcome};

/// A withdrawn route returns the unsent request to dispatch. Keep both the
/// acquisition deadline and any requirement to replace a failed sender.
pub(super) fn reroute<B>(
    mut request: Request<B>,
    deadline: ConnectionDeadline,
    fresh_after_pooled_recovery: bool,
) -> DispatchOutcome<B> {
    request.extensions_mut().insert(deadline);
    if fresh_after_pooled_recovery {
        request.extensions_mut().insert(FreshConnectionRequired);
    }
    DispatchOutcome::Retry(request)
}

pub(super) struct Dial<'a> {
    key: &'a PoolKey,
    endpoint: &'a Endpoints,
    server_name: &'a str,
    addrs: &'a [SocketAddr],
    advertised: bool,
    deadline: ConnectionDeadline,
    observer: Option<&'a AttemptObserver>,
}

impl DirectRoute<'_> {
    pub(super) fn prepare_h3_dial<'a>(
        &'a self,
        key: &'a PoolKey,
        endpoint: &'a Endpoints,
        addrs: &'a [SocketAddr],
        advertised: bool,
        deadline: ConnectionDeadline,
    ) -> Dial<'a> {
        //= references/rfc/rfc9460.txt#section-9.4
        //# Note that the TLS SNI (and also the HTTP "Host" or ":authority") will
        //# indicate the origin, not the TargetName.
        Dial {
            key,
            endpoint,
            server_name: server_name_host(self.destination.authority().host()),
            addrs,
            advertised,
            deadline,
            observer: self.observer,
        }
    }
}

impl HttpEngineCore<BoxBodySend> {
    pub(super) fn dial_h3<'a, R: RuntimePoll>(
        &'a self,
        dial: Dial<'a>,
        dials: &'a mut DialCandidates<PooledConnection<BoxBodySend>>,
        mut active: ActiveReservation<BoxBodySend>,
        observation: Option<ConnectionObservationOwner>,
        is_current: impl Fn() -> bool + Send + Sync + 'a,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Option<H3Acquisition>, AioductError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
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
                && self.connection_coalescing
                && self
                    .tls
                    .as_ref()
                    .is_some_and(|tls| tls.can_verify_coalesced());
            let result = {
                let connect = h3_transport::connect_h3_addrs::<R>(
                    dial.endpoint,
                    dials,
                    &mut active,
                    DialTarget {
                        addrs: dial.addrs,
                        server_name: dial.server_name,
                        is_current,
                        deadline: dial.deadline.acquisition_deadline(),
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
            let connected = result?;
            let Some(H3Acquisition::Fresh(mut pooled)) = connected else {
                return Ok(connected);
            };
            pooled.alternative_service = dial.advertised;
            self.pool
                .attach_active_reservation(&mut pooled, &mut active);
            let (first, notify) = self.share_multiplex(dial.key, pooled, !self.no_connection_reuse);
            active.established(&first);
            R::spawn_send(notify);
            if !self.no_connection_reuse {
                self.pool.ensure_reaper::<R>();
            }
            Ok(Some(H3Acquisition::Fresh(first)))
        })
    }
}

/// Outcome of attempting to establish (or reuse) one QUIC RFC 9460 candidate.
pub(super) enum ServiceBindingH3Attempt {
    Fresh(Box<PooledConnection<BoxBodySend>>),
    Reused(Box<PooledConnection<BoxBodySend>>),
    Reroute,
    Failed {
        error: AioductError,
        authoritative_target_attempted: bool,
    },
}

/// Inputs for attempting one `Quic` [`ServiceBindingCandidate`] via
/// [`HttpEngineSend::try_establish_service_binding_h3_candidate`].
pub(super) struct ServiceBindingH3Context<'a> {
    pub(super) candidate: &'a ServiceBindingCandidate,
    pub(super) answer: &'a ServiceBindingAnswer,
    pub(super) cand_key: &'a PoolKey,
    pub(super) alt_match_key: Option<&'a PoolKey>,
    pub(super) endpoint: &'a Endpoints,
    pub(super) direct: &'a DirectRoute<'a>,
    pub(super) reuse: bool,
    pub(super) alias_tls: Option<&'a RustlsConnector>,
    pub(super) excluded: Option<&'a RejectedAlias>,
    pub(super) pool_miss_recorded: &'a mut bool,
    pub(super) connection_deadline: &'a mut ConnectionDeadline,
}

/// Inputs for sending a request over an acquired HTTP/3 connection via
/// [`HttpEngineSend::send_acquired_h3`].
pub(super) struct SendAcquiredH3Context<'a> {
    pub(super) pool_key: PoolKey,
    pub(super) alt_svc_match_key: Option<&'a PoolKey>,
    pub(super) used_alt_svc: bool,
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

struct H3ServiceBindingDialer<'a, R, C, O> {
    engine: &'a HttpEngineSend<R, C, O>,
    candidate: &'a ServiceBindingCandidate,
    cand_key: &'a PoolKey,
    alt_match_key: Option<&'a PoolKey>,
    endpoint: &'a Endpoints,
    direct: &'a DirectRoute<'a>,
    reuse: bool,
    alias_tls: Option<&'a RustlsConnector>,
    excluded: Option<&'a RejectedAlias>,
    pool_miss_recorded: &'a mut bool,
}

impl<R: RuntimePoll, C: ConnectorSend, O: Observer> H3ServiceBindingDialer<'_, R, C, O> {
    fn route_is_current(&self) -> bool {
        if self.candidate.is_alt_svc
            && let Some(match_key) = self.alt_match_key
        {
            if self.engine.core.proxy.is_some() || self.engine.core.proxy_chain.is_some() {
                let uri = self.direct.uri;
                let origin_host = self.direct.destination.authority().host();
                self.engine
                    .core
                    .alt_svc_cache
                    .still_selects_if(match_key, true, |host, port| {
                        self.engine
                            .core
                            .alt_svc_target_is_direct(uri, origin_host, host, port)
                    })
            } else {
                self.engine
                    .core
                    .alt_svc_cache
                    .still_selects(match_key, true)
            }
        } else {
            true
        }
    }
}

impl<R, C, O> ServiceBindingDialer<R> for H3ServiceBindingDialer<'_, R, C, O>
where
    R: RuntimePoll,
    C: ConnectorSend,
    O: Observer,
{
    type Outcome = ServiceBindingH3Attempt;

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
        } else if matches!(self.endpoint, Endpoints::Shared(_)) {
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
        let dial = self.direct.prepare_h3_dial(
            self.cand_key,
            self.endpoint,
            &addrs,
            self.candidate.is_alt_svc,
            *connection_deadline,
        );
        let outcome = {
            let connect =
                self.engine
                    .core
                    .dial_h3::<R>(dial, &mut dials, active, observation, || {
                        self.route_is_current()
                    });
            pin!(connect).await
        };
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
            Ok(Some(H3Acquisition::Fresh(conn))) => {
                record_miss();
                Ok(ServiceBindingTierOutcome::Done(
                    ServiceBindingH3Attempt::Fresh(Box::new(conn)),
                ))
            }
            Ok(Some(H3Acquisition::Reuse(conn))) => Ok(ServiceBindingTierOutcome::Done(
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

impl<R: RuntimePoll, C: ConnectorSend, O: Observer> HttpEngineSend<R, C, O> {
    /// Attempt to establish (or reuse) an HTTP/3 connection for one RFC 9460
    /// `Quic` candidate across Additional glue, `A`/`AAAA`, and IP hints.
    pub(super) fn try_establish_service_binding_h3_candidate<'a>(
        &'a self,
        context: ServiceBindingH3Context<'a>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<ServiceBindingH3Attempt, AioductError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let ServiceBindingH3Context {
                candidate,
                answer,
                cand_key,
                alt_match_key,
                endpoint,
                direct,
                reuse,
                alias_tls,
                excluded,
                pool_miss_recorded,
                connection_deadline,
            } = context;

            let dialer = H3ServiceBindingDialer {
                engine: self,
                candidate,
                cand_key,
                alt_match_key,
                endpoint,
                direct,
                reuse,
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
        })
    }

    /// Send `request` on an acquired HTTP/3 connection, handling 421 `Alt-Svc`
    /// eviction, `ProvenUnprocessed` replay, and `H3_VERSION_FALLBACK`.
    pub(super) fn send_acquired_h3<'a>(
        &'a self,
        acquired: H3Acquisition,
        mut request: Request<BoxBodySend>,
        context: SendAcquiredH3Context<'a>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<DispatchOutcome<BoxBodySend>, AioductError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let SendAcquiredH3Context {
                pool_key,
                alt_svc_match_key,
                used_alt_svc,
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
                retry_peers,
                mut recovery,
                capture_retry_after_receipt,
                capture_cache_request_time,
            } = context;

            let (mut pooled, source) = match acquired {
                H3Acquisition::Fresh(conn) => (conn, ConnectionSource::Fresh),
                H3Acquisition::Reuse(conn) => (conn, ConnectionSource::Reused),
            };
            let reused = matches!(source, ConnectionSource::Reused);
            let saved_request = body_replayability
                .can_reproduce()
                .then(|| ReplayableRequestHead::capture(&request));
            let req_method = request.method().clone();
            let req_body_empty = request.body().is_end_stream();
            observe_connection_acquired(&pooled, source, attempt_observer);
            recovery.guard_h3_opening(&mut request);
            let saved_alt_used = apply_alt_used(
                &mut request,
                alt_svc_match_key.unwrap_or(&pool_key),
                used_alt_svc,
            );
            budget.sending(&pooled, retry_peers);
            let sent_at = capture_cache_request_time
                .then(|| self.core.cache.as_ref().map(crate::cache::HttpCache::now))
                .flatten();
            let result = self
                .try_send_on_pooled_connection_with_first_byte_timeout(
                    &mut pooled,
                    request,
                    original_uri.clone(),
                    write_timeout,
                    first_byte_timeout,
                )
                .await;

            let (error, original) = match result {
                Ok(mut resp) => {
                    drop(saved_alt_used);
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
                    return Ok(DispatchOutcome::Response(resp));
                }
                Err(
                    PooledSendOutcome::PreSubmitRejected { error, mut request }
                    | PooledSendOutcome::Recovered { error, mut request },
                ) => {
                    restore_alt_used(&mut request, saved_alt_used);
                    (error, Some(request))
                }
                Err(PooledSendOutcome::Failed(error)) => {
                    drop(saved_alt_used);
                    (error, None)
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
            recovery = timeouts.recovery_deadline(first_byte_timeout);
            recovery.check()?;
            if let Some(original) = original {
                if reused {
                    self.core.pool.record_stale_reuse_retry();
                }
                observe_transport_retry(&error, budget.reason(), attempt_observer);
                return Ok(DispatchOutcome::Retry(*original));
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
            Ok(DispatchOutcome::Retry(request))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::client::AttemptTimeouts;

    #[test]
    fn route_loss_preserves_fresh_admission_and_the_original_connect_deadline() {
        let deadline = AttemptTimeouts::new(Some(Duration::from_secs(1)), None).start_connection();
        for (forwarded, recovered) in [(false, false), (false, true), (true, false)] {
            let mut request = Request::new(());
            if forwarded {
                request.extensions_mut().insert(FreshConnectionRequired);
            }
            let DispatchOutcome::Retry(request) = reroute(request, deadline, recovered) else {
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
