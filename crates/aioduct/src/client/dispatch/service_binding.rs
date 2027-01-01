//! Unified orchestration across `SendMode` and `LocalMode` for RFC 9460 `HTTPS`
//! service-binding resolution, RFC 9460 §5.1 warm connection reuse, RFC 9460
//! §9.3 `Alt-Svc` consistency reconciliation, and priority-ordered QUIC /
//! TLS-over-TCP candidate failover.

use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri, Version};

use crate::ServiceBindingAnswer;
use crate::error::AioductError;
#[cfg(feature = "http3")]
use crate::error::{HttpProtocolError, HttpProtocolVersion};
#[cfg(feature = "http3")]
use crate::http_field::is_ip_literal;
use crate::mode::ExecutionMode;
use crate::observer::AttemptObserver;
#[cfg(feature = "http3")]
use crate::pool::canonical_host;
use crate::pool::{
    ConnectionPool, PoolKey, PooledConnection, ProtocolHint, RejectedAlias, RetryPeers, TcpReuse,
};
use crate::runtime::RuntimeCompletion;
use crate::timeout::FirstByte;
use crate::tls::RustlsConnector;

use super::super::connect_protocol::ConnectProtocolMode;
use super::super::connection_lifecycle::{
    DispatchOutcome, observe_pool_lookup_result, observe_pool_lookup_start,
};
use super::super::direct::DirectRoute;
use super::super::dispatch_common::{
    DispatchTransportMode, PooledServiceBindingContext, PooledServiceBindingOutcome,
    ServiceBindingDispatchState, ServiceBindingReacquire, SingleTcpCandidateContext,
    SingleTcpCandidateOutcome,
};
use super::super::proxy_connect::ProxyMode;
#[cfg(feature = "http3")]
use super::super::replay::{BodyReplayability, request_eligible_for_h3_zero_rtt};
use super::super::replay::{RequestReplayPolicy, StaleReplayBudget};
use super::super::resolve::ServiceBindingLookupOutcome;
#[cfg(feature = "http3")]
use super::super::service_binding::{
    AltSvcHttpsDecision, CanonicalEndpoint, plan_alt_svc_h3_candidates,
    request_allows_opportunistic_h3,
};
use super::super::service_binding::{
    ServiceBindingCandidate, ServiceBindingHttp3Mode, ServiceBindingTransport, client_alpn_support,
    plan_https_candidates,
};
use super::super::{AttemptTimeouts, HttpEngineInner};
#[cfg(feature = "http3")]
use super::h3::{
    AcquiredH3, SendAcquiredH3Context, SendAcquiredH3Outcome, ServiceBindingH3Attempt,
    ServiceBindingH3Context, reroute,
};

/// Metadata describing the active `Alt-Svc` alternative authority during
/// RFC 9460 §9.3 reconciliation.
#[cfg(feature = "http3")]
#[derive(Clone, Copy)]
struct AltSvcTarget<'a> {
    match_key: &'a PoolKey,
    host: &'a str,
    port: u16,
}

/// Borrowed inputs for [`HttpEngineInner::try_dispatch_https_service_binding`].
pub(super) struct ServiceBindingContext<'a> {
    pub(super) base_pool_key: &'a PoolKey,
    pub(super) direct: &'a DirectRoute<'a>,
    pub(super) effective_protocol: ProtocolHint,
    pub(super) version_fallback: bool,
    #[cfg(feature = "http3")]
    pub(super) h3_alt_svc: Option<&'a (Option<String>, u16)>,
    #[cfg(feature = "http3")]
    pub(super) prior_failed_quic: Option<CanonicalEndpoint>,
    #[cfg(feature = "http3")]
    pub(super) prior_quic_budget_exhausted: bool,
    pub(super) can_use_pooled_connection: bool,
    pub(super) can_stale_retry: bool,
    pub(super) replay_policy: RequestReplayPolicy,
    #[cfg(feature = "http3")]
    pub(super) body_replayability: BodyReplayability,
    pub(super) original_uri: &'a Uri,
    pub(super) replay_body: Option<&'a Bytes>,
    pub(super) timeouts: AttemptTimeouts,
    pub(super) write_timeout: Option<Duration>,
    pub(super) first_byte_timeout: Option<&'a FirstByte>,
    pub(super) sign_stale_retries: bool,
    pub(super) attempt_observer: Option<&'a AttemptObserver>,
    pub(super) budget: &'a mut StaleReplayBudget,
    pub(super) retry_peers: Option<&'a mut RetryPeers>,
    pub(super) capture_retry_after_receipt: bool,
    pub(super) capture_cache_request_time: bool,
    pub(super) alias_tls: Option<&'a RustlsConnector>,
    pub(super) excluded: Option<&'a RejectedAlias>,
}

/// Outcome of consulting `HTTPS` service-binding records.
pub(super) enum ServiceBindingOutcome<M: ExecutionMode> {
    /// Service binding completed the request (response, retry, reroute, or H2 recovery).
    Done(Box<DispatchOutcome<M::BoxBody, M>>),
    /// Proceed with the ordinary non-SVCB (or unmodified `Alt-Svc`) path.
    FallbackToOrdinary {
        request: Request<M::BoxBody>,
        clear_h3_alt_svc: bool,
        #[cfg(feature = "http3")]
        skip_direct_h3: bool,
    },
}

struct CandidateDispatchExhausted<M: ExecutionMode> {
    request: Request<M::BoxBody>,
    origin_h3_err: Option<AioductError>,
    origin_tcp_err: Option<AioductError>,
    #[cfg(feature = "http3")]
    quic_connect_budget_exhausted: bool,
    #[cfg(feature = "http3")]
    granted_tcp_budget_reset: bool,
    #[cfg(feature = "http3")]
    alt_svc_err: Option<AioductError>,
    #[cfg(feature = "http3")]
    failed_quic_endpoints: Vec<CanonicalEndpoint>,
}

#[cfg(feature = "http3")]
struct CandidateDropAltSvc<M: ExecutionMode> {
    request: Request<M::BoxBody>,
    failed_quic: CanonicalEndpoint,
}

enum CandidateDispatchOutcome<M: ExecutionMode> {
    Done(Box<DispatchOutcome<M::BoxBody, M>>),
    /// Stale pooled `Alt-Svc` connection requested clearing `Alt-Svc` and
    /// falling back to the origin route.
    #[cfg(feature = "http3")]
    DropAltSvc(Box<CandidateDropAltSvc<M>>),
    Exhausted(Box<CandidateDispatchExhausted<M>>),
}

fn checkout_tcp_candidate<B: 'static>(
    pool: &ConnectionPool<B>,
    key: &PoolKey,
    version_fallback: bool,
) -> Option<PooledConnection<B>> {
    let auto_h1_owner = version_fallback.then(|| key.auto_h1_owner());
    let reuse_mode = match &auto_h1_owner {
        Some(owner) => TcpReuse::Http1Fallback(owner),
        None => TcpReuse::from(true),
    };
    pool.checkout_tcp(key, reuse_mode)
}

impl<R: RuntimeCompletion, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    pub(super) async fn try_dispatch_https_service_binding(
        &self,
        #[cfg(feature = "http3")] mut request: Request<M::BoxBody>,
        #[cfg(not(feature = "http3"))] request: Request<M::BoxBody>,
        state: &mut ServiceBindingDispatchState,
        mut context: ServiceBindingContext<'_>,
    ) -> Result<ServiceBindingOutcome<M>, AioductError>
    where
        M: DispatchTransportMode<R>
            + ProxyMode<R, C>
            + ConnectProtocolMode<R, M::Stream>
            + ConnectProtocolMode<R, M::ProxyStream>,
    {
        let authority = context.direct.destination.authority();
        let origin_host = authority.host();
        let origin_port = context.direct.destination.effective_port();
        #[cfg(feature = "http3")]
        let opp_h3_allowed = context.effective_protocol == ProtocolHint::Http3
            || self.core.h3_mode.is_strict()
            || request_allows_opportunistic_h3(request.method(), request.uri(), request.headers());
        #[cfg(feature = "http3")]
        let mut clear_h3_alt_svc = !opp_h3_allowed;
        #[cfg(not(feature = "http3"))]
        let clear_h3_alt_svc = false;
        #[cfg(feature = "http3")]
        let mut cached_origin_answer: Option<ServiceBindingAnswer> = None;
        #[cfg(not(feature = "http3"))]
        let cached_origin_answer: Option<ServiceBindingAnswer> = None;
        #[cfg(feature = "http3")]
        let mut failed_quic_endpoints: Vec<CanonicalEndpoint> =
            context.prior_failed_quic.take().into_iter().collect();
        #[cfg(feature = "http3")]
        let mut alt_svc_quic_timed_out = context.prior_quic_budget_exhausted;
        #[cfg(feature = "http3")]
        let strict_h3 = context.effective_protocol == ProtocolHint::Http3
            || (context.effective_protocol == ProtocolHint::Auto && self.core.h3_mode.is_strict());
        #[cfg(not(feature = "http3"))]
        let strict_h3 = false;

        // RFC 9460 §9.3: reconcile cached `Alt-Svc` with the alt-authority's
        // `HTTPS` service binding before consulting the origin's `HTTPS` RR.
        #[cfg(feature = "http3")]
        if self.core.h3_mode.is_enabled()
            && opp_h3_allowed
            && matches!(
                context.effective_protocol,
                ProtocolHint::Auto | ProtocolHint::Http3
            )
            && let Some((alt_host_opt, alt_port)) = context.h3_alt_svc
        {
            let alt_host = alt_host_opt.as_deref().unwrap_or(origin_host);
            if is_ip_literal(alt_host) {
                return Ok(ServiceBindingOutcome::FallbackToOrdinary {
                    request,
                    clear_h3_alt_svc: false,
                    skip_direct_h3: false,
                });
            }

            let opportunistic_alt_svc = context.effective_protocol == ProtocolHint::Auto
                && self.core.h3_mode.permits_opportunistic_tcp_fallback();
            let alt_answer = match self
                .core
                .resolve_https_service_binding::<R>(
                    alt_host,
                    *alt_port,
                    state.connection_deadline,
                    context.attempt_observer,
                )
                .await?
            {
                ServiceBindingLookupOutcome::Answer(answer) => Some(answer),
                ServiceBindingLookupOutcome::None => {
                    return Ok(ServiceBindingOutcome::FallbackToOrdinary {
                        request,
                        clear_h3_alt_svc: false,
                        skip_direct_h3: false,
                    });
                }
                ServiceBindingLookupOutcome::ConnectTimeoutFallbackEligible => {
                    if opportunistic_alt_svc {
                        // RFC 7838 §2.4 / RFC 9460 §9.3: plaintext `Alt-Svc`
                        // HTTPS lookup timed out within `connect_timeout`;
                        // reset connect budget bounded by request `timeout` and
                        // fall back to origin behavior.
                        state.connection_deadline.request.check()?;
                        state.connection_deadline =
                            context.timeouts.start_connection_for(state.recovery);
                        clear_h3_alt_svc = true;
                        None
                    } else {
                        return Err(AioductError::ConnectTimeout);
                    }
                }
            };

            if let Some(alt_answer) = alt_answer {
                let same_as_origin = *alt_port == origin_port
                    && canonical_host(alt_host) == canonical_host(origin_host);
                match plan_alt_svc_h3_candidates(alt_host, *alt_port, &alt_answer) {
                    AltSvcHttpsDecision::UseUnmodifiedAltSvc => {
                        return Ok(ServiceBindingOutcome::FallbackToOrdinary {
                            request,
                            clear_h3_alt_svc: false,
                            skip_direct_h3: false,
                        });
                    }
                    AltSvcHttpsDecision::Inconsistent => {
                        // RFC 9460 §9.3: alt-authority's HTTPS RR does not support
                        // `h3`; fall back to non-Alt-Svc origin behavior.
                        clear_h3_alt_svc = true;
                        if same_as_origin {
                            cached_origin_answer = Some(alt_answer);
                        }
                    }
                    AltSvcHttpsDecision::Candidates(alt_cands) => {
                        let mut alt_svc_match_key = context.base_pool_key.clone();
                        alt_svc_match_key.select_h3_endpoint(authority, context.h3_alt_svc);
                        match Box::pin(self.dispatch_service_binding_candidates(
                            request,
                            state,
                            &mut context,
                            &alt_answer,
                            &alt_cands,
                            Some(AltSvcTarget {
                                match_key: &alt_svc_match_key,
                                host: alt_host,
                                port: *alt_port,
                            }),
                            alt_svc_quic_timed_out,
                        ))
                        .await?
                        {
                            CandidateDispatchOutcome::Done(outcome) => {
                                return Ok(ServiceBindingOutcome::Done(outcome));
                            }
                            CandidateDispatchOutcome::DropAltSvc(drop_alt) => {
                                let CandidateDropAltSvc {
                                    request: next_request,
                                    failed_quic,
                                } = *drop_alt;
                                request = next_request;
                                failed_quic_endpoints.push(failed_quic);
                                clear_h3_alt_svc = true;
                                if same_as_origin {
                                    cached_origin_answer = Some(alt_answer);
                                }
                            }
                            CandidateDispatchOutcome::Exhausted(exhausted) => {
                                let CandidateDispatchExhausted {
                                    request: next_request,
                                    alt_svc_err,
                                    quic_connect_budget_exhausted,
                                    failed_quic_endpoints: stage_failed_quic,
                                    ..
                                } = *exhausted;
                                request = next_request;
                                failed_quic_endpoints.extend(stage_failed_quic);
                                if opportunistic_alt_svc {
                                    // RFC 9460 §9.3: fall back to non-Alt-Svc
                                    // connection behavior (origin HTTPS RR / TCP),
                                    // giving fallback acquisition its own connect
                                    // deadline bounded by the request deadline.
                                    state.connection_deadline.request.check()?;
                                    state.connection_deadline =
                                        context.timeouts.start_connection_for(state.recovery);
                                    alt_svc_quic_timed_out |= quic_connect_budget_exhausted;
                                    clear_h3_alt_svc = true;
                                    if same_as_origin {
                                        cached_origin_answer = Some(alt_answer);
                                    }
                                } else if let Some(err) = alt_svc_err {
                                    return Err(err);
                                } else {
                                    state.connection_deadline.check()?;
                                    return Ok(ServiceBindingOutcome::FallbackToOrdinary {
                                        request,
                                        clear_h3_alt_svc: false,
                                        skip_direct_h3: false,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        #[cfg(feature = "http3")]
        let origin_quic_already_failed = failed_quic_endpoints
            .iter()
            .any(|ep| ep.port == origin_port && ep.host == canonical_host(origin_host));

        // Consult the origin's `HTTPS` service binding record.
        let origin_answer = match cached_origin_answer {
            Some(answer) => Some(answer),
            None => match self
                .core
                .resolve_https_service_binding::<R>(
                    origin_host,
                    origin_port,
                    state.connection_deadline,
                    context.attempt_observer,
                )
                .await?
            {
                ServiceBindingLookupOutcome::Answer(answer) => Some(answer),
                ServiceBindingLookupOutcome::None => None,
                ServiceBindingLookupOutcome::ConnectTimeoutFallbackEligible => {
                    return Err(AioductError::ConnectTimeout);
                }
            },
        };
        let Some(origin_answer) = origin_answer else {
            return Ok(ServiceBindingOutcome::FallbackToOrdinary {
                request,
                clear_h3_alt_svc,
                #[cfg(feature = "http3")]
                skip_direct_h3: !strict_h3
                    && (origin_quic_already_failed || alt_svc_quic_timed_out),
            });
        };

        #[cfg(feature = "http3")]
        let h3_mode = if opp_h3_allowed {
            match self.core.h3_mode {
                crate::http3::Http3Mode::Disabled => ServiceBindingHttp3Mode::Disabled,
                crate::http3::Http3Mode::AltSvc | crate::http3::Http3Mode::Prefer => {
                    ServiceBindingHttp3Mode::Opportunistic
                }
                crate::http3::Http3Mode::Strict => ServiceBindingHttp3Mode::Strict,
            }
        } else {
            ServiceBindingHttp3Mode::Disabled
        };
        #[cfg(not(feature = "http3"))]
        let h3_mode = ServiceBindingHttp3Mode::Disabled;

        let alpn_support = client_alpn_support(
            context.effective_protocol,
            h3_mode,
            self.core.tls_alpn_protocols(),
        );
        #[cfg(feature = "http3")]
        let alias_prefers_quic = opp_h3_allowed
            && self.core.h3_mode.is_enabled()
            && (context.effective_protocol == ProtocolHint::Http3
                || (context.effective_protocol == ProtocolHint::Auto
                    && self.core.h3_mode.attempts_direct_h3()));
        #[cfg(not(feature = "http3"))]
        let alias_prefers_quic = false;
        #[cfg(feature = "http3")]
        let mut candidates = plan_https_candidates(
            &origin_answer,
            origin_port,
            alpn_support,
            alias_prefers_quic,
        );
        #[cfg(not(feature = "http3"))]
        let candidates = plan_https_candidates(
            &origin_answer,
            origin_port,
            alpn_support,
            alias_prefers_quic,
        );

        // Skip any QUIC endpoint that already failed during `Alt-Svc` handling
        // so opportunistic fallback does not stall twice on the same dead peer.
        #[cfg(feature = "http3")]
        if !failed_quic_endpoints.is_empty() {
            candidates.retain(|cand| {
                !(cand.transport == ServiceBindingTransport::Quic
                    && failed_quic_endpoints
                        .iter()
                        .any(|ep| ep.matches_candidate(cand)))
            });
        }

        if candidates.is_empty() {
            return Ok(ServiceBindingOutcome::FallbackToOrdinary {
                request,
                clear_h3_alt_svc,
                #[cfg(feature = "http3")]
                skip_direct_h3: !strict_h3
                    && (origin_quic_already_failed || alt_svc_quic_timed_out),
            });
        }

        match Box::pin(self.dispatch_service_binding_candidates(
            request,
            state,
            &mut context,
            &origin_answer,
            &candidates,
            #[cfg(feature = "http3")]
            None,
            #[cfg(feature = "http3")]
            alt_svc_quic_timed_out,
        ))
        .await?
        {
            CandidateDispatchOutcome::Done(outcome) => Ok(ServiceBindingOutcome::Done(outcome)),
            #[cfg(feature = "http3")]
            CandidateDispatchOutcome::DropAltSvc(drop_alt) => {
                Ok(ServiceBindingOutcome::FallbackToOrdinary {
                    request: drop_alt.request,
                    clear_h3_alt_svc: true,
                    skip_direct_h3: !strict_h3,
                })
            }
            CandidateDispatchOutcome::Exhausted(exhausted) => {
                let CandidateDispatchExhausted {
                    request,
                    origin_h3_err,
                    origin_tcp_err,
                    #[cfg(feature = "http3")]
                    quic_connect_budget_exhausted,
                    #[cfg(feature = "http3")]
                    granted_tcp_budget_reset,
                    #[cfg(feature = "http3")]
                        failed_quic_endpoints: stage_failed_quic,
                    ..
                } = *exhausted;
                #[cfg(feature = "http3")]
                failed_quic_endpoints.extend(stage_failed_quic);
                #[cfg(feature = "http3")]
                let origin_quic_failed = failed_quic_endpoints
                    .iter()
                    .any(|ep| ep.port == origin_port && ep.host == canonical_host(origin_host));
                let origin_err = if strict_h3 {
                    origin_h3_err
                } else {
                    origin_tcp_err
                };
                if let Some(err) = origin_err {
                    return Err(err);
                }
                #[cfg(feature = "http3")]
                let can_reset_quic_connect_budget =
                    !strict_h3 && quic_connect_budget_exhausted && !granted_tcp_budget_reset;
                #[cfg(not(feature = "http3"))]
                let can_reset_quic_connect_budget = false;
                if can_reset_quic_connect_budget {
                    // Opportunistic QUIC fallback to non-SVCB TCP gets at most
                    // one fresh connect deadline bounded by the remaining
                    // request budget.
                    state.connection_deadline.request.check()?;
                    state.connection_deadline =
                        context.timeouts.start_connection_for(state.recovery);
                } else {
                    state.connection_deadline.check()?;
                }
                Ok(ServiceBindingOutcome::FallbackToOrdinary {
                    request,
                    clear_h3_alt_svc: true,
                    #[cfg(feature = "http3")]
                    skip_direct_h3: !strict_h3
                        && (origin_quic_failed || quic_connect_budget_exhausted),
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_service_binding_candidates<'a, 'ctx>(
        &'a self,
        mut request: Request<M::BoxBody>,
        state: &'a mut ServiceBindingDispatchState,
        context: &'a mut ServiceBindingContext<'ctx>,
        answer: &'a ServiceBindingAnswer,
        candidates: &'a [ServiceBindingCandidate],
        #[cfg(feature = "http3")] alt_svc_target: Option<AltSvcTarget<'a>>,
        #[cfg(feature = "http3")] initial_quic_connect_budget_exhausted: bool,
    ) -> Result<CandidateDispatchOutcome<M>, AioductError>
    where
        M: DispatchTransportMode<R>
            + ProxyMode<R, C>
            + ConnectProtocolMode<R, M::Stream>
            + ConnectProtocolMode<R, M::ProxyStream>,
    {
        let origin_host = context.direct.destination.authority().host();
        #[cfg(feature = "http3")]
        let origin_port = context.direct.destination.effective_port();

        #[cfg(feature = "http3")]
        let strict_h3 = self.core.h3_mode.is_strict();
        #[cfg(not(feature = "http3"))]
        let strict_h3 = false;

        let opportunistic_quic = context.effective_protocol == ProtocolHint::Auto && !strict_h3;
        let allow_opportunistic_h3_fallback =
            opportunistic_quic && request.version() == Version::HTTP_11;

        // RFC 9460 §5.1: scan planned candidates in priority order for a warm
        // consistent pooled connection before dialing a new transport.
        //= references/rfc/rfc9460.txt#section-5.1
        //# A SVCB record is consistent with a connection if the client would
        //# attempt an equivalent connection when making use of that record.  If
        //# a SVCB record is consistent with an active or in-progress connection
        //# C, the client MAY prefer that record and use C as its connection.
        let initial_reuse = context.can_use_pooled_connection && !state.fresh_after_pooled_recovery;
        let observe_lookup = !state.pool_lookup_observed;
        if observe_lookup {
            observe_pool_lookup_start(initial_reuse, context.attempt_observer);
        }
        let mut warm_hit = None;
        if initial_reuse {
            for cand in candidates {
                let cand_key = cand.pool_key(context.base_pool_key);
                let checked_out = match cand.transport {
                    ServiceBindingTransport::Quic => {
                        #[cfg(feature = "http3")]
                        {
                            self.core.pool.checkout_h3(&cand_key)
                        }
                        #[cfg(not(feature = "http3"))]
                        {
                            None
                        }
                    }
                    ServiceBindingTransport::TlsOverTcp => {
                        checkout_tcp_candidate(&self.core.pool, &cand_key, context.version_fallback)
                    }
                };
                if let Some(conn) = checked_out {
                    warm_hit = Some((cand, cand_key, conn));
                    break;
                }
            }
        }
        if observe_lookup {
            observe_pool_lookup_result(initial_reuse, warm_hit.is_some(), context.attempt_observer);
            state.pool_lookup_observed = true;
        }

        if let Some((cand, cand_key, conn)) = warm_hit {
            let is_h3 = cand.transport == ServiceBindingTransport::Quic;
            #[cfg(feature = "http3")]
            let alt_match_key = alt_svc_target.map(|target| target.match_key);
            #[cfg(not(feature = "http3"))]
            let alt_match_key: Option<&PoolKey> = None;

            #[cfg(feature = "http3")]
            let reacquire = if is_h3 {
                ServiceBindingReacquire::H3
            } else {
                ServiceBindingReacquire::Tcp {
                    version_fallback: context.version_fallback,
                }
            };
            #[cfg(not(feature = "http3"))]
            let reacquire = ServiceBindingReacquire::Tcp {
                version_fallback: context.version_fallback,
            };

            match Box::pin(self.dispatch_pooled_service_binding(
                cand_key,
                conn,
                request,
                state,
                PooledServiceBindingContext {
                    original_uri: context.original_uri,
                    host: origin_host,
                    replay_body: context.replay_body,
                    timeouts: context.timeouts,
                    write_timeout: context.write_timeout,
                    first_byte_timeout: context.first_byte_timeout,
                    sign_stale_retries: context.sign_stale_retries,
                    replay_policy: context.replay_policy,
                    can_stale_retry: context.can_stale_retry,
                    can_use_pooled_connection: context.can_use_pooled_connection,
                    allow_h3_version_fallback: is_h3 && allow_opportunistic_h3_fallback,
                    h3_advertised: cand.is_alt_svc,
                    alt_svc_match_key: cand.is_alt_svc.then_some(alt_match_key).flatten(),
                    reacquire,
                    attempt_observer: context.attempt_observer,
                    budget: context.budget,
                    retry_peers: context.retry_peers.as_deref_mut(),
                    capture_retry_after_receipt: context.capture_retry_after_receipt,
                    capture_cache_request_time: context.capture_cache_request_time,
                },
            ))
            .await?
            {
                PooledServiceBindingOutcome::Done(outcome) => {
                    return Ok(CandidateDispatchOutcome::Done(outcome));
                }
                PooledServiceBindingOutcome::NeedFresh {
                    request: next_request,
                    clear_h3_alt_svc,
                } => {
                    #[cfg(feature = "http3")]
                    if clear_h3_alt_svc && alt_svc_target.is_some() {
                        return Ok(CandidateDispatchOutcome::DropAltSvc(Box::new(
                            CandidateDropAltSvc {
                                request: next_request,
                                failed_quic: CanonicalEndpoint::new(
                                    &cand.canonical_host,
                                    cand.port,
                                ),
                            },
                        )));
                    }
                    #[cfg(not(feature = "http3"))]
                    let _ = clear_h3_alt_svc;
                    request = next_request;
                }
            }
        }

        #[cfg(feature = "http3")]
        let mut quic_connect_budget_exhausted = initial_quic_connect_budget_exhausted;
        #[cfg(feature = "http3")]
        let mut granted_tcp_budget_reset = initial_quic_connect_budget_exhausted;
        #[cfg(feature = "http3")]
        let mut failed_quic_endpoints: Vec<CanonicalEndpoint> = Vec::new();
        #[cfg(feature = "http3")]
        let mut origin_h3_err: Option<AioductError> = None;
        #[cfg(not(feature = "http3"))]
        let origin_h3_err: Option<AioductError> = None;
        let mut origin_tcp_err: Option<AioductError> = None;
        #[cfg(feature = "http3")]
        let mut alt_svc_err: Option<AioductError> = None;

        #[cfg(feature = "http3")]
        let total_candidates = candidates.len();
        'candidates: for (cand_idx, cand) in candidates.iter().enumerate() {
            #[cfg(feature = "http3")]
            let has_more_candidates = cand_idx + 1 < total_candidates;
            #[cfg(not(feature = "http3"))]
            let _ = cand_idx;
            let cand_key = cand.pool_key(context.base_pool_key);
            #[cfg(feature = "http3")]
            let mut reuse = context.can_use_pooled_connection && !state.fresh_after_pooled_recovery;

            match cand.transport {
                ServiceBindingTransport::Quic => {
                    #[cfg(feature = "http3")]
                    if let Some(endpoint) = &self.h3_endpoint {
                        // Once opportunistic QUIC has already hit a connect
                        // timeout, skip further lower-priority QUIC candidates
                        // so interleaved UDP blackholes cannot multiply
                        // `connect_timeout` across the candidate list.
                        if opportunistic_quic && quic_connect_budget_exhausted {
                            continue;
                        }
                        if state.connection_deadline.check().is_err() {
                            break 'candidates;
                        }
                        let alt_match_key = alt_svc_target.map(|target| target.match_key);

                        loop {
                            let allow_zero_rtt = request_eligible_for_h3_zero_rtt(
                                &request,
                                context.body_replayability,
                            );
                            let attempt =
                                Box::pin(self.try_establish_service_binding_h3_candidate(
                                    ServiceBindingH3Context {
                                        candidate: cand,
                                        answer,
                                        cand_key: &cand_key,
                                        alt_match_key,
                                        endpoint,
                                        direct: context.direct,
                                        reuse,
                                        allow_zero_rtt,
                                        alias_tls: reuse.then_some(context.alias_tls).flatten(),
                                        excluded: context.excluded,
                                        pool_miss_recorded: &mut state.pool_miss_recorded,
                                        connection_deadline: &mut state.connection_deadline,
                                    },
                                ))
                                .await?;

                            let acquired = match attempt {
                                ServiceBindingH3Attempt::Fresh(conn) => {
                                    Some(AcquiredH3::Fresh(*conn))
                                }
                                ServiceBindingH3Attempt::FreshZeroRtt(pending) => {
                                    Some(AcquiredH3::FreshZeroRtt(pending))
                                }
                                ServiceBindingH3Attempt::Reused(conn) => {
                                    match Box::pin(self.dispatch_pooled_service_binding(
                                        cand_key.clone(),
                                        *conn,
                                        request,
                                        state,
                                        PooledServiceBindingContext {
                                            original_uri: context.original_uri,
                                            host: origin_host,
                                            replay_body: context.replay_body,
                                            timeouts: context.timeouts,
                                            write_timeout: context.write_timeout,
                                            first_byte_timeout: context.first_byte_timeout,
                                            sign_stale_retries: context.sign_stale_retries,
                                            replay_policy: context.replay_policy,
                                            can_stale_retry: context.can_stale_retry,
                                            can_use_pooled_connection:
                                                context.can_use_pooled_connection,
                                            allow_h3_version_fallback:
                                                allow_opportunistic_h3_fallback,
                                            h3_advertised: cand.is_alt_svc,
                                            alt_svc_match_key:
                                                cand.is_alt_svc.then_some(alt_match_key).flatten(),
                                            reacquire: ServiceBindingReacquire::H3,
                                            attempt_observer: context.attempt_observer,
                                            budget: context.budget,
                                            retry_peers: context.retry_peers.as_deref_mut(),
                                            capture_retry_after_receipt:
                                                context.capture_retry_after_receipt,
                                            capture_cache_request_time:
                                                context.capture_cache_request_time,
                                        },
                                    ))
                                    .await?
                                    {
                                        PooledServiceBindingOutcome::Done(outcome) => {
                                            return Ok(CandidateDispatchOutcome::Done(outcome));
                                        }
                                        PooledServiceBindingOutcome::NeedFresh {
                                            request: next_request,
                                            clear_h3_alt_svc,
                                        } => {
                                            if clear_h3_alt_svc && alt_svc_target.is_some() {
                                                return Ok(CandidateDispatchOutcome::DropAltSvc(
                                                    Box::new(CandidateDropAltSvc {
                                                        request: next_request,
                                                        failed_quic: CanonicalEndpoint::new(
                                                            &cand.canonical_host,
                                                            cand.port,
                                                        ),
                                                    }),
                                                ));
                                            }
                                            request = next_request;
                                            if !reuse {
                                                break;
                                            }
                                            reuse = false;
                                        }
                                    }
                                    continue;
                                }
                                ServiceBindingH3Attempt::Reroute => {
                                    return Ok(CandidateDispatchOutcome::Done(Box::new(reroute(
                                        request,
                                        state.connection_deadline,
                                        state.fresh_after_pooled_recovery,
                                    ))));
                                }
                                ServiceBindingH3Attempt::Failed {
                                    error,
                                    authoritative_target_attempted,
                                } => {
                                    // An authoritative QUIC TLS certificate, alert, ALPN,
                                    // or protocol failure fails closed instead of
                                    // silently downgrading QUIC -> TCP on a later
                                    // candidate or non-SVCB fallback, while still
                                    // allowing untrusted Tier 1 glue failures to recover
                                    // to Tier 2 authoritative addresses (RFC 9460 §7.3).
                                    if authoritative_target_attempted
                                        && !crate::h3_transport::permits_tcp_fallback(&error)
                                    {
                                        return Err(error);
                                    }
                                    if cand.matches_authority(origin_host, origin_port)
                                        && authoritative_target_attempted
                                        && self
                                            .core
                                            .origin_resolves_directly(origin_host, &cand.dns_target)
                                        && origin_h3_err.is_none()
                                    {
                                        origin_h3_err = Some(error.clone());
                                    }
                                    if let Some(target) = alt_svc_target
                                        && cand.matches_authority(target.host, target.port)
                                        && authoritative_target_attempted
                                        && self
                                            .core
                                            .origin_resolves_directly(target.host, &cand.dns_target)
                                        && alt_svc_err.is_none()
                                    {
                                        alt_svc_err = Some(error.clone());
                                    }
                                    let quic_timed_out = matches!(
                                        error.unwrap_context(),
                                        AioductError::ConnectTimeout
                                            | AioductError::HttpProtocol(
                                                HttpProtocolError::Timeout {
                                                    version: Some(HttpProtocolVersion::Http3),
                                                    ..
                                                }
                                            )
                                    );
                                    if quic_timed_out || state.connection_deadline.check().is_err()
                                    {
                                        quic_connect_budget_exhausted = true;
                                    }
                                    failed_quic_endpoints.push(CanonicalEndpoint::new(
                                        &cand.canonical_host,
                                        cand.port,
                                    ));
                                    break;
                                }
                            };

                            if let Some(acquired) = acquired {
                                match Box::pin(self.send_acquired_h3(
                                    acquired,
                                    request,
                                    SendAcquiredH3Context {
                                        pool_key: cand_key.clone(),
                                        alt_svc_match_key:
                                            cand.is_alt_svc.then_some(alt_match_key).flatten(),
                                        used_alt_svc: cand.is_alt_svc,
                                        opportunistic_h3: opportunistic_quic || has_more_candidates,
                                        allow_h3_version_fallback: allow_opportunistic_h3_fallback,
                                        original_uri: context.original_uri,
                                        replay_body: context.replay_body,
                                        timeouts: context.timeouts,
                                        write_timeout: context.write_timeout,
                                        first_byte_timeout: context.first_byte_timeout,
                                        sign_stale_retries: context.sign_stale_retries,
                                        body_replayability: context.body_replayability,
                                        replay_policy: context.replay_policy,
                                        attempt_observer: context.attempt_observer,
                                        budget: context.budget,
                                        retry_peers: context.retry_peers.as_deref_mut(),
                                        recovery: state.recovery,
                                        capture_retry_after_receipt:
                                            context.capture_retry_after_receipt,
                                        capture_cache_request_time:
                                            context.capture_cache_request_time,
                                    },
                                ))
                                .await?
                                {
                                    SendAcquiredH3Outcome::Done(outcome) => {
                                        return Ok(CandidateDispatchOutcome::Done(Box::new(
                                            outcome,
                                        )));
                                    }
                                    SendAcquiredH3Outcome::PreHandshakeFallback {
                                        request: next_request,
                                        error,
                                    } => {
                                        request = next_request;
                                        if cand.matches_authority(origin_host, origin_port)
                                            && self.core.origin_resolves_directly(
                                                origin_host,
                                                &cand.dns_target,
                                            )
                                            && origin_h3_err.is_none()
                                        {
                                            origin_h3_err = Some(error.clone());
                                        }
                                        if let Some(target) = alt_svc_target
                                            && cand.matches_authority(target.host, target.port)
                                            && self.core.origin_resolves_directly(
                                                target.host,
                                                &cand.dns_target,
                                            )
                                            && alt_svc_err.is_none()
                                        {
                                            alt_svc_err = Some(error.clone());
                                        }
                                        let quic_timed_out = matches!(
                                            error.unwrap_context(),
                                            AioductError::ConnectTimeout
                                                | AioductError::HttpProtocol(
                                                    HttpProtocolError::Timeout {
                                                        version: Some(HttpProtocolVersion::Http3),
                                                        ..
                                                    }
                                                )
                                        );
                                        if quic_timed_out
                                            || state.connection_deadline.check().is_err()
                                        {
                                            quic_connect_budget_exhausted = true;
                                        }
                                        failed_quic_endpoints.push(CanonicalEndpoint::new(
                                            &cand.canonical_host,
                                            cand.port,
                                        ));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                ServiceBindingTransport::TlsOverTcp => {
                    // Grant TLS-over-TCP at most ONE fresh connect budget
                    // (bounded by the remaining request deadline) once
                    // opportunistic QUIC actually exhausts the connect budget
                    // (UDP blackhole / QUIC timeout). Fast non-timeout QUIC
                    // failures do not burn this one-shot reset, so lower-priority
                    // TCP candidates are never starved while worst-case connect
                    // latency remains capped at 2x `connect_timeout`.
                    #[cfg(feature = "http3")]
                    if opportunistic_quic
                        && quic_connect_budget_exhausted
                        && !granted_tcp_budget_reset
                    {
                        state.connection_deadline.request.check()?;
                        state.connection_deadline =
                            context.timeouts.start_connection_for(state.recovery);
                        granted_tcp_budget_reset = true;
                    }
                    if state.connection_deadline.check().is_err() {
                        break 'candidates;
                    }

                    let is_origin_target = cand_key.tcp_target.is_none();
                    match Box::pin(self.dispatch_tcp_service_binding_candidate(
                        request,
                        state,
                        SingleTcpCandidateContext {
                            candidate: cand,
                            answer,
                            cand_key,
                            direct: context.direct,
                            version_fallback: context.version_fallback,
                            alias_tls: context.alias_tls,
                            excluded: context.excluded,
                            reacquire: ServiceBindingReacquire::Tcp {
                                version_fallback: context.version_fallback,
                            },
                            can_use_pooled_connection: context.can_use_pooled_connection,
                            can_stale_retry: context.can_stale_retry,
                            replay_policy: context.replay_policy,
                            original_uri: context.original_uri,
                            replay_body: context.replay_body,
                            timeouts: context.timeouts,
                            write_timeout: context.write_timeout,
                            first_byte_timeout: context.first_byte_timeout,
                            sign_stale_retries: context.sign_stale_retries,
                            attempt_observer: context.attempt_observer,
                            budget: context.budget,
                            retry_peers: context.retry_peers.as_deref_mut(),
                            capture_retry_after_receipt: context.capture_retry_after_receipt,
                            capture_cache_request_time: context.capture_cache_request_time,
                        },
                    ))
                    .await?
                    {
                        SingleTcpCandidateOutcome::Done(outcome) => {
                            return Ok(CandidateDispatchOutcome::Done(outcome));
                        }
                        SingleTcpCandidateOutcome::Failed(failure) => {
                            request = failure.request;
                            if is_origin_target
                                && failure.authoritative_target_attempted
                                && self
                                    .core
                                    .origin_resolves_directly(origin_host, &cand.dns_target)
                                && origin_tcp_err.is_none()
                            {
                                origin_tcp_err = Some(failure.error);
                            }
                            if state.connection_deadline.check().is_err() {
                                break 'candidates;
                            }
                        }
                    }
                }
            }
        }

        Ok(CandidateDispatchOutcome::Exhausted(Box::new(
            CandidateDispatchExhausted {
                request,
                origin_h3_err,
                origin_tcp_err,
                #[cfg(feature = "http3")]
                quic_connect_budget_exhausted,
                #[cfg(feature = "http3")]
                granted_tcp_budget_reset,
                #[cfg(feature = "http3")]
                alt_svc_err,
                #[cfg(feature = "http3")]
                failed_quic_endpoints,
            },
        )))
    }
}
