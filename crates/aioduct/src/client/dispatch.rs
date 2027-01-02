//! Unified mode-parameterized request dispatch across `SendMode` and `LocalMode`.
//!
//! Orchestrates route planning, RFC 9460 `HTTPS` service-binding resolution,
//! HTTP/3 + `Alt-Svc` negotiation and fallback, client-side load balancing,
//! connection pooling, and direct/proxied TCP establishment through mode traits
//! without duplicating protocol state transitions.

#[cfg(feature = "rustls")]
pub(super) mod alias;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod h3;
#[cfg(feature = "rustls")]
mod service_binding;

use http::Request;

use crate::error::AioductError;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::h3_transport::permits_tcp_fallback;
use crate::mode::ExecutionMode;
#[cfg(any(unix, all(feature = "http3", feature = "rustls")))]
use crate::observer;
#[cfg(feature = "rustls")]
use crate::pool::ProtocolHint;
use crate::pool::{PoolKey, TcpAdmission, TcpReuse};
use crate::runtime::RuntimeCompletion;

use super::connect_protocol::ConnectProtocolMode;
use super::connection_lifecycle::{
    DispatchOutcome, observe_pool_lookup_result, observe_pool_lookup_start,
};
use super::direct::{BalancedConnection, DirectRoute};
use super::discovery::DiscoverMode;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::dispatch_common::AltSvcRouteGuard;
#[cfg(feature = "rustls")]
use super::dispatch_common::ServiceBindingDispatchState;
use super::dispatch_common::{
    DispatchTransportMode, DispatchUnixMode, EstablishTcpContext, FreshSendContext,
    PooledDispatchContext, PooledDispatchStep,
};
use super::dispatch_machine::{DispatchRouteInput, DispatchRoutePlan};
use super::execute_driver::DispatchRequestContext;
use super::proxy_connect::ProxyMode;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::replay::request_eligible_for_h3_zero_rtt;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::service_binding::{CanonicalEndpoint, request_allows_opportunistic_h3};
use super::tcp_dial::TcpMode;
use super::{ConnectionDeadline, FreshConnectionRequired, HttpEngineInner};

/// Per-attempt HTTP/3 dispatch policy and fallback state for one direct HTTPS
/// request. Encapsulates strict vs. opportunistic invariants so strict HTTP/3
/// (`Http3Mode::Strict` or explicit `Version::HTTP_3`) can never be suppressed
/// into a TCP fallback.
#[cfg(all(feature = "http3", feature = "rustls"))]
struct H3DispatchState {
    direct_https: bool,
    enabled: bool,
    strict: bool,
    opportunistic: bool,
    direct_preferred: bool,
    direct_h3_suppressed: bool,
    alt_svc: Option<(Option<String>, u16)>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl H3DispatchState {
    fn new(
        direct_https: bool,
        h3_mode: crate::http3::Http3Mode,
        effective_protocol: ProtocolHint,
        opp_h3_allowed: bool,
        alt_svc: Option<(Option<String>, u16)>,
    ) -> Self {
        let enabled = h3_mode.is_enabled();
        let auto_protocol = effective_protocol == ProtocolHint::Auto;
        let strict =
            effective_protocol == ProtocolHint::Http3 || (auto_protocol && h3_mode.is_strict());
        let opportunistic = auto_protocol && h3_mode.permits_opportunistic_tcp_fallback();
        let direct_preferred = auto_protocol && h3_mode.attempts_direct_h3() && opp_h3_allowed;
        Self {
            direct_https,
            enabled,
            strict,
            opportunistic,
            direct_preferred,
            direct_h3_suppressed: false,
            alt_svc,
        }
    }

    fn requires_sni_validation(&self) -> bool {
        self.direct_https && self.enabled && (self.strict || self.direct_preferred)
    }

    fn should_try_h3(&self) -> bool {
        self.direct_https
            && self.enabled
            && (self.strict
                || (self.direct_preferred && !self.direct_h3_suppressed)
                || self.alt_svc.is_some())
    }

    fn allows_version_fallback(&self, request_version: http::Version) -> bool {
        self.opportunistic
            && request_version == http::Version::HTTP_11
            && ((self.direct_preferred && !self.direct_h3_suppressed) || self.alt_svc.is_some())
    }

    fn suppress_direct_h3(&mut self) {
        if !self.strict {
            self.direct_h3_suppressed = true;
        }
    }

    fn clear_alt_svc(&mut self) -> bool {
        self.alt_svc.take().is_some()
    }
}

impl<R: RuntimeCompletion, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    pub(super) async fn dispatch_request(
        &self,
        mut request: Request<M::BoxBody>,
        context: DispatchRequestContext<'_>,
    ) -> Result<DispatchOutcome<M::BoxBody, M>, AioductError>
    where
        M: DispatchTransportMode<R>
            + DispatchUnixMode<R, C>
            + DiscoverMode<R>
            + ProxyMode<R, C>
            + TcpMode<R, C>
            + ConnectProtocolMode<R, M::Stream>
            + ConnectProtocolMode<R, M::ProxyStream>,
    {
        let DispatchRequestContext {
            original_uri,
            protocol_hint: protocol,
            replay_body,
            timeouts,
            write_timeout,
            first_byte_timeout,
            force_addr,
            sign_stale_retries,
            body_replayability,
            attempt_observer,
            budget: stale_replay_budget,
            mut retry_peers,
            capture_retry_after_receipt,
            capture_cache_request_time,
        } = context;
        let fresh_connection_required = request
            .extensions()
            .get::<FreshConnectionRequired>()
            .is_some();
        let recovering_421 = request
            .extensions()
            .get::<std::sync::Arc<crate::pool::RejectedAlias>>()
            .is_some()
            || request
                .extensions()
                .get::<super::replay::Recovery421>()
                .is_some();
        let plan = DispatchRoutePlan::resolve(
            &self.core,
            DispatchRouteInput {
                original_uri,
                request_method: request.method(),
                request_version: request.version(),
                fresh_connection_required,
                recovering_421,
                protocol_hint: protocol,
                force_addr,
                body_replayability,
                budget: stale_replay_budget,
                timeouts,
                first_byte_timeout,
            },
        )?;
        #[cfg(feature = "rustls")]
        let is_https = plan.is_https();
        let DispatchRoutePlan {
            mut recovery,
            version_fallback,
            destination,
            balanced,
            is_proxied,
            effective_protocol,
            h2c_probe_key,
            proxy_plan,
            mut pool_key,
            replay_policy,
            can_stale_retry,
            can_use_pooled_connection,
        } = plan;
        #[cfg(not(feature = "rustls"))]
        let _ = is_proxied;
        #[cfg(not(any(
            feature = "rustls",
            all(unix, any(feature = "tokio", feature = "smol"))
        )))]
        let _ = effective_protocol;
        let authority = destination.authority();
        #[cfg(unix)]
        let unix_socket = self.core.unix_socket.as_ref();
        #[cfg(not(unix))]
        let unix_socket: Option<&std::path::PathBuf> = None;

        #[cfg(feature = "rustls")]
        let direct_https = is_https && !is_proxied && unix_socket.is_none();
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let opp_h3_allowed = effective_protocol == ProtocolHint::Http3
            || self.core.h3_mode.is_strict()
            || request_allows_opportunistic_h3(request.method(), request.uri(), request.headers());
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let has_proxy_policy = self.core.proxy.is_some() || self.core.proxy_chain.is_some();
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let route_guard = AltSvcRouteGuard::new(&self.core, original_uri, authority.host());
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let alt_svc_is_direct = |host: Option<&str>, port: u16| {
            self.core
                .alt_svc_target_is_direct(original_uri, authority.host(), host, port)
        };
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let sni_enabled = self
            .core
            .tls
            .as_ref()
            .is_some_and(|tls| tls.config().enable_sni);
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let initial_alt_svc = if !direct_https
            || !opp_h3_allowed
            || force_addr.is_some()
            || !sni_enabled
            || !matches!(effective_protocol, ProtocolHint::Auto | ProtocolHint::Http3)
        {
            None
        } else if !balanced {
            if has_proxy_policy {
                self.core
                    .alt_svc_cache
                    .lookup_h3_if(&pool_key.origin, alt_svc_is_direct)
            } else {
                self.core.alt_svc_cache.lookup_h3(&pool_key.origin)
            }
        } else if effective_protocol == ProtocolHint::Auto
            && !(self.core.h3_mode.attempts_direct_h3() && opp_h3_allowed)
        {
            self.core
                .alt_svc_cache
                .origin_h3_port(&pool_key.origin)
                .map(|port| (None, port))
        } else {
            // Direct H3 (`Prefer` / `Strict` / explicit `HTTP_3`) uses the managed origin
            // directly rather than waiting on `Alt-Svc` advertisements.
            None
        };
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut h3_state = H3DispatchState::new(
            direct_https,
            self.core.h3_mode,
            effective_protocol,
            opp_h3_allowed,
            initial_alt_svc,
        );
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if h3_state.requires_sni_validation() {
            crate::h3_transport::validate_sni_for_host(
                sni_enabled,
                crate::tls::server_name_host(authority.host()),
            )?;
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let prior_dial = request.extensions_mut().remove::<ConnectionDeadline>();
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if let Some(deadline) = prior_dial {
            deadline
                .admission_deadline(deadline.pool_wait_end)
                .check()?;
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut connection_deadline =
            prior_dial.unwrap_or_else(|| timeouts.start_connection_for(recovery));
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let mut connection_deadline = timeouts.start_connection_for(recovery);
        let mut fresh_after_pooled_recovery = false;
        #[cfg(feature = "rustls")]
        let mut pool_miss_recorded = false;
        #[cfg(not(feature = "rustls"))]
        let pool_miss_recorded = false;
        #[cfg(feature = "rustls")]
        let mut pool_lookup_observed = false;
        #[cfg(not(feature = "rustls"))]
        let pool_lookup_observed = false;

        #[cfg(feature = "rustls")]
        let excluded = request
            .extensions()
            .get::<std::sync::Arc<crate::pool::RejectedAlias>>()
            .cloned();

        // The replay was an automatic request. It can use an already-negotiated
        // H1 on that same TCP route, but its dial and wait key must require H1.
        let auto_h1_owner =
            (can_use_pooled_connection && version_fallback).then(|| pool_key.auto_h1_owner());
        let direct = DirectRoute {
            uri: original_uri,
            destination: &destination,
            probe_key: h2c_probe_key.as_deref(),
            auto_h1_owner: auto_h1_owner.as_ref(),
            observer: attempt_observer,
        };

        #[cfg(feature = "rustls")]
        let sb_alias_tls = self.core.tls.as_ref().filter(|tls| {
            can_use_pooled_connection
                && self.core.connection_coalescing
                && direct_https
                && !balanced
                && force_addr.is_none()
                && matches!(
                    effective_protocol,
                    ProtocolHint::Auto | ProtocolHint::Http2 | ProtocolHint::Http3
                )
                && tls.can_verify_coalesced()
        });

        #[cfg(feature = "rustls")]
        let sb_eligible = self.core.is_https_service_binding_eligible(
            is_https,
            is_proxied,
            balanced,
            force_addr,
            authority.host(),
        );
        #[cfg(feature = "rustls")]
        if sb_eligible {
            let mut sb_state = ServiceBindingDispatchState::new(connection_deadline, recovery);
            sb_state.fresh_after_pooled_recovery = fresh_after_pooled_recovery;
            sb_state.pool_miss_recorded = pool_miss_recorded;
            sb_state.pool_lookup_observed = pool_lookup_observed;
            let outcome = Box::pin(self.try_dispatch_https_service_binding(
                request,
                &mut sb_state,
                service_binding::ServiceBindingContext {
                    base_pool_key: &pool_key,
                    direct: &direct,
                    effective_protocol,
                    version_fallback,
                    #[cfg(feature = "http3")]
                    h3_alt_svc: h3_state.alt_svc.as_ref(),
                    #[cfg(feature = "http3")]
                    prior_failed_quic: None,
                    #[cfg(feature = "http3")]
                    prior_quic_budget_exhausted: false,
                    can_use_pooled_connection,
                    can_stale_retry,
                    replay_policy,
                    #[cfg(feature = "http3")]
                    body_replayability,
                    original_uri,
                    replay_body,
                    timeouts,
                    write_timeout,
                    first_byte_timeout,
                    sign_stale_retries,
                    attempt_observer,
                    budget: stale_replay_budget,
                    retry_peers: retry_peers.as_deref_mut(),
                    capture_retry_after_receipt,
                    capture_cache_request_time,
                    alias_tls: sb_alias_tls,
                    excluded: excluded.as_deref(),
                },
            ))
            .await?;
            connection_deadline = sb_state.connection_deadline;
            recovery = sb_state.recovery;
            fresh_after_pooled_recovery = sb_state.fresh_after_pooled_recovery;
            pool_miss_recorded = sb_state.pool_miss_recorded;
            pool_lookup_observed = sb_state.pool_lookup_observed;
            match outcome {
                service_binding::ServiceBindingOutcome::Done(outcome) => return Ok(*outcome),
                service_binding::ServiceBindingOutcome::FallbackToOrdinary {
                    request: next_request,
                    clear_h3_alt_svc,
                    #[cfg(feature = "http3")]
                        skip_direct_h3: sb_skip_direct_h3,
                } => {
                    request = next_request;
                    #[cfg(feature = "http3")]
                    {
                        if clear_h3_alt_svc {
                            h3_state.clear_alt_svc();
                        }
                        if sb_skip_direct_h3 {
                            h3_state.suppress_direct_h3();
                        }
                    }
                    #[cfg(not(feature = "http3"))]
                    let _ = clear_h3_alt_svc;
                }
            }
        }

        #[cfg(all(feature = "http3", feature = "rustls"))]
        let h3_dispatch_selected = h3_state.should_try_h3();
        #[cfg(all(feature = "rustls", not(feature = "http3")))]
        let h3_dispatch_selected = false;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        // Only replay a wire head that the HTTP/1.1 sender can encode.
        let allow_h3_version_fallback = h3_state.allows_version_fallback(request.version());
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let allow_h3_version_fallback = false;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if h3_dispatch_selected {
            pool_key.select_h3_endpoint(authority, h3_state.alt_svc.as_ref());
        }

        let wait_h1 = self.core.pool.h1_wait_enabled(&pool_key);
        #[cfg(unix)]
        let wait_h1 = wait_h1 && self.core.unix_socket.is_none();
        let tcp_reuse = || match &auto_h1_owner {
            Some(owner) => TcpReuse::Http1Fallback(owner),
            None => TcpReuse::from(can_use_pooled_connection),
        };
        let initial_reuse = can_use_pooled_connection && !fresh_after_pooled_recovery;
        let mut pooled_connection = if balanced {
            None
        } else {
            let observe_lookup = !pool_lookup_observed;
            if observe_lookup {
                observe_pool_lookup_start(initial_reuse, attempt_observer);
            }
            let pooled_connection = initial_reuse
                .then(|| {
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    if h3_dispatch_selected {
                        return self.core.pool.checkout_h3(&pool_key);
                    }
                    self.core.pool.checkout_tcp(&pool_key, tcp_reuse())
                })
                .flatten();
            if observe_lookup {
                observe_pool_lookup_result(
                    initial_reuse,
                    pooled_connection.is_some(),
                    attempt_observer,
                );
                #[cfg(all(feature = "http3", feature = "rustls"))]
                {
                    pool_lookup_observed = true;
                }
            }
            pooled_connection
        };
        let mut admitted_dial = None;
        let mut pre_resolved_addrs = None;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut alias_h3_resolution = None;

        #[cfg(all(feature = "http3", feature = "rustls"))]
        let alternate = h3_dispatch_selected && h3_state.alt_svc.is_some();
        #[cfg(feature = "rustls")]
        let alias_tls = self.core.tls.as_ref().filter(|tls| {
            can_use_pooled_connection
                && self.core.connection_coalescing
                && direct_https
                && !balanced
                && force_addr.is_none()
                && (h3_dispatch_selected
                    || matches!(effective_protocol, ProtocolHint::Auto | ProtocolHint::Http2))
                && tls.can_verify_coalesced()
        });
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let wait_h3 = h3_dispatch_selected && self.core.pool.has_physical_limit();
        #[cfg(all(feature = "rustls", not(feature = "http3")))]
        let wait_h3 = false;
        let admit_ctx = AdmitConnectionContext {
            #[cfg(feature = "rustls")]
            original_uri,
            #[cfg(feature = "rustls")]
            authority_host: authority.host(),
            #[cfg(feature = "rustls")]
            authority_port: authority.port_u16().unwrap_or(443),
            auto_h1_owner: auto_h1_owner.as_ref(),
            can_use_pooled_connection,
            version_fallback,
            attempt_observer,
            #[cfg(feature = "rustls")]
            h3_dispatch_selected,
            #[cfg(feature = "rustls")]
            wait_h3,
            #[cfg(feature = "rustls")]
            alias_tls,
            #[cfg(feature = "rustls")]
            excluded: excluded.as_ref(),
        };

        // Keep discovery active until the sender has been published or consumed.
        let mut _activity;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut alt_svc_fell_back_opportunistically = false;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut failed_alt_svc_quic: Option<CanonicalEndpoint> = None;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut alt_svc_quic_budget_exhausted = false;
        let balanced_fresh = loop {
            let reuse = can_use_pooled_connection && !fresh_after_pooled_recovery;
            #[cfg(all(feature = "http3", feature = "rustls"))]
            if balanced
                && pool_key.h3_endpoint.is_some()
                && let Some(endpoint) = &self.h3_endpoint
            {
                let lookup =
                    self.discover(original_uri, connection_deadline.acquisition_deadline());
                _activity = direct.discover(lookup).await?;
                connection_deadline.check()?;
                let advertised = h3_state.alt_svc.is_some();
                let opportunistic_balanced_h3 = advertised || h3_state.opportunistic;
                let admission = self
                    .balanced_admission(
                        &direct,
                        &pool_key,
                        reuse,
                        &mut connection_deadline,
                        None,
                        &stale_replay_budget.peers,
                    )
                    .await;
                let result = match admission {
                    // The connect budget also runs while waiting for a QUIC slot.
                    // Pool limits and discovery errors keep their own semantics.
                    Err(error) if opportunistic_balanced_h3 && permits_tcp_fallback(&error) => {
                        Err(error)
                    }
                    Err(error) => return Err(error),
                    Ok(TcpAdmission::Reuse(conn)) => Ok(Some(h3::AcquiredH3::Reuse(conn))),
                    Ok(TcpAdmission::Dial(mut dials, active)) => {
                        let origin = &pool_key.origin;
                        let current =
                            move || !advertised || route_guard.still_advertises_origin_h3(origin);
                        if !current() {
                            return Ok(h3::reroute(
                                request,
                                connection_deadline,
                                fresh_after_pooled_recovery,
                            ));
                        }
                        // Accept the grant only after validating the advertised route.
                        // A later DNS withdrawal can interrupt an active handshake.
                        connection_deadline.end_pool_wait();
                        // Take the snapshot after FIFO admission. The scheduler
                        // rechecks the selected generation and each backup.
                        let addrs: Vec<_> = _activity
                            .with_members(|members| members.map(|member| member.address).collect());
                        let allow_zero_rtt =
                            request_eligible_for_h3_zero_rtt(&request, body_replayability);
                        let dial = direct.prepare_h3_dial::<M>(
                            &pool_key,
                            endpoint,
                            &addrs,
                            advertised,
                            allow_zero_rtt,
                            connection_deadline,
                        );
                        Box::pin(self.dial_h3(
                            dial,
                            &mut dials,
                            *active,
                            self.begin_connection_observation(),
                            current,
                        ))
                        .await
                    }
                };
                match result {
                    Ok(Some(h3::AcquiredH3::Reuse(conn))) => pooled_connection = Some(conn),
                    Ok(Some(
                        fresh @ (h3::AcquiredH3::Fresh(_) | h3::AcquiredH3::FreshZeroRtt(_)),
                    )) => {
                        self.core.pool.record_checkout_miss();
                        match Box::pin(self.send_acquired_h3(
                            fresh,
                            request,
                            h3::SendAcquiredH3Context {
                                pool_key: pool_key.clone(),
                                alt_svc_match_key: None,
                                used_alt_svc: advertised,
                                opportunistic_h3: opportunistic_balanced_h3,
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
                                budget: stale_replay_budget,
                                retry_peers: retry_peers.as_deref_mut(),
                                recovery,
                                capture_retry_after_receipt,
                                capture_cache_request_time,
                            },
                        ))
                        .await?
                        {
                            h3::SendAcquiredH3Outcome::Done(outcome) => return Ok(outcome),
                            h3::SendAcquiredH3Outcome::PreHandshakeFallback {
                                request: fallback_req,
                                ..
                            } => {
                                request = fallback_req;
                                connection_deadline.request.check()?;
                                connection_deadline = timeouts.start_connection_for(recovery);
                                h3_state.clear_alt_svc();
                                pool_key.h3_endpoint = None;
                                continue;
                            }
                        }
                    }
                    Ok(None) => {
                        return Ok(h3::reroute(
                            request,
                            connection_deadline,
                            fresh_after_pooled_recovery,
                        ));
                    }
                    Err(error) if opportunistic_balanced_h3 && permits_tcp_fallback(&error) => {
                        connection_deadline.request.check()?;
                        connection_deadline = timeouts.start_connection_for(recovery);
                        h3_state.clear_alt_svc();
                        pool_key.h3_endpoint = None;
                        continue;
                    }
                    Err(error) => {
                        self.core.pool.record_checkout_miss();
                        return Err(error);
                    }
                }
            }
            let conn = if let Some(conn) = pooled_connection.take() {
                conn
            } else if balanced {
                let (activity, connection) = self
                    .balanced_tcp(
                        &direct,
                        &pool_key,
                        reuse,
                        connection_deadline,
                        &stale_replay_budget.peers,
                        |deadline| self.discover(original_uri, deadline),
                    )
                    .await?;
                _activity = activity;
                match connection {
                    BalancedConnection::Fresh(connected, active) => {
                        break Some((connected, active));
                    }
                    BalancedConnection::Reuse(conn) => conn,
                }
            } else {
                #[cfg(all(feature = "http3", feature = "rustls"))]
                let active_h3 = h3_dispatch_selected && pool_key.h3_endpoint.is_some();
                #[cfg(all(feature = "http3", feature = "rustls"))]
                let active_alternate = active_h3 && h3_state.alt_svc.is_some();
                #[cfg(not(all(feature = "http3", feature = "rustls")))]
                let active_alternate = false;
                #[cfg(all(feature = "http3", feature = "rustls"))]
                let active_wait_h3 = active_h3 && wait_h3;
                #[cfg(not(all(feature = "http3", feature = "rustls")))]
                let active_wait_h3 = false;
                #[cfg(all(feature = "http3", feature = "rustls"))]
                let active_opportunistic_h3 = active_h3 && h3_state.opportunistic;
                #[cfg(all(feature = "http3", feature = "rustls"))]
                let resolved = if active_h3 {
                    &mut alias_h3_resolution
                } else {
                    &mut pre_resolved_addrs
                };
                #[cfg(not(all(feature = "http3", feature = "rustls")))]
                let resolved = &mut pre_resolved_addrs;
                match self
                    .admit_connection(
                        &pool_key,
                        active_alternate,
                        reuse,
                        wait_h1 || active_wait_h3 || pool_key.allows_tcp_h2(),
                        resolved,
                        &mut connection_deadline,
                        admit_ctx,
                    )
                    .await
                {
                    Ok(Some(TcpAdmission::Reuse(conn))) => conn,
                    Ok(Some(TcpAdmission::Dial(dials, active))) => {
                        admitted_dial = Some((dials, *active));
                        break None;
                    }
                    Ok(None) => break None,
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    Err(error) if active_opportunistic_h3 && permits_tcp_fallback(&error) => {
                        connection_deadline.request.check()?;
                        connection_deadline = timeouts.start_connection_for(recovery);
                        if active_alternate {
                            failed_alt_svc_quic = pool_key
                                .h3_endpoint
                                .as_ref()
                                .map(|(host, port)| CanonicalEndpoint::new(host, *port));
                            alt_svc_fell_back_opportunistically = true;
                            alt_svc_quic_budget_exhausted =
                                matches!(error.unwrap_context(), AioductError::ConnectTimeout);
                        }
                        h3_state.suppress_direct_h3();
                        h3_state.clear_alt_svc();
                        pool_key.h3_endpoint = None;
                        alias_h3_resolution = None;
                        break None;
                    }
                    Err(error) => return Err(error),
                }
            };

            #[cfg(all(feature = "http3", feature = "rustls"))]
            let h3_advertised = h3_dispatch_selected
                && pool_key.h3_endpoint.is_some()
                && h3_state.alt_svc.is_some();
            #[cfg(not(all(feature = "http3", feature = "rustls")))]
            let h3_advertised = false;

            match self
                .dispatch_pooled_connection(
                    pool_key,
                    conn,
                    request,
                    PooledDispatchContext {
                        original_uri,
                        host: authority.host(),
                        replay_body,
                        timeouts,
                        connection_deadline: &mut connection_deadline,
                        write_timeout,
                        first_byte_timeout,
                        sign_stale_retries,
                        replay_policy,
                        can_stale_retry,
                        allow_h3_version_fallback,
                        h3_advertised,
                        alt_svc_match_key: None,
                        auto_h1_owner: auto_h1_owner.as_ref(),
                        recovery,
                        attempt_observer,
                        budget: stale_replay_budget,
                        retry_peers: retry_peers.as_deref_mut(),
                        capture_retry_after_receipt,
                        capture_cache_request_time,
                    },
                )
                .await?
            {
                PooledDispatchStep::Outcome(outcome) => return Ok(outcome),
                PooledDispatchStep::Reacquire(key, unsent) => {
                    (pool_key, request) = (key, unsent);
                    continue;
                }
                PooledDispatchStep::ContinueFresh {
                    pool_key: next_pool_key,
                    request: next_request,
                    recovery: next_recovery,
                    clear_h3_alt_svc,
                } => {
                    pool_key = next_pool_key;
                    request = next_request;
                    recovery = next_recovery;
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    if clear_h3_alt_svc {
                        let had_alt_svc = h3_state.clear_alt_svc();
                        if h3_state.opportunistic {
                            if balanced {
                                pool_key.h3_endpoint = None;
                            } else {
                                if had_alt_svc {
                                    if let Some((host, port)) = &pool_key.h3_endpoint {
                                        failed_alt_svc_quic =
                                            Some(CanonicalEndpoint::new(host, *port));
                                    }
                                    alt_svc_fell_back_opportunistically = true;
                                }
                                h3_state.suppress_direct_h3();
                                pool_key.h3_endpoint = None;
                            }
                        }
                    }
                    #[cfg(not(all(feature = "http3", feature = "rustls")))]
                    let _ = clear_h3_alt_svc;
                }
            }
            fresh_after_pooled_recovery = true;
            if !balanced {
                break None;
            }
        };

        if !balanced && fresh_after_pooled_recovery {
            recovery.check()?;
            // Recovery can select a different route for this request.
            #[cfg(all(feature = "http3", feature = "rustls"))]
            {
                alias_h3_resolution = None;
            }
        }

        // When a proxy is configured, never attempt a direct HTTP/3 connection;
        // proxied requests must stay on the configured proxy path (HTTP CONNECT
        // or SOCKS tunnel).  HTTP/3 proxy tunneling (CONNECT-UDP) is not yet
        // supported.
        #[cfg(all(feature = "http3", feature = "rustls"))]
        'h3_dispatch: {
            if !balanced
                && h3_state.should_try_h3()
                && let Some(endpoint) = &self.h3_endpoint
            {
                let used_alt_svc = h3_state.alt_svc.is_some();
                let opportunistic_h3 = h3_state.opportunistic;
                // A DNS/Alt-Svc fallback must drop the QUIC reservation before
                // the TCP acquisition under its own capacity key.
                let first_h3_dial = admitted_dial.take();
                // A recovered request, a `force_addr` override, or a non-SNI
                // direct request intentionally bypasses cached `Alt-Svc` and
                // must not be rerouted as stale by `alt_svc_cache.still_selects`.
                let bypass_alt_svc_freshness =
                    (alternate && !used_alt_svc) || force_addr.is_some() || !sni_enabled;
                let route_is_current = move |key: &PoolKey| {
                    bypass_alt_svc_freshness || route_guard.still_selects(key, used_alt_svc)
                };
                if first_h3_dial.is_some() && !route_is_current(&pool_key) {
                    return Ok(h3::reroute(
                        request,
                        connection_deadline,
                        fresh_after_pooled_recovery,
                    ));
                }
                if !pool_miss_recorded {
                    self.core.pool.record_checkout_miss();
                    pool_miss_recorded = true;
                }
                // The first physical connection owner also covers DNS when DNS
                // is performed here.  Retries replace it with a fresh owner;
                // do not create a second owner merely for reporting DNS.
                let connection_observation = self.begin_connection_observation();
                let dns_establishment = connection_observation
                    .as_ref()
                    .and_then(|owner| owner.establishment_scope());

                let (connect_host, h3_port) =
                    pool_key.select_h3_endpoint(authority, h3_state.alt_svc.as_ref());
                let mut begin_opportunistic_tcp_fallback =
                    |deadline: &mut ConnectionDeadline,
                     budget_exhausted: bool|
                     -> Result<(), AioductError> {
                        deadline.request.check()?;
                        *deadline = timeouts.start_connection_for(recovery);
                        if used_alt_svc {
                            failed_alt_svc_quic =
                                Some(CanonicalEndpoint::new(connect_host, h3_port));
                            alt_svc_fell_back_opportunistically = true;
                            alt_svc_quic_budget_exhausted |= budget_exhausted;
                        }
                        Ok(())
                    };
                let resolved = if let Some(addr) = force_addr {
                    if let Some(observer) = attempt_observer {
                        observer.acquisition_skipped(
                            observer::ConnectionAcquisitionPhase::Dns,
                            observer::PhaseSkipReason::BypassedByConfiguration,
                        );
                    }
                    Ok(vec![addr])
                } else if let Some(resolved) = alias_h3_resolution.take() {
                    resolved
                } else {
                    if let Some(observation) = connection_observation.as_ref() {
                        observation.emit_establishment_phase_started(
                            observer::ConnectionEstablishmentPhase::Dns,
                        );
                    }
                    let mut dns_acquisition = attempt_observer.and_then(|observer| {
                        observer.acquisition_scope(observer::ConnectionAcquisitionPhase::Dns)
                    });
                    let lookup = self.core.resolve_h3_authority::<R>(
                        connect_host,
                        h3_port,
                        connection_deadline.acquisition_deadline(),
                    );
                    let resolved = connection_deadline.run::<R, _, _>(lookup).await;
                    if let Some(acquisition) = &mut dns_acquisition {
                        acquisition.result(&resolved);
                    }
                    if resolved.is_ok()
                        && let Some(observation) = connection_observation.as_ref()
                    {
                        observation.emit_establishment_phase_completed(
                            observer::ConnectionEstablishmentPhase::Dns,
                        );
                    }
                    resolved
                };
                // Forced and pre-resolved routes also cross this boundary.
                let resolved = connection_deadline.check().and(resolved);
                if resolved.is_err() && !route_is_current(&pool_key) {
                    connection_deadline.check()?;
                    return Ok(h3::reroute(
                        request,
                        connection_deadline,
                        fresh_after_pooled_recovery,
                    ));
                }
                if let Some(establishment) = &dns_establishment {
                    establishment.result(&resolved);
                }
                let addrs = match resolved {
                    Ok(addrs) => addrs,
                    Err(error)
                        if matches!(
                            error.unwrap_context(),
                            AioductError::Timeout | AioductError::ReadTimeout
                        ) =>
                    {
                        return Err(error);
                    }
                    Err(error) => {
                        if opportunistic_h3 && used_alt_svc {
                            let budget_exhausted =
                                matches!(error.unwrap_context(), AioductError::ConnectTimeout);
                            begin_opportunistic_tcp_fallback(
                                &mut connection_deadline,
                                budget_exhausted,
                            )?;
                            break 'h3_dispatch;
                        }
                        return Err(error);
                    }
                };
                let (mut dials, active_reservation) = match first_h3_dial {
                    Some(first) => first,
                    None if M::is_shared_h3_endpoint(endpoint) => {
                        self.core.pool.shared_h3_dials(&pool_key)
                    }
                    None => match self
                        .core
                        .pool
                        .acquire_fresh_dial::<R>(
                            &pool_key,
                            &mut connection_deadline,
                            attempt_observer,
                        )
                        .await
                    {
                        Ok(pair) => pair,
                        Err(error) if opportunistic_h3 && permits_tcp_fallback(&error) => {
                            let budget_exhausted =
                                matches!(error.unwrap_context(), AioductError::ConnectTimeout);
                            begin_opportunistic_tcp_fallback(
                                &mut connection_deadline,
                                budget_exhausted,
                            )?;
                            break 'h3_dispatch;
                        }
                        Err(error) => return Err(error),
                    },
                };
                let allow_zero_rtt = request_eligible_for_h3_zero_rtt(&request, body_replayability);
                let dial = direct.prepare_h3_dial::<M>(
                    &pool_key,
                    endpoint,
                    &addrs,
                    used_alt_svc,
                    allow_zero_rtt,
                    connection_deadline,
                );
                let key_ref = &pool_key;
                let connect = Box::pin(self.dial_h3(
                    dial,
                    &mut dials,
                    active_reservation,
                    connection_observation,
                    move || route_is_current(key_ref),
                ));
                let acquired = match connect.await {
                    Ok(Some(acquired)) => acquired,
                    Ok(None) => {
                        return Ok(h3::reroute(
                            request,
                            connection_deadline,
                            fresh_after_pooled_recovery,
                        ));
                    }
                    Err(error)
                        if matches!(
                            error.unwrap_context(),
                            AioductError::Timeout | AioductError::ReadTimeout
                        ) =>
                    {
                        return Err(error);
                    }
                    Err(error) => {
                        //= references/rfc/rfc7838.txt#section-2.4
                        //# Furthermore, if the connection to the alternative service fails or is
                        //# unresponsive, the client MAY fall back to using the origin or another
                        //# alternative service.  Note, however, that this could be the basis of
                        //# a downgrade attack, thus losing any enhanced security properties of
                        //# the alternative service.
                        //
                        //= references/rfc/rfc9114.txt#section-3.1
                        //# Connectivity problems (e.g., blocking UDP) can result in a failure to
                        //# establish a QUIC connection; clients SHOULD attempt to use TCP-based
                        //# versions of HTTP in this case.
                        if opportunistic_h3 && permits_tcp_fallback(&error) {
                            let budget_exhausted = matches!(
                                error.unwrap_context(),
                                AioductError::ConnectTimeout
                                    | AioductError::HttpProtocol(
                                        crate::error::HttpProtocolError::Timeout {
                                            version: Some(crate::error::HttpProtocolVersion::Http3),
                                            ..
                                        }
                                    )
                            ) || connection_deadline.check().is_err();
                            begin_opportunistic_tcp_fallback(
                                &mut connection_deadline,
                                budget_exhausted,
                            )?;
                            break 'h3_dispatch;
                        }
                        return Err(error);
                    }
                };
                match Box::pin(self.send_acquired_h3(
                    acquired,
                    request,
                    h3::SendAcquiredH3Context {
                        pool_key: pool_key.clone(),
                        alt_svc_match_key: None,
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
                        budget: stale_replay_budget,
                        retry_peers: retry_peers.as_deref_mut(),
                        recovery,
                        capture_retry_after_receipt,
                        capture_cache_request_time,
                    },
                ))
                .await?
                {
                    h3::SendAcquiredH3Outcome::Done(outcome) => return Ok(outcome),
                    h3::SendAcquiredH3Outcome::PreHandshakeFallback {
                        request: fallback_req,
                        error,
                    } => {
                        request = fallback_req;
                        let budget_exhausted = matches!(
                            error.unwrap_context(),
                            AioductError::ConnectTimeout
                                | AioductError::HttpProtocol(
                                    crate::error::HttpProtocolError::Timeout {
                                        version: Some(crate::error::HttpProtocolVersion::Http3),
                                        ..
                                    }
                                )
                        ) || connection_deadline.check().is_err();
                        begin_opportunistic_tcp_fallback(
                            &mut connection_deadline,
                            budget_exhausted,
                        )?;
                        break 'h3_dispatch;
                    }
                }
            }
        }

        #[cfg(all(feature = "http3", feature = "rustls"))]
        {
            // Every explicit H3 path above has returned. TCP admission uses
            // the origin route even when a QUIC candidate used an alternate.
            pool_key.h3_endpoint = None;
            if alt_svc_fell_back_opportunistically && sb_eligible {
                let mut sb_state = ServiceBindingDispatchState::new(connection_deadline, recovery);
                sb_state.fresh_after_pooled_recovery = fresh_after_pooled_recovery;
                sb_state.pool_miss_recorded = pool_miss_recorded;
                sb_state.pool_lookup_observed = pool_lookup_observed;
                let outcome = Box::pin(self.try_dispatch_https_service_binding(
                    request,
                    &mut sb_state,
                    service_binding::ServiceBindingContext {
                        base_pool_key: &pool_key,
                        direct: &direct,
                        effective_protocol,
                        version_fallback,
                        h3_alt_svc: None,
                        prior_failed_quic: failed_alt_svc_quic.take(),
                        prior_quic_budget_exhausted: alt_svc_quic_budget_exhausted,
                        can_use_pooled_connection,
                        can_stale_retry,
                        replay_policy,
                        body_replayability,
                        original_uri,
                        replay_body,
                        timeouts,
                        write_timeout,
                        first_byte_timeout,
                        sign_stale_retries,
                        attempt_observer,
                        budget: stale_replay_budget,
                        retry_peers: retry_peers.as_deref_mut(),
                        capture_retry_after_receipt,
                        capture_cache_request_time,
                        alias_tls: sb_alias_tls,
                        excluded: excluded.as_deref(),
                    },
                ))
                .await?;
                connection_deadline = sb_state.connection_deadline;
                recovery = sb_state.recovery;
                fresh_after_pooled_recovery = sb_state.fresh_after_pooled_recovery;
                pool_miss_recorded = sb_state.pool_miss_recorded;
                let _ = sb_state.pool_lookup_observed;
                match outcome {
                    service_binding::ServiceBindingOutcome::Done(outcome) => {
                        return Ok(*outcome);
                    }
                    service_binding::ServiceBindingOutcome::FallbackToOrdinary {
                        request: next_request,
                        ..
                    } => {
                        request = next_request;
                    }
                }
            }
        }

        let admit_h2 = pool_key.allows_tcp_h2();
        let waited = if !balanced && admit_h2 && admitted_dial.is_none() {
            // A stale pooled sender or an H3 fallback needs a new TCP admission.
            match self
                .admit_connection(
                    &pool_key,
                    false,
                    can_use_pooled_connection && !fresh_after_pooled_recovery,
                    true,
                    &mut pre_resolved_addrs,
                    &mut connection_deadline,
                    admit_ctx,
                )
                .await?
            {
                Some(TcpAdmission::Reuse(conn)) => Some(conn),
                Some(TcpAdmission::Dial(dials, active)) => {
                    admitted_dial = Some((dials, *active));
                    None
                }
                None => unreachable!("bounded TCP admission always supplies a stream or dial"),
            }
        } else {
            None
        };
        if let Some(conn) = waited {
            match self
                .dispatch_pooled_connection(
                    pool_key,
                    conn,
                    request,
                    PooledDispatchContext {
                        original_uri,
                        host: authority.host(),
                        replay_body,
                        timeouts,
                        connection_deadline: &mut connection_deadline,
                        write_timeout,
                        first_byte_timeout,
                        sign_stale_retries,
                        replay_policy,
                        can_stale_retry,
                        allow_h3_version_fallback,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: None,
                        recovery,
                        attempt_observer,
                        budget: stale_replay_budget,
                        retry_peers: None,
                        capture_retry_after_receipt,
                        capture_cache_request_time,
                    },
                )
                .await?
            {
                PooledDispatchStep::Outcome(outcome) => return Ok(outcome),
                PooledDispatchStep::Reacquire(next_pool_key, next_request) => {
                    pool_key = next_pool_key;
                    request = next_request;
                }
                PooledDispatchStep::ContinueFresh {
                    pool_key: next_pool_key,
                    request: next_request,
                    recovery: next_recovery,
                    ..
                } => {
                    pool_key = next_pool_key;
                    request = next_request;
                    recovery = next_recovery;
                }
            }
        }
        let mut active_reservation;
        let record_admission = |deadline: ConnectionDeadline| -> Result<(), AioductError> {
            deadline.check()?;
            if !pool_miss_recorded {
                self.core.pool.record_checkout_miss();
            }
            Ok(())
        };
        let established = if let Some((connected, active)) = balanced_fresh {
            self.core.pool.record_checkout_miss();
            active_reservation = *active;
            connected
        } else if let Some(unix_path) = unix_socket {
            #[cfg(not(unix))]
            let _ = unix_path;
            #[cfg(unix)]
            {
                let (dials, active) = match admitted_dial {
                    Some(dial) => dial,
                    None => self.core.pool.reserve_tcp(&pool_key)?,
                };
                active_reservation = active;
                record_admission(connection_deadline)?;
                let observation = self.begin_connection_observation();
                let establishment = observation
                    .as_ref()
                    .and_then(|owner| owner.establishment_scope());
                if let Some(observer) = attempt_observer {
                    observer.acquisition_skipped(
                        observer::ConnectionAcquisitionPhase::Dns,
                        observer::PhaseSkipReason::NotApplicable,
                    );
                }
                let connect_fut =
                    M::connect_unix_socket(self, unix_path, effective_protocol, dials, observation);
                let result = connection_deadline
                    .run::<R, _, _>(std::pin::pin!(connect_fut))
                    .await;
                if let Some(establishment) = &establishment {
                    establishment.result(&result);
                }
                let connection = result?;
                (connection, None)
            }
            #[cfg(not(unix))]
            unreachable!()
        } else {
            let (mut dials, active) = match admitted_dial {
                Some(dial) => dial,
                None if wait_h1 || admit_h2 => {
                    self.core
                        .pool
                        .acquire_fresh_dial::<R>(
                            &pool_key,
                            &mut connection_deadline,
                            attempt_observer,
                        )
                        .await?
                }
                None => self.core.pool.reserve_tcp(&pool_key)?,
            };
            active_reservation = active;
            record_admission(connection_deadline)?;
            self.establish_direct_or_proxy_tcp(
                &mut dials,
                &mut active_reservation,
                EstablishTcpContext {
                    direct: &direct,
                    proxy_plan: proxy_plan.as_ref(),
                    force_addr,
                    pre_resolved_addrs: pre_resolved_addrs.take(),
                    connection_deadline,
                },
            )
            .await?
        };

        self.publish_and_send_fresh_connection(
            pool_key,
            active_reservation,
            established,
            request,
            FreshSendContext {
                original_uri,
                write_timeout,
                first_byte_timeout,
                replay_policy,
                can_use_pooled_connection,
                recovery,
                attempt_observer,
                budget: stale_replay_budget,
                retry_peers,
                capture_retry_after_receipt,
                capture_cache_request_time,
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn admit_connection(
        &self,
        key: &PoolKey,
        alternate: bool,
        reuse: bool,
        bounded: bool,
        resolved: &mut Option<Result<Vec<std::net::SocketAddr>, AioductError>>,
        deadline: &mut ConnectionDeadline,
        ctx: AdmitConnectionContext<'_>,
    ) -> Result<Option<TcpAdmission<M::BoxBody>>, AioductError>
    where
        M: DispatchTransportMode<R>,
    {
        let tcp_reuse = || match ctx.auto_h1_owner {
            Some(owner) => TcpReuse::Http1Fallback(owner),
            None => TcpReuse::from(ctx.can_use_pooled_connection),
        };
        #[cfg(feature = "rustls")]
        // A failed shared QUIC alternative falls back to the exact TCP
        // origin. Only a bounded H3 route already participates in the
        // cross-origin FIFO on fallback.
        if reuse
            && (!ctx.h3_dispatch_selected || key.h3_endpoint.is_some() || ctx.wait_h3)
            && let Some(tls) = ctx.alias_tls
        {
            // The initial checkout was for QUIC. On TCP re-entry, give
            // the origin its normal priority before starting alias DNS.
            if ctx.h3_dispatch_selected
                && key.h3_endpoint.is_none()
                && let Some(conn) = self.core.pool.checkout_tcp(key, tcp_reuse())
            {
                deadline.check()?;
                return Ok(Some(TcpAdmission::Reuse(conn)));
            }
            let route = crate::pool::AliasRoute {
                target: key,
                tls,
                alternate,
                excluded: ctx.excluded,
            };
            return M::acquire_alias(
                &self.core,
                ctx.original_uri,
                ctx.authority_host,
                ctx.authority_port,
                route,
                bounded,
                deadline,
                ctx.attempt_observer,
                resolved,
            )
            .await;
        }
        #[cfg(not(feature = "rustls"))]
        let _ = (alternate, resolved);
        if bounded || ctx.version_fallback {
            let lookup = if reuse { tcp_reuse() } else { TcpReuse::Fresh };
            self.core
                .pool
                .acquire_tcp::<R>(key, lookup, deadline, ctx.attempt_observer)
                .await
                .map(Some)
        } else {
            Ok(None)
        }
    }
}

#[derive(Clone, Copy)]
struct AdmitConnectionContext<'a> {
    #[cfg(feature = "rustls")]
    original_uri: &'a http::Uri,
    #[cfg(feature = "rustls")]
    authority_host: &'a str,
    #[cfg(feature = "rustls")]
    authority_port: u16,
    auto_h1_owner: Option<&'a PoolKey>,
    can_use_pooled_connection: bool,
    version_fallback: bool,
    attempt_observer: Option<&'a crate::observer::AttemptObserver>,
    #[cfg(feature = "rustls")]
    h3_dispatch_selected: bool,
    #[cfg(feature = "rustls")]
    wait_h3: bool,
    #[cfg(feature = "rustls")]
    alias_tls: Option<&'a crate::tls::RustlsConnector>,
    #[cfg(feature = "rustls")]
    excluded: Option<&'a std::sync::Arc<crate::pool::RejectedAlias>>,
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
mod tests {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use http::Uri;

    use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
    use crate::proxy::{NoProxy, ProxyChain, ProxyConfig, ProxySettings};
    use crate::proxy_credential::CredentialResolver;
    use crate::runtime::fake::FakeRuntime;
    use crate::runtime::{ConnectorSend, SocketConfig, TransportLifetime};

    #[derive(Clone, Default)]
    struct DummyConnector;

    struct DummyStream;

    impl SocketConfig for DummyStream {
        fn set_keepalive(
            &self,
            _time: std::time::Duration,
            _interval: Option<std::time::Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    impl PollRead for DummyStream {
        fn poll_read(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            Poll::Ready(Ok(ReadStatus::Eof))
        }
    }

    impl PollWrite for DummyStream {
        fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl ConnectorSend for DummyConnector {
        type Stream = DummyStream;

        fn connect(
            &self,
            _addr: SocketAddr,
            _lifetime: TransportLifetime,
        ) -> impl std::future::Future<Output = io::Result<Self::Stream>> + Send {
            std::future::ready(Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "dummy",
            )))
        }
    }

    struct CountingCreds(Arc<AtomicUsize>);

    impl CredentialResolver for CountingCreds {
        fn resolve(&self, _proxy_key: &str) -> Option<(String, String)> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Some(("user".to_owned(), "pass".to_owned()))
        }
    }

    fn engine_with_proxy(
        proxy: Option<ProxySettings>,
        chain: Option<ProxyChain>,
    ) -> crate::HttpEngine<FakeRuntime, DummyConnector> {
        let mut builder = crate::HttpEngine::<FakeRuntime, DummyConnector>::builder_with_connector(
            DummyConnector,
        );
        if let Some(proxy) = proxy {
            builder = builder.proxy_settings(proxy);
        }
        if let Some(chain) = chain {
            builder = builder.proxy_chain(chain);
        }
        builder.build().unwrap()
    }

    #[test]
    fn alt_svc_target_is_direct_enforces_proxy_no_proxy_and_custom_path_rules() {
        let root_uri: Uri = "https://origin.example/public".parse().unwrap();
        let secret_uri: Uri = "https://origin.example/secret?x=1".parse().unwrap();
        let direct = engine_with_proxy(None, None);
        assert!(direct.inner.core.alt_svc_target_is_direct(
            &root_uri,
            "origin.example",
            Some("alt.example"),
            8443
        ));

        let cred_calls = Arc::new(AtomicUsize::new(0));
        let proxy = ProxyConfig::http("http://127.0.0.1:8080").unwrap();
        let settings = ProxySettings::all(proxy.clone())
            .no_proxy(NoProxy::new("origin.example:443,[::1]:443"))
            .proxy_credential_resolver(CountingCreds(Arc::clone(&cred_calls)));
        let proxied = engine_with_proxy(Some(settings), None);

        // Origin host + bypassed port is direct.
        assert!(proxied.inner.core.alt_svc_target_is_direct(
            &root_uri,
            "origin.example",
            None,
            443
        ));
        // Port-scoped NO_PROXY must NOT allow direct QUIC to a different port.
        assert!(!proxied.inner.core.alt_svc_target_is_direct(
            &root_uri,
            "origin.example",
            None,
            8443
        ));
        // Host outside NO_PROXY must NOT bypass HTTPS_PROXY via Alt-Svc.
        assert!(!proxied.inner.core.alt_svc_target_is_direct(
            &root_uri,
            "origin.example",
            Some("alt.example"),
            443
        ));
        // Bare and bracketed IPv6 literals respect NO_PROXY port rules.
        assert!(
            proxied
                .inner
                .core
                .alt_svc_target_is_direct(&root_uri, "[::1]", Some("::1"), 443)
        );
        assert!(proxied.inner.core.alt_svc_target_is_direct(
            &root_uri,
            "[::1]",
            Some("[::1]"),
            443
        ));
        assert!(!proxied.inner.core.alt_svc_target_is_direct(
            &root_uri,
            "[::1]",
            Some("::1"),
            8443
        ));
        // Malformed Alt-Svc host fails closed.
        assert!(!proxied.inner.core.alt_svc_target_is_direct(
            &root_uri,
            "origin.example",
            Some("bad host /"),
            443
        ));

        // Path-aware ProxySettings::custom must see the request's real path and query.
        let path_proxy = ProxyConfig::http("http://127.0.0.1:8080").unwrap();
        let custom_settings = ProxySettings::default().custom(move |uri| {
            (uri.host() == Some("alt.example") && uri.path().starts_with("/secret"))
                .then(|| path_proxy.clone())
        });
        let custom_engine = engine_with_proxy(Some(custom_settings), None);
        assert!(custom_engine.inner.core.alt_svc_target_is_direct(
            &root_uri,
            "origin.example",
            Some("alt.example"),
            443
        ));
        assert!(!custom_engine.inner.core.alt_svc_target_is_direct(
            &secret_uri,
            "origin.example",
            Some("alt.example"),
            443
        ));

        // ProxyChain always proxies without invoking credential resolvers.
        let chained = engine_with_proxy(
            Some(
                ProxySettings::default()
                    .proxy_credential_resolver(CountingCreds(Arc::clone(&cred_calls))),
            ),
            Some(ProxyChain::new(vec![proxy])),
        );
        assert!(!chained.inner.core.alt_svc_target_is_direct(
            &root_uri,
            "origin.example",
            None,
            443
        ));
        assert_eq!(
            cred_calls.load(Ordering::SeqCst),
            0,
            "Alt-Svc directness checks must not trigger ProxyCredentialResolver side effects"
        );
    }
}
