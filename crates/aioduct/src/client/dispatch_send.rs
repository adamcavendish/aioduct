#[cfg(feature = "rustls")]
mod alias;

use std::time::Duration;

use bytes::Bytes;
use http::Uri;
use http_body::Body as _;

use super::connection_lifecycle::{DispatchOutcome, PooledSendError};
use super::dispatch_machine::{
    AdaptiveProxyPlan, DirectConnectAction, DirectConnectComplete, DirectConnectEvent,
    DirectConnectMachine, DirectDialTarget, DirectOriginProtocol, DispatchMode, DispatchRouteInput,
    DispatchRoutePlan, FreshSendDecision, PooledSendContext, PooledSendDecision, ProxyPlan,
    capture_fresh_replay_head, classify_fresh_send_result, classify_pooled_send_result,
    configure_tcp_socket, finalize_direct_connection, observe_connection_acquired,
    observe_pool_lookup_result, observe_pool_lookup_start, select_direct_protocol,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::replay::ReplayReason;
use super::replay::StaleReplayBudget;
use super::request_replay::{ReplayableRequestHead, replay_request_send};
use super::{
    AttemptTimeouts, BodyReplayability, ConnectionDeadline, DispatchDeadline,
    FreshConnectionRequired, HttpEngineCore, HttpEngineSend,
};
use crate::body::RequestBodySend;
use crate::error::AioductError;
use crate::observer;
use crate::pool::{Candidate, PoolKey, PooledConnection, ProtocolHint, TcpAdmission, TcpReuse};
use crate::response::Response;
use crate::runtime::transport::DialTicket;
use crate::runtime::{ConnectorSend, RuntimePoll};
use crate::timeout::{FirstByte, UploadProgress};

// ── Send path (RuntimePoll + ConnectorSend) ──────────────────────────────────

fn observe_request_source(
    request: http::Request<RequestBodySend>,
    observer: Option<&crate::observer::SendAttemptObserver>,
) -> http::Request<RequestBodySend> {
    match observer.filter(|observer| observer.request_body_enabled()) {
        Some(observer) => {
            request.map(|body| crate::body::observe_request_body_send(body, observer.clone()))
        }
        None => request,
    }
}

impl<R: RuntimePoll, C: ConnectorSend, O> HttpEngineSend<R, C, O>
where
    O: crate::observer::Observer + Send + Sync + 'static,
    O::ConnectionObservation: Send + Sync,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_single_with_hint_send(
        &self,
        mut request: http::Request<RequestBodySend>,
        original_uri: &Uri,
        protocol: ProtocolHint,
        replay_body: Option<Bytes>,
        timeouts: AttemptTimeouts,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<Duration>,
        force_addr: Option<std::net::SocketAddr>,
        sign_stale_retries: bool,
        body_replayability: BodyReplayability,
        attempt_observer: Option<&crate::observer::SendAttemptObserver>,
    ) -> Result<Response, AioductError> {
        HttpEngineCore::<RequestBodySend>::start_observed_attempt(
            &mut request,
            original_uri,
            &crate::observer::NoopAttemptStartObserver,
        );
        request = observe_request_source(request, attempt_observer);
        if let Some(ref limiter) = self.core.rate_limiter {
            let admission = attempt_observer.and_then(|observer| observer.rate_limit());
            while !limiter.try_acquire() {
                let wait = limiter.wait_duration();
                R::sleep(wait).await;
            }
            if let Some(admission) = admission {
                admission.admitted();
            }
        }

        let first_byte = first_byte_timeout.map(FirstByte::new);
        let mut timer = std::pin::pin!(async {
            if let Some(clock) = &first_byte {
                clock.expired::<R>().await;
            }
        });
        let mut budget = StaleReplayBudget::default();
        loop {
            let outcome = {
                let mut dispatch = std::pin::pin!(self.dispatch_request(
                    request,
                    original_uri,
                    protocol,
                    &replay_body,
                    timeouts,
                    write_timeout,
                    first_byte.as_ref(),
                    force_addr,
                    sign_stale_retries,
                    body_replayability,
                    attempt_observer,
                    &mut budget,
                ));
                if first_byte.is_some() {
                    crate::timeout::race_deadline(dispatch.as_mut(), timer.as_mut())
                        .await
                        .ok_or(AioductError::ReadTimeout)??
                } else {
                    dispatch.await?
                }
            };
            match outcome {
                DispatchOutcome::Response(response) => return Ok(response),
                DispatchOutcome::Retry(prepared) => request = prepared,
                DispatchOutcome::RecoverH2(recovery) => {
                    let (head, deadline) = recovery.claim(
                        &mut budget,
                        &self.core.pool,
                        body_replayability,
                        timeouts,
                        first_byte.as_ref(),
                        |error, reason| {
                            if let Some(observer) = attempt_observer {
                                observer.transport_retry(error, reason);
                            }
                        },
                    )?;
                    let mut rebuild = std::pin::pin!(self.rebuild_request_send(
                        head,
                        &replay_body,
                        original_uri,
                        attempt_observer,
                        sign_stale_retries,
                        deadline,
                    ));
                    request = if first_byte.is_some() {
                        crate::timeout::race_deadline(rebuild.as_mut(), timer.as_mut())
                            .await
                            .ok_or(AioductError::ReadTimeout)??
                    } else {
                        rebuild.await?
                    };
                }
            }
        }
    }

    async fn rebuild_request_send(
        &self,
        head: ReplayableRequestHead,
        body: &Option<Bytes>,
        original_uri: &Uri,
        attempt_observer: Option<&observer::SendAttemptObserver>,
        sign: bool,
        deadline: DispatchDeadline,
    ) -> Result<http::Request<RequestBodySend>, AioductError> {
        let mut request = replay_request_send(head, body);
        HttpEngineCore::<RequestBodySend>::start_observed_attempt(
            &mut request,
            original_uri,
            &crate::observer::NoopAttemptStartObserver,
        );
        request = observe_request_source(request, attempt_observer);
        if sign
            && let Some(signature) = self
                .core
                .prepare_final_request_signature(original_uri, &mut request)?
        {
            deadline
                .before_dispatch(signature.sign_send())
                .await??
                .insert_into(request.headers_mut())?;
        }
        Ok(request)
    }

    fn record_pooled_checkout(
        &self,
        conn: &PooledConnection<RequestBodySend>,
        key: &crate::pool::PoolKey,
        attempt_observer: Option<&observer::SendAttemptObserver>,
    ) -> bool {
        let coalesced = conn.is_coalesced_for(key);
        if coalesced {
            self.core.pool.record_checkout_coalesced_hit();
            if let Some(observer) = attempt_observer
                && observer.acquisition_enabled()
            {
                observer.pool_lookup(observer::PoolLookupResult::Coalesced);
            }
        } else {
            self.core.pool.record_checkout_hit();
        }
        coalesced
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_request(
        &self,
        mut request: http::Request<RequestBodySend>,
        original_uri: &Uri,
        protocol: ProtocolHint,
        replay_body: &Option<Bytes>,
        timeouts: AttemptTimeouts,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
        force_addr: Option<std::net::SocketAddr>,
        sign_stale_retries: bool,
        body_replayability: BodyReplayability,
        attempt_observer: Option<&crate::observer::SendAttemptObserver>,
        stale_replay_budget: &mut StaleReplayBudget,
    ) -> Result<DispatchOutcome<RequestBodySend>, AioductError> {
        let fresh_connection_required = request
            .extensions()
            .get::<FreshConnectionRequired>()
            .is_some();
        let has_rejected_alias = request
            .extensions()
            .get::<std::sync::Arc<crate::pool::RejectedAlias>>()
            .is_some();
        let plan = DispatchRoutePlan::resolve(
            &self.core,
            DispatchRouteInput {
                original_uri,
                request_method: request.method(),
                request_version: request.version(),
                fresh_connection_required,
                has_rejected_alias,
                protocol_hint: protocol,
                force_addr,
                body_replayability,
                budget: stale_replay_budget,
                timeouts,
                first_byte_timeout,
                mode: DispatchMode::Send,
            },
        )?;
        let is_https = plan.is_https();
        let DispatchRoutePlan {
            mut recovery,
            version_fallback,
            destination,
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
        let mut h3_alt_svc = if direct_https {
            self.core.alt_svc_cache.lookup_h3(&pool_key.origin)
        } else {
            None
        };
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let prior_dial = request.extensions_mut().remove::<ConnectionDeadline>();
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if let Some(deadline) = prior_dial {
            deadline
                .admission_deadline(deadline.pool_wait_end)
                .check()?;
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let h3_dispatch_selected = direct_https
            && self.core.h3_endpoint.is_some()
            && (effective_protocol == ProtocolHint::Http3
                || (effective_protocol == ProtocolHint::Auto
                    && (self.core.prefer_h3 || h3_alt_svc.is_some())));
        #[cfg(all(feature = "rustls", not(feature = "http3")))]
        let h3_dispatch_selected = false;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        // Only replay a wire head that the HTTP/1.1 sender can encode.
        let allow_h3_version_fallback = effective_protocol == ProtocolHint::Auto
            && !self.core.prefer_h3
            && request.version() == http::Version::HTTP_11
            && h3_alt_svc.is_some();
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let allow_h3_version_fallback = false;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if h3_dispatch_selected {
            pool_key.select_h3_endpoint(authority, h3_alt_svc.as_ref());
        }

        let wait_h1 = self.core.pool.h1_wait_enabled(&pool_key);
        #[cfg(unix)]
        let wait_h1 = wait_h1 && self.core.unix_socket.is_none();
        // The replay was an automatic request. It can use an already-negotiated
        // H1 on that same TCP route, but its dial and wait key must require H1.
        let auto_h1_owner = (can_use_pooled_connection && version_fallback).then(|| {
            let mut owner = pool_key.clone();
            owner.protocol = ProtocolHint::Auto;
            owner
        });
        let tcp_reuse = match &auto_h1_owner {
            Some(owner) => TcpReuse::Http1Fallback(owner),
            None => TcpReuse::from(can_use_pooled_connection),
        };
        observe_pool_lookup_start(can_use_pooled_connection, &attempt_observer);
        let pooled_connection = can_use_pooled_connection
            .then(|| {
                #[cfg(all(feature = "http3", feature = "rustls"))]
                if h3_dispatch_selected {
                    return self.core.pool.checkout_h3(&pool_key);
                }
                self.core.pool.checkout_tcp(&pool_key, tcp_reuse)
            })
            .flatten();
        observe_pool_lookup_result(
            can_use_pooled_connection,
            pooled_connection.is_some(),
            &attempt_observer,
        );
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut connection_deadline =
            prior_dial.unwrap_or_else(|| timeouts.start_connection_for(recovery));
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let mut connection_deadline = timeouts.start_connection_for(recovery);
        let mut admitted_dial = None;
        let mut pre_resolved_addrs = None;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut alias_h3_resolution = None;

        #[cfg(all(feature = "http3", feature = "rustls"))]
        let alternate = h3_dispatch_selected && h3_alt_svc.is_some();
        #[cfg(not(all(feature = "rustls", feature = "http3")))]
        let alternate = false;
        #[cfg(feature = "rustls")]
        let alias_tls = self.core.tls.as_ref().filter(|tls| {
            can_use_pooled_connection
                && self.core.connection_coalescing
                && direct_https
                && force_addr.is_none()
                && (h3_dispatch_selected
                    || matches!(effective_protocol, ProtocolHint::Auto | ProtocolHint::Http2))
                && tls.can_verify_coalesced()
        });
        #[cfg(feature = "rustls")]
        let excluded = request
            .extensions()
            .get::<std::sync::Arc<crate::pool::RejectedAlias>>()
            .cloned();
        #[cfg(feature = "rustls")]
        let resolve_alias = async |key: &crate::pool::PoolKey, deadline: ConnectionDeadline| {
            let mut dns = attempt_observer
                .and_then(|o| o.acquisition_scope(observer::ConnectionAcquisitionPhase::Dns));
            let resolve_deadline = deadline.acquisition_deadline().end;
            let resolved = deadline
                .run::<R, _, _>(async {
                    #[cfg(feature = "http3")]
                    if let Some((host, port)) = &key.h3_endpoint {
                        return self
                            .core
                            .resolve_h3_authority::<R>(host, *port, resolve_deadline)
                            .await;
                    }
                    #[cfg(not(feature = "http3"))]
                    let _ = key;
                    self.core
                        .resolve_all_authority_on::<R>(
                            authority.host(),
                            authority.port_u16().unwrap_or(443),
                            resolve_deadline,
                        )
                        .await
                })
                .await;
            if let Some(dns) = &mut dns {
                dns.result(&resolved);
            }
            resolved
        };
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let wait_h3 = h3_dispatch_selected && self.core.pool.has_physical_limit();
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let wait_h3 = false;
        let admit =
            async |key: &PoolKey,
                   alternate: bool,
                   reuse: bool,
                   bounded: bool,
                   resolved: &mut Option<Result<Vec<std::net::SocketAddr>, AioductError>>,
                   deadline: &mut ConnectionDeadline|
                   -> Result<Option<TcpAdmission<RequestBodySend>>, AioductError> {
                #[cfg(feature = "rustls")]
                // A failed shared QUIC alternative falls back to the exact TCP
                // origin. Only a bounded H3 route already participates in the
                // cross-origin FIFO on fallback.
                if reuse
                    && (!h3_dispatch_selected || key.h3_endpoint.is_some() || wait_h3)
                    && let Some(tls) = alias_tls
                {
                    // The initial checkout was for QUIC. On TCP re-entry, give
                    // the origin its normal priority before starting alias DNS.
                    if h3_dispatch_selected
                        && key.h3_endpoint.is_none()
                        && let Some(conn) = self.core.pool.checkout_tcp(key, tcp_reuse)
                    {
                        deadline.check()?;
                        return Ok(Some(TcpAdmission::Reuse(conn)));
                    }
                    let route = crate::pool::AliasRoute {
                        target: key,
                        tls,
                        alternate,
                        excluded: excluded.as_ref(),
                    };
                    let lookup = resolve_alias(key, *deadline);
                    return alias::acquire::<R>(
                        &self.core,
                        route,
                        bounded,
                        deadline,
                        attempt_observer,
                        lookup,
                        resolved,
                    )
                    .await;
                }
                #[cfg(not(feature = "rustls"))]
                let _ = (alternate, resolved);
                if bounded || version_fallback {
                    let lookup = if reuse { tcp_reuse } else { TcpReuse::Fresh };
                    self.core
                        .pool
                        .acquire_tcp::<R, _>(key, lookup, deadline, attempt_observer)
                        .await
                        .map(Some)
                } else {
                    Ok(None)
                }
            };

        let pooled_connection = if pooled_connection.is_none() {
            #[cfg(all(feature = "http3", feature = "rustls"))]
            let resolved = if h3_dispatch_selected {
                &mut alias_h3_resolution
            } else {
                &mut pre_resolved_addrs
            };
            #[cfg(not(all(feature = "http3", feature = "rustls")))]
            let resolved = &mut pre_resolved_addrs;
            match admit(
                &pool_key,
                alternate,
                can_use_pooled_connection,
                wait_h1 || wait_h3 || pool_key.allows_tcp_h2(),
                resolved,
                &mut connection_deadline,
            )
            .await?
            {
                Some(TcpAdmission::Reuse(conn)) => Some(conn),
                Some(TcpAdmission::Dial(dials, active)) => {
                    admitted_dial = Some((dials, *active));
                    None
                }
                None => None,
            }
        } else {
            pooled_connection
        };

        let mut fresh_after_pooled_recovery = false;
        if let Some(mut conn) = pooled_connection {
            let coalesced = self.record_pooled_checkout(&conn, &pool_key, attempt_observer);
            let saved_request = can_stale_retry.then(|| ReplayableRequestHead::capture(&request));
            let req_method = request.method().clone();
            let req_body_empty = request.body().is_end_stream();
            observe_connection_acquired(&conn, &attempt_observer);
            #[cfg(all(feature = "http3", feature = "rustls"))]
            if conn.is_h3() {
                recovery.guard_h3_opening(&mut request);
            }
            recovery.check()?;
            let send_result = self
                .try_send_on_pooled_connection_with_first_byte_timeout(
                    &mut conn,
                    request,
                    original_uri.clone(),
                    write_timeout,
                    first_byte_timeout,
                )
                .await;
            let ctx = PooledSendContext {
                original_uri,
                host: authority.host(),
                pool_key: &pool_key,
                coalesced,
                allow_h3_version_fallback,
                replay_policy,
                timeouts,
                first_byte_timeout,
            };
            match classify_pooled_send_result(
                &self.core,
                &mut conn,
                send_result,
                saved_request,
                stale_replay_budget,
                &ctx,
                &attempt_observer,
            )? {
                PooledSendDecision::Response(resp) => {
                    if let Some(owner) = auto_h1_owner
                        && conn.key.as_ref() == Some(&owner)
                    {
                        pool_key = owner;
                    }
                    return Ok(DispatchOutcome::Response(
                        self.finish_response_send(
                            pool_key,
                            conn,
                            resp,
                            &req_method,
                            req_body_empty,
                        )
                        .await,
                    ));
                }
                PooledSendDecision::Retry(prepared) => return Ok(DispatchOutcome::Retry(prepared)),
                PooledSendDecision::RecoverH2(h2_recovery) => {
                    return Ok(DispatchOutcome::RecoverH2(h2_recovery));
                }
                PooledSendDecision::ContinueFresh {
                    request: recovered,
                    recovery: next_recovery,
                    clear_h3_alt_svc,
                } => {
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    if clear_h3_alt_svc {
                        h3_alt_svc = None;
                    }
                    #[cfg(not(all(feature = "http3", feature = "rustls")))]
                    let _ = clear_h3_alt_svc;
                    request = recovered;
                    recovery = next_recovery;
                }
                PooledSendDecision::RebuildAndRetry {
                    saved_request,
                    recovery: next_recovery,
                    return_as_retry,
                } => {
                    recovery = next_recovery;
                    request = self
                        .rebuild_request_send(
                            *saved_request,
                            replay_body,
                            original_uri,
                            attempt_observer,
                            sign_stale_retries,
                            recovery,
                        )
                        .await?;
                    if return_as_retry {
                        return Ok(DispatchOutcome::Retry(request));
                    }
                }
            }
            fresh_after_pooled_recovery = true;
        }

        if fresh_after_pooled_recovery {
            recovery.check()?;
            connection_deadline = timeouts.start_connection_for(recovery);
            // Recovery can select a different route for this request.
            #[cfg(all(feature = "http3", feature = "rustls"))]
            {
                alias_h3_resolution = None;
            }
        }

        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut pool_miss_recorded = false;
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let pool_miss_recorded = false;

        // When a proxy is configured, never attempt a direct HTTP/3 connection;
        // proxied requests must stay on the configured proxy path (HTTP CONNECT
        // or SOCKS tunnel).  HTTP/3 proxy tunneling (CONNECT-UDP) is not yet
        // supported.
        #[cfg(all(feature = "http3", feature = "rustls"))]
        'h3_dispatch: {
            if direct_https && let Some(endpoint) = &self.core.h3_endpoint {
                let used_alt_svc = h3_alt_svc.is_some();
                let opportunistic_h3 = effective_protocol == ProtocolHint::Auto
                    && !self.core.prefer_h3
                    && used_alt_svc;
                let use_h3 = effective_protocol == ProtocolHint::Http3
                    || (effective_protocol == ProtocolHint::Auto
                        && (self.core.prefer_h3 || used_alt_svc));
                if !use_h3 {
                    pool_key.h3_endpoint = None;
                    break 'h3_dispatch;
                }
                // A DNS/Alt-Svc fallback must drop the QUIC reservation before
                // the TCP acquisition under its own capacity key.
                let first_h3_dial = admitted_dial.take();
                // The body is still unsent. Carry its deadlines into normal
                // admission on the new route, including for one-shot uploads.
                let reroute = |mut request: http::Request<_>, deadline: ConnectionDeadline| {
                    request.extensions_mut().insert(deadline);
                    Ok(DispatchOutcome::Retry(request))
                };

                // A recovered request can deliberately bypass its failed alternative.
                // Otherwise even a direct H3 dial is subject to a first advertisement.
                let bypass_failed_alternative = alternate && !used_alt_svc;
                let route_is_current = |key: &PoolKey| {
                    bypass_failed_alternative
                        || self.core.alt_svc_cache.still_selects(key, used_alt_svc)
                };
                if first_h3_dial.is_some() && !route_is_current(&pool_key) {
                    return reroute(request, connection_deadline);
                }
                self.core.pool.record_checkout_miss();
                pool_miss_recorded = true;
                // The first physical connection owner also covers DNS when DNS
                // is performed here.  Retries replace it with a fresh owner;
                // do not create a second owner merely for reporting DNS.
                let connection_observation = self.begin_connection_observation();
                let dns_establishment = connection_observation
                    .as_ref()
                    .and_then(|owner| owner.establishment_scope());

                let (connect_host, h3_port) =
                    pool_key.select_h3_endpoint(authority, h3_alt_svc.as_ref());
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
                    let report_dns = connection_observation.as_ref().filter(|observation| {
                        observation
                            .interest()
                            .contains(observer::Interest::CONNECTION_ESTABLISHMENT)
                    });
                    if let Some(observation) = report_dns {
                        observation.emit(&observer::ConnectionObservationEvent::PhaseStarted {
                            phase: observer::ConnectionEstablishmentPhase::Dns,
                            at: observer::Instant::now(),
                        });
                    }
                    let mut dns_acquisition = attempt_observer.and_then(|observer| {
                        observer.acquisition_scope(observer::ConnectionAcquisitionPhase::Dns)
                    });
                    let lookup = self.core.resolve_h3_authority::<R>(
                        connect_host,
                        h3_port,
                        connection_deadline.acquisition_deadline().end,
                    );
                    let resolved = connection_deadline.run::<R, _, _>(lookup).await;
                    if let Some(acquisition) = &mut dns_acquisition {
                        acquisition.result(&resolved);
                    }
                    if resolved.is_ok()
                        && let Some(observation) = report_dns
                    {
                        observation.emit(&observer::ConnectionObservationEvent::PhaseCompleted {
                            phase: observer::ConnectionEstablishmentPhase::Dns,
                            at: observer::Instant::now(),
                        });
                    }
                    resolved
                };
                // Forced and pre-resolved routes also cross this boundary.
                let resolved = connection_deadline.check().and(resolved);
                if resolved.is_err() && !route_is_current(&pool_key) {
                    connection_deadline.check()?;
                    return reroute(request, connection_deadline);
                }
                if let Some(establishment) = &dns_establishment {
                    establishment.result(&resolved);
                }
                let addrs = match resolved {
                    Ok(addrs) => addrs,
                    Err(error @ (AioductError::Timeout | AioductError::ReadTimeout)) => {
                        return Err(error);
                    }
                    Err(error) => {
                        if opportunistic_h3 {
                            connection_deadline.request.check()?;
                            connection_deadline = timeouts.start_connection_for(recovery);
                            break 'h3_dispatch;
                        }
                        return Err(error);
                    }
                };
                let saved_request = body_replayability
                    .can_reproduce()
                    .then(|| ReplayableRequestHead::capture(&request));

                let attempt_connection_observation = connection_observation;
                let establishment = attempt_connection_observation
                    .as_ref()
                    .and_then(|owner| owner.establishment_scope());
                let (dials, mut active_reservation) = match first_h3_dial {
                    Some(first) => first,
                    None if matches!(endpoint, crate::h3_transport::Endpoints::Shared(_)) => {
                        self.core.pool.shared_h3_dials(&pool_key)
                    }
                    None => {
                        self.core
                            .pool
                            .acquire_fresh_dial::<R, _>(
                                &pool_key,
                                &mut connection_deadline,
                                attempt_observer,
                            )
                            .await?
                    }
                };
                let mut quic_acquisition = attempt_observer.and_then(|observer| {
                    observer.acquisition_scope(observer::ConnectionAcquisitionPhase::QuicConnect)
                });
                let h3_connect_fut = crate::h3_transport::connect_h3_addrs::<R>(
                    endpoint,
                    dials,
                    crate::h3_transport::DialTarget {
                        addrs: &addrs,
                        server_name: crate::tls::server_name_host(authority.host()),
                        is_current: || route_is_current(&pool_key),
                    },
                    self.core.connection_coalescing
                        && self
                            .core
                            .tls
                            .as_ref()
                            .is_some_and(|tls| tls.can_verify_coalesced()),
                    attempt_connection_observation,
                    || {
                        if let Some(acquisition) = &mut quic_acquisition {
                            acquisition.complete();
                        }
                    },
                );
                let connected = match connection_deadline.run::<R, _, _>(h3_connect_fut).await {
                    Ok(None) => return reroute(request, connection_deadline),
                    Ok(Some(connected)) => Ok(connected),
                    Err(error) => Err(error),
                };
                if let Some(acquisition) = &mut quic_acquisition {
                    acquisition.result(&connected);
                }
                if let Some(establishment) = &establishment {
                    establishment.result(&connected);
                }
                let (mut pooled, addr) = match connected {
                    Ok(connected) => connected,
                    Err(error @ (AioductError::Timeout | AioductError::ReadTimeout)) => {
                        return Err(error);
                    }
                    Err(error) => {
                        if opportunistic_h3 {
                            connection_deadline.request.check()?;
                            connection_deadline = timeouts.start_connection_for(recovery);
                            break 'h3_dispatch;
                        }
                        return Err(error);
                    }
                };

                pooled.remote_addr = Some(addr);
                pooled.alternative_service = used_alt_svc;
                self.core
                    .pool
                    .attach_active_reservation(&mut pooled, &mut active_reservation);
                let (first, notify) =
                    self.core
                        .share_multiplex(&pool_key, pooled, !self.core.no_connection_reuse);
                pooled = first;
                R::spawn_send(notify);
                if !self.core.no_connection_reuse {
                    self.core.pool.ensure_reaper::<R>();
                }
                let req_method = request.method().clone();
                let req_body_empty = request.body().is_end_stream();
                observe_connection_acquired(&pooled, &attempt_observer);
                recovery.guard_h3_opening(&mut request);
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
                        resp.set_remote_addr(pooled.remote_addr);
                        resp.set_tls_info(pooled.tls_info.clone());
                        return Ok(DispatchOutcome::Response(
                            self.finish_response_send(
                                pool_key,
                                pooled,
                                resp,
                                &req_method,
                                req_body_empty,
                            )
                            .await,
                        ));
                    }
                    Err(PooledSendError::Recovered { error, request }) => (error, Some(request)),
                    Err(PooledSendError::Failed(error)) => (error, None),
                };
                use crate::h3_transport::H3ReplayEvidence;
                let evidence = crate::h3_transport::replay_evidence(&error);
                if HttpEngineCore::should_evict_after_send_failure(&pooled, &error) {
                    pooled.retire_multiplex_transport();
                }
                drop(pooled);
                let reason = match evidence {
                    Some(H3ReplayEvidence::ProvenUnprocessed) if original.is_some() => {
                        ReplayReason::ExactRequestRecovered
                    }
                    Some(H3ReplayEvidence::ProvenUnprocessed) => ReplayReason::ProvenUnprocessed,
                    Some(H3ReplayEvidence::VersionFallback) if allow_h3_version_fallback => {
                        ReplayReason::VersionFallback
                    }
                    _ => return Err(error),
                };
                if !stale_replay_budget.claim(replay_policy, reason) {
                    return Err(error);
                }
                recovery = timeouts.recovery_deadline(first_byte_timeout);
                recovery.check()?;
                if let Some(original) = original {
                    return Ok(DispatchOutcome::Retry(*original));
                }
                let Some(saved_request) = saved_request else {
                    return Err(error);
                };
                request = self
                    .rebuild_request_send(
                        saved_request,
                        replay_body,
                        original_uri,
                        attempt_observer,
                        sign_stale_retries,
                        recovery,
                    )
                    .await?;
                return Ok(DispatchOutcome::Retry(request));
            }
        }

        #[cfg(all(feature = "http3", feature = "rustls"))]
        {
            // Every explicit H3 path above has returned. TCP admission uses
            // the origin route even when a QUIC candidate used an alternate.
            pool_key.h3_endpoint = None;
        }

        let admit_h2 = pool_key.allows_tcp_h2();
        let waited = if admit_h2 && admitted_dial.is_none() {
            // A stale pooled sender or an H3 fallback needs a new TCP admission.
            match admit(
                &pool_key,
                false,
                can_use_pooled_connection && !fresh_after_pooled_recovery,
                true,
                &mut pre_resolved_addrs,
                &mut connection_deadline,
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
        if let Some(mut conn) = waited {
            let coalesced = self.record_pooled_checkout(&conn, &pool_key, attempt_observer);
            let saved_request = can_stale_retry.then(|| ReplayableRequestHead::capture(&request));
            let req_method = request.method().clone();
            let req_body_empty = request.body().is_end_stream();
            observe_connection_acquired(&conn, &attempt_observer);
            recovery.check()?;
            let result = self
                .try_send_on_pooled_connection_with_first_byte_timeout(
                    &mut conn,
                    request,
                    original_uri.clone(),
                    write_timeout,
                    first_byte_timeout,
                )
                .await;
            let ctx = PooledSendContext {
                original_uri,
                host: authority.host(),
                pool_key: &pool_key,
                coalesced,
                allow_h3_version_fallback,
                replay_policy,
                timeouts,
                first_byte_timeout,
            };
            match classify_pooled_send_result(
                &self.core,
                &mut conn,
                result,
                saved_request,
                stale_replay_budget,
                &ctx,
                &attempt_observer,
            )? {
                PooledSendDecision::Response(resp) => {
                    return Ok(DispatchOutcome::Response(
                        self.finish_response_send(
                            pool_key,
                            conn,
                            resp,
                            &req_method,
                            req_body_empty,
                        )
                        .await,
                    ));
                }
                PooledSendDecision::Retry(prepared) => return Ok(DispatchOutcome::Retry(prepared)),
                PooledSendDecision::RecoverH2(h2_recovery) => {
                    return Ok(DispatchOutcome::RecoverH2(h2_recovery));
                }
                PooledSendDecision::ContinueFresh {
                    request: recovered,
                    recovery: next_recovery,
                    ..
                } => {
                    request = recovered;
                    recovery = next_recovery;
                    connection_deadline = timeouts.start_connection_for(recovery);
                }
                PooledSendDecision::RebuildAndRetry {
                    saved_request,
                    recovery: next_recovery,
                    ..
                } => {
                    recovery = next_recovery;
                    request = self
                        .rebuild_request_send(
                            *saved_request,
                            replay_body,
                            original_uri,
                            attempt_observer,
                            sign_stale_retries,
                            recovery,
                        )
                        .await?;
                    connection_deadline = timeouts.start_connection_for(recovery);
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
        let (mut pooled, pending_h1_probe) = if let Some(unix_path) = unix_socket {
            // unix_path is unused on non-unix or when neither tokio nor smol is active
            #[cfg(not(all(unix, any(feature = "tokio", feature = "smol"))))]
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
                let connect_fut = async {
                    let (candidate, ticket, observe) = dials.start::<R>().await?;
                    R::spawn_send(observe);
                    #[cfg(any(feature = "tokio", feature = "smol"))]
                    {
                        use crate::runtime::transport::{UnixTransport, connect_unix};
                        let force_h2c = matches!(
                            effective_protocol,
                            ProtocolHint::Http2 | ProtocolHint::H2c | ProtocolHint::AdaptiveH2c
                        );
                        let io = connect_unix::<R>(ticket, unix_path.clone()).await?;
                        let mut conn = match io {
                            #[cfg(feature = "tokio")]
                            UnixTransport::Tokio(stream) => {
                                self.connect_plaintext_with_hint_observed(
                                    stream,
                                    force_h2c,
                                    observation.clone(),
                                    candidate.group(),
                                )
                                .await?
                            }
                            #[cfg(feature = "smol")]
                            UnixTransport::Smol(stream) => {
                                self.connect_plaintext_with_hint_observed(
                                    stream,
                                    force_h2c,
                                    observation.clone(),
                                    candidate.group(),
                                )
                                .await?
                            }
                        };
                        candidate.attach(&mut conn);
                        Ok(conn)
                    }
                    #[cfg(not(any(feature = "tokio", feature = "smol")))]
                    {
                        drop((candidate, ticket));
                        Err(AioductError::Unsupported(
                            "Unix socket support requires Tokio or smol".into(),
                        ))
                    }
                };
                let result = connection_deadline.run::<R, _, _>(connect_fut).await;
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
                        .acquire_fresh_dial::<R, _>(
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
            if let Some(proxy_plan) = proxy_plan.as_ref() {
                match proxy_plan {
                    ProxyPlan::AdaptiveH2c(adaptive) => {
                        let AdaptiveProxyPlan {
                            h2_plan,
                            h1_plan,
                            probe_key,
                        } = adaptive.as_ref();
                        let (conn, token) = self
                            .connect_via_proxy_plan_adaptive_h2c_send(
                                &dials,
                                h2_plan,
                                h1_plan,
                                force_addr,
                                probe_key,
                                attempt_observer,
                                connection_deadline,
                            )
                            .await?;
                        (conn, token.map(Box::new))
                    }
                    ProxyPlan::Standard(plan) => {
                        let conn = self
                            .connect_via_proxy_plan_send(
                                &dials,
                                plan,
                                force_addr,
                                super::h2_peer_settings::H2PeerSettingsRequirement::NotRequired,
                                attempt_observer,
                                connection_deadline,
                            )
                            .await?;
                        (conn, None)
                    }
                }
            } else {
                let host = authority.host();
                let port = destination.effective_port();

                // The initial owner spans DNS, transport and protocol acceptance.
                // An adaptive fallback creates a separate physical owner below.
                let mut connection_observation = self.begin_connection_observation();
                let establishment = connection_observation
                    .as_ref()
                    .and_then(|owner| owner.establishment_scope());
                let addrs = if let Some(addr) = force_addr {
                    if let Some(observer) = attempt_observer {
                        observer.acquisition_skipped(
                            observer::ConnectionAcquisitionPhase::Dns,
                            observer::PhaseSkipReason::BypassedByConfiguration,
                        );
                    }
                    vec![addr]
                } else if let Some(resolved) = pre_resolved_addrs.take() {
                    if let Some(establishment) = &establishment {
                        establishment.result(&resolved);
                    }
                    resolved?
                } else {
                    if let Some(observation) = connection_observation.as_ref() {
                        observation.emit_establishment_phase_started(
                            observer::ConnectionEstablishmentPhase::Dns,
                        );
                    }
                    let mut dns_acquisition = attempt_observer.as_ref().and_then(|observer| {
                        observer.acquisition_scope(observer::ConnectionAcquisitionPhase::Dns)
                    });
                    let lookup = self.core.resolve_all_authority_on::<R>(
                        host,
                        port,
                        connection_deadline.acquisition_deadline().end,
                    );
                    let resolved = connection_deadline.run::<R, _, _>(lookup).await;
                    if let Some(acquisition) = &mut dns_acquisition {
                        acquisition.result(&resolved);
                    }
                    let addrs = match resolved {
                        Ok(addrs) => addrs,
                        Err(error) => {
                            if let Some(observation) = connection_observation.as_ref() {
                                observation.establishment_failed(&error);
                            }
                            return Err(error);
                        }
                    };
                    if let Some(observation) = connection_observation.as_ref() {
                        observation.emit_establishment_phase_completed(
                            observer::ConnectionEstablishmentPhase::Dns,
                        );
                    }
                    addrs
                };

                if let Err(error) = connection_deadline.check() {
                    if let Some(establishment) = &establishment {
                        establishment.failed(&error);
                    }
                    return Err(error);
                }
                let effective_protocol = select_direct_protocol(
                    &self.core,
                    &mut dials,
                    &addrs,
                    &mut active_reservation,
                    h2c_probe_key.as_deref(),
                );

                let mut tcp_acquisition = attempt_observer.as_ref().and_then(|observer| {
                    observer.acquisition_scope(observer::ConnectionAcquisitionPhase::TcpConnect)
                });
                let mut tls_acquisition = observer::AcquisitionPhases::new(attempt_observer);
                let mut fallback_establishment = None;
                let connect_fut = async {
                    let mut machine = DirectConnectMachine::new(
                        &self.core,
                        &addrs,
                        host,
                        is_https,
                        effective_protocol,
                        h2c_probe_key.as_deref(),
                    );
                    let mut event = DirectConnectEvent::Start;
                    let mut current_stream = None;
                    let mut current_candidate: Option<
                        Candidate<PooledConnection<RequestBodySend>>,
                    > = None;
                    let mut current_observation = connection_observation.take();

                    loop {
                        match machine.step(event) {
                            DirectConnectAction::DialTcp(DirectDialTarget::Initial(addrs)) => {
                                if let Some(observation) = current_observation.as_ref() {
                                    observation.emit_establishment_phase_started(
                                        observer::ConnectionEstablishmentPhase::TcpConnect,
                                    );
                                }
                                #[cfg(feature = "tracing")]
                                tracing::trace!(addrs = ?addrs, "tcp.connect.start");
                                let dial = self
                                    .dial_candidates(
                                        &dials,
                                        addrs,
                                        Some(original_uri),
                                        current_observation.as_ref(),
                                    )
                                    .await;
                                event = match dial {
                                    Ok(((tcp_stream, candidate), addr)) => {
                                        if let Some(observation) = current_observation.as_ref() {
                                            observation.emit_establishment_phase_completed(
                                                observer::ConnectionEstablishmentPhase::TcpConnect,
                                            );
                                        }
                                        if let Some(acquisition) = &mut tcp_acquisition {
                                            acquisition.complete();
                                        }
                                        match configure_tcp_socket(&self.core, &tcp_stream, addr) {
                                            Ok(()) => {
                                                #[cfg(feature = "tracing")]
                                                tracing::trace!(addr = %addr, "tcp.connect.done");
                                                current_stream = Some(tcp_stream);
                                                current_candidate = Some(candidate);
                                                DirectConnectEvent::Dialed(Ok(addr))
                                            }
                                            Err(error) => DirectConnectEvent::Dialed(Err(error)),
                                        }
                                    }
                                    Err(error) => DirectConnectEvent::Dialed(Err(error)),
                                };
                            }
                            DirectConnectAction::DialTcp(DirectDialTarget::H1Redial(addr)) => {
                                let fallback_observation = self.begin_connection_observation();
                                fallback_establishment = fallback_observation
                                    .as_ref()
                                    .and_then(|owner| owner.establishment_scope());
                                tls_acquisition
                                    .start(observer::ConnectionAcquisitionPhase::TcpConnect);
                                current_candidate = None;
                                current_stream = None;
                                let dial = self
                                    .dial_candidates(
                                        &dials.h1_redial(),
                                        &[addr],
                                        Some(original_uri),
                                        fallback_observation.as_ref(),
                                    )
                                    .await;
                                event = match dial {
                                    Ok(((stream2, fallback), _)) => {
                                        tls_acquisition.complete();
                                        match configure_tcp_socket(&self.core, &stream2, addr) {
                                            Ok(()) => {
                                                current_stream = Some(stream2);
                                                current_candidate = Some(fallback);
                                                current_observation = fallback_observation;
                                                DirectConnectEvent::Dialed(Ok(addr))
                                            }
                                            Err(error) => DirectConnectEvent::Dialed(Err(error)),
                                        }
                                    }
                                    Err(error) => DirectConnectEvent::Dialed(Err(error)),
                                };
                            }
                            DirectConnectAction::EstablishProtocol {
                                protocol,
                                remote_addr,
                            } => {
                                let (Some(tcp_stream), Some(candidate)) =
                                    (current_stream.take(), current_candidate.as_ref())
                                else {
                                    return Err(AioductError::Other(
                                        "direct TCP stream or candidate unexpectedly missing"
                                            .into(),
                                    ));
                                };
                                let group = candidate.group();
                                let observation = current_observation.take();
                                let established = match protocol {
                                    DirectOriginProtocol::Tls {
                                        server_name,
                                        protocol_hint,
                                    } => {
                                        tls_acquisition.start(
                                            observer::ConnectionAcquisitionPhase::TlsHandshake,
                                        );
                                        self.connect_tls_with_hint_observed_with_owner(
                                            tcp_stream,
                                            server_name,
                                            protocol_hint,
                                            observation,
                                            group,
                                            |_, _| tls_acquisition.complete(),
                                        )
                                        .await
                                    }
                                    DirectOriginProtocol::Http1 { commit_h1 } => {
                                        if commit_h1 {
                                            candidate.commit_h1();
                                        }
                                        self.connect_h1_with_observation(
                                            tcp_stream,
                                            observation,
                                            group,
                                        )
                                        .await
                                    }
                                    DirectOriginProtocol::Http2 { settings } => {
                                        self.handshake_h2(tcp_stream, observation, settings, group)
                                            .await
                                    }
                                }
                                .map_err(|error| error.with_remote_addr(remote_addr));
                                event = match established {
                                    Ok(mut conn) => {
                                        match machine
                                            .step(DirectConnectEvent::ProtocolEstablished(Ok(())))
                                        {
                                            DirectConnectAction::Finish(Ok(
                                                DirectConnectComplete {
                                                    remote_addr,
                                                    pending_h1_probe,
                                                },
                                            )) => {
                                                let Some(candidate) = current_candidate.take()
                                                else {
                                                    return Err(AioductError::Other(
                                                        "direct candidate unexpectedly missing at completion"
                                                            .into(),
                                                    ));
                                                };
                                                finalize_direct_connection(
                                                    &mut conn,
                                                    candidate,
                                                    remote_addr,
                                                );
                                                return Ok::<_, AioductError>((
                                                    conn,
                                                    pending_h1_probe,
                                                ));
                                            }
                                            DirectConnectAction::Finish(Err(error)) => {
                                                return Err(error);
                                            }
                                            _ => {
                                                return Err(AioductError::Other(
                                                    "unexpected direct connect action after protocol establish"
                                                        .into(),
                                                ));
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        DirectConnectEvent::ProtocolEstablished(Err(error))
                                    }
                                };
                            }
                            DirectConnectAction::Finish(Err(error)) => return Err(error),
                            DirectConnectAction::Finish(Ok(_)) => {
                                return Err(AioductError::Other(
                                    "direct connect finished without protocol establishment".into(),
                                ));
                            }
                        }
                    }
                };

                let result = connection_deadline.run::<R, _, _>(connect_fut).await;
                tls_acquisition.finish(result.as_ref().err());
                if let Some(establishment) = &fallback_establishment {
                    establishment.result(&result);
                }
                if let Some(acquisition) = &mut tcp_acquisition {
                    acquisition.result(&result);
                }
                if let Some(establishment) = &establishment {
                    establishment.result(&result);
                }
                result?
            }
        };

        self.core
            .pool
            .attach_tcp(&mut pool_key, &mut pooled, &mut active_reservation);

        // For H2/H3, check in the original connection immediately so concurrent
        // requests can multiplex onto it, and use a clone for this request.
        if pooled.is_h2_or_h3() {
            if can_use_pooled_connection {
                self.core.pool.ensure_reaper::<R>();
            }
            let (first, notify) =
                self.core
                    .share_multiplex(&pool_key, pooled, can_use_pooled_connection);
            pooled = first;
            R::spawn_send(notify);
        }
        active_reservation.established(&pooled);

        let req_method = request.method().clone();
        let req_body_empty = request.body().is_end_stream();
        observe_connection_acquired(&pooled, &attempt_observer);
        recovery.check()?;
        let saved_request =
            capture_fresh_replay_head(&pooled, &request, stale_replay_budget, replay_policy);
        let result = self
            .send_on_connection_with_first_byte_timeout(
                &mut pooled,
                request,
                original_uri.clone(),
                write_timeout,
                first_byte_timeout,
            )
            .await;
        match classify_fresh_send_result(
            &self.core,
            &mut pooled,
            result,
            saved_request,
            pending_h1_probe,
        )? {
            FreshSendDecision::Response(resp) => Ok(DispatchOutcome::Response(
                self.finish_response_send(pool_key, pooled, resp, &req_method, req_body_empty)
                    .await,
            )),
            FreshSendDecision::RecoverH2(h2_recovery) => {
                Ok(DispatchOutcome::RecoverH2(h2_recovery))
            }
        }
    }

    /// Direct singleton dials retain the configured Tower layer. Bound, racing,
    /// and first-proxy dials use the native connector as before.
    pub(super) async fn dial_candidates(
        &self,
        dials: &crate::pool::DialCandidates<PooledConnection<RequestBodySend>>,
        addrs: &[std::net::SocketAddr],
        direct_uri: Option<&Uri>,
        observation: Option<&crate::observer::ConnectionObservationOwner>,
    ) -> Result<
        (
            (
                C::Stream,
                crate::pool::Candidate<PooledConnection<RequestBodySend>>,
            ),
            std::net::SocketAddr,
        ),
        AioductError,
    > {
        let local = self.core.local_address;
        crate::happy_eyeballs::race::<R, _, _, _, _>(
            addrs,
            observer::TransportKind::Tcp,
            observation,
            || async {
                let (candidate, ticket, observe) = dials.start::<R>().await?;
                R::spawn_send(observe);
                Ok((candidate, ticket))
            },
            |(candidate, ticket), addr, started| async move {
                let ticket = ticket.with_start(started);
                let result = if let Some(uri) = direct_uri.filter(|_| addrs.len() == 1) {
                    self.dial_tcp(uri, addr, local, ticket)
                        .await
                        .map_err(|error| AioductError::Io(error).with_remote_addr(addr))
                } else {
                    crate::runtime::transport::connect_send::<R, C>(
                        &self.connector,
                        addr,
                        local,
                        ticket,
                    )
                    .await
                    .map_err(AioductError::Io)
                };
                result.map(|stream| (stream, candidate))
            },
        )
        .await
    }

    pub(crate) async fn dial_tcp(
        &self,
        _uri: &Uri,
        addr: std::net::SocketAddr,
        local: Option<std::net::IpAddr>,
        ticket: DialTicket,
    ) -> std::io::Result<C::Stream> {
        #[cfg(feature = "tower")]
        if local.is_none()
            && let Some(slot) = &self.tower_connector
        {
            return slot
                .get::<C>()
                .connect(crate::connector::ConnectInfo::new(
                    _uri.clone(),
                    addr,
                    ticket,
                ))
                .await;
        }
        crate::runtime::transport::connect_send::<R, C>(&self.connector, addr, local, ticket).await
    }

    async fn send_on_connection_with_first_byte_timeout(
        &self,
        conn: &mut PooledConnection<RequestBodySend>,
        request: http::Request<RequestBodySend>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
    ) -> Result<Response, AioductError> {
        let (request, upload) = UploadProgress::prepare(
            request,
            conn.version(),
            write_timeout,
            http_body_util::BodyExt::boxed_unsync,
        );
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare(request, http_body_util::BodyExt::boxed_unsync),
            None => request,
        };
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let measure_tcp = self.core.h3_endpoint.is_some() && !conn.is_h3();
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let fut = HttpEngineCore::send_on_connection_send::<R>(
            conn,
            request,
            original_uri,
            write_timeout,
        );
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let fut = HttpEngineCore::send_on_connection(
            conn,
            request,
            original_uri,
            crate::observer::NoopAttemptStartObserver,
        );
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let fut = crate::alt_svc::RequestTime::measure(measure_tcp, fut);
        UploadProgress::watch::<R, _, _>(upload, fut).await
    }

    async fn try_send_on_pooled_connection_with_first_byte_timeout(
        &self,
        conn: &mut PooledConnection<RequestBodySend>,
        request: http::Request<RequestBodySend>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
    ) -> Result<Response, PooledSendError<RequestBodySend>> {
        let (request, upload) = UploadProgress::prepare(
            request,
            conn.version(),
            write_timeout,
            http_body_util::BodyExt::boxed_unsync,
        );
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare(request, http_body_util::BodyExt::boxed_unsync),
            None => request,
        };
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let measure_tcp = self.core.h3_endpoint.is_some() && !conn.is_h3();
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let future = HttpEngineCore::try_send_on_pooled_connection_send::<R>(
            conn,
            request,
            original_uri,
            write_timeout,
        );
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let future = HttpEngineCore::try_send_on_pooled_connection(
            conn,
            request,
            original_uri,
            crate::observer::NoopAttemptStartObserver,
        );
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let future = crate::alt_svc::RequestTime::measure(measure_tcp, future);
        let result = UploadProgress::watch::<R, _, _>(upload, future).await;
        if matches!(result, Err(PooledSendError::Failed(_)))
            && let Some(clock) = first_byte_timeout
        {
            clock.clear();
        }
        result
    }
}
