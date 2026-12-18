#[cfg(feature = "rustls")]
mod alias;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod h3;

use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri};
use http_body::Body as _;

use super::connection_lifecycle::{
    ConnectionSource, DispatchOutcome, PooledSendError, observe_connection_acquired,
    observe_pool_lookup_result, observe_pool_lookup_start, observe_transport_retry,
};
use super::direct::{BalancedConnection, DirectRoute};
use super::dispatch_machine::{
    AdaptiveProxyPlan, DispatchMode, DispatchRouteInput, DispatchRoutePlan, FreshSendDecision,
    PooledSendContext, PooledSendDecision, ProxyPlan, capture_fresh_replay_head,
    classify_fresh_send_result, classify_pooled_send_result,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::replay::ReplayReason;
use super::replay::StaleReplayBudget;
use super::request_replay::{ReplayableRequestHead, replay_request};
use super::{
    AttemptTimeouts, BodyReplayability, ConnectionDeadline, DispatchDeadline,
    FreshConnectionRequired, HttpEngineCore, HttpEngineSend,
};
use crate::body::BoxBodySend;
use crate::error::AioductError;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::h3_transport::{
    Endpoints, H3Acquisition, H3ReplayEvidence, permits_tcp_fallback, replay_evidence,
};
use crate::mode::SendMode;
use crate::observer::{self, AttemptObserver, Observer};
use crate::pool::{PoolKey, PooledConnection, ProtocolHint, RetryPeers, TcpAdmission, TcpReuse};
use crate::response::Response;
use crate::runtime::{ConnectorSend, RuntimePoll};
use crate::timeout::{FirstByte, UploadProgress};

// ── Send path (RuntimePoll + ConnectorSend) ──────────────────────────────────

fn observe_request_source(
    request: Request<BoxBodySend>,
    observer: Option<&AttemptObserver>,
) -> Request<BoxBodySend> {
    match observer.filter(|observer| observer.request_body_enabled()) {
        Some(observer) => {
            request.map(|body| crate::body::observe_request_body_send(body, observer.clone()))
        }
        None => request,
    }
}

impl<R: RuntimePoll, C: ConnectorSend, O: Observer> HttpEngineSend<R, C, O> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_single_with_hint_send(
        &self,
        mut request: Request<BoxBodySend>,
        original_uri: &Uri,
        protocol: ProtocolHint,
        replay_body: Option<Bytes>,
        timeouts: AttemptTimeouts,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<Duration>,
        force_addr: Option<std::net::SocketAddr>,
        sign_stale_retries: bool,
        body_replayability: BodyReplayability,
        attempt_observer: Option<&AttemptObserver>,
        retry_peers: Option<&mut RetryPeers>,
    ) -> Result<Response, AioductError> {
        HttpEngineCore::<BoxBodySend>::start_observed_attempt(&mut request, original_uri);
        request = observe_request_source(request, attempt_observer);
        if let Some(ref limiter) = self.core.rate_limiter {
            let admission = attempt_observer.and_then(|observer| observer.rate_limit());
            limiter.acquire::<R>().await;
            if let Some(admission) = admission {
                admission.admitted();
            }
        }

        let first_byte = first_byte_timeout.map(FirstByte::for_runtime::<R>);
        let mut timer = pin!(async {
            if let Some(clock) = &first_byte {
                clock.expired::<R>().await;
            }
        });
        let mut budget = StaleReplayBudget::for_dispatch(retry_peers);
        loop {
            let outcome = {
                let mut dispatch = pin!(self.dispatch_request(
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
                    let mut rebuild = pin!(self.rebuild_request_send(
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
        attempt_observer: Option<&AttemptObserver>,
        sign: bool,
        deadline: DispatchDeadline,
    ) -> Result<Request<BoxBodySend>, AioductError> {
        let mut request = replay_request::<SendMode>(head, body);
        HttpEngineCore::<BoxBodySend>::start_observed_attempt(&mut request, original_uri);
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
        conn: &PooledConnection<BoxBodySend>,
        key: &crate::pool::PoolKey,
        attempt_observer: Option<&AttemptObserver>,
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
        mut request: Request<BoxBodySend>,
        original_uri: &Uri,
        protocol: ProtocolHint,
        replay_body: &Option<Bytes>,
        timeouts: AttemptTimeouts,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
        force_addr: Option<std::net::SocketAddr>,
        sign_stale_retries: bool,
        body_replayability: BodyReplayability,
        attempt_observer: Option<&AttemptObserver>,
        stale_replay_budget: &mut StaleReplayBudget<'_>,
    ) -> Result<DispatchOutcome<BoxBodySend>, AioductError> {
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
        let mut h3_alt_svc = if !direct_https {
            None
        } else if !balanced {
            self.core.alt_svc_cache.lookup_h3(&pool_key.origin)
        } else if effective_protocol == ProtocolHint::Auto && !self.core.prefer_h3 {
            self.core
                .alt_svc_cache
                .origin_h3_port(&pool_key.origin)
                .map(|port| (None, port))
        } else {
            // Required H3 always uses the managed origin, independently of advertisements.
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
        let tcp_reuse = || match &auto_h1_owner {
            Some(owner) => TcpReuse::Http1Fallback(owner),
            None => TcpReuse::from(can_use_pooled_connection),
        };
        let direct = DirectRoute {
            uri: original_uri,
            destination: &destination,
            probe_key: h2c_probe_key.as_deref(),
            auto_h1_owner: auto_h1_owner.as_ref(),
            observer: attempt_observer,
        };
        let pooled_connection = if balanced {
            None
        } else {
            observe_pool_lookup_start(can_use_pooled_connection, attempt_observer);
            let pooled_connection = can_use_pooled_connection
                .then(|| {
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    if h3_dispatch_selected {
                        return self.core.pool.checkout_h3(&pool_key);
                    }
                    self.core.pool.checkout_tcp(&pool_key, tcp_reuse())
                })
                .flatten();
            observe_pool_lookup_result(
                can_use_pooled_connection,
                pooled_connection.is_some(),
                attempt_observer,
            );
            pooled_connection
        };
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
                && !balanced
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
                   -> Result<Option<TcpAdmission<BoxBodySend>>, AioductError> {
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
                        && let Some(conn) = self.core.pool.checkout_tcp(key, tcp_reuse())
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
                    let lookup = if reuse { tcp_reuse() } else { TcpReuse::Fresh };
                    self.core
                        .pool
                        .acquire_tcp::<R>(key, lookup, deadline, attempt_observer)
                        .await
                        .map(Some)
                } else {
                    Ok(None)
                }
            };

        let mut pooled_connection = if !balanced && pooled_connection.is_none() {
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
        // Keep discovery active until the sender has been published or consumed.
        let mut _activity;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let mut acquired_h3 = None;
        let balanced_fresh = loop {
            let reuse = can_use_pooled_connection && !fresh_after_pooled_recovery;
            #[cfg(all(feature = "http3", feature = "rustls"))]
            if balanced
                && pool_key.h3_endpoint.is_some()
                && let Some(endpoint) = &self.core.h3_endpoint
            {
                let lookup =
                    self.discover(original_uri, connection_deadline.acquisition_deadline());
                _activity = direct.discover(lookup).await?;
                connection_deadline.check()?;
                let advertised = h3_alt_svc.is_some();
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
                    Err(error) if advertised && permits_tcp_fallback(&error) => Err(error),
                    Err(error) => return Err(error),
                    Ok(TcpAdmission::Reuse(conn)) => Ok(Some(H3Acquisition::Reuse(conn))),
                    Ok(TcpAdmission::Dial(dials, active)) => {
                        let current = || {
                            !advertised
                                || self
                                    .core
                                    .alt_svc_cache
                                    .still_advertises_origin_h3(&pool_key.origin)
                        };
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
                        let dial = direct.prepare_h3_dial(
                            &pool_key,
                            endpoint,
                            &addrs,
                            advertised,
                            connection_deadline,
                        );
                        let connect = self.core.dial_h3::<R>(
                            dial,
                            dials,
                            *active,
                            self.begin_connection_observation(),
                            current,
                        );
                        pin!(connect).await
                    }
                };
                match result {
                    Ok(Some(H3Acquisition::Reuse(conn))) => pooled_connection = Some(conn),
                    Ok(Some(fresh @ H3Acquisition::Fresh(_))) => {
                        self.core.pool.record_checkout_miss();
                        acquired_h3 = Some(fresh);
                        break None;
                    }
                    Ok(None) => {
                        return Ok(h3::reroute(
                            request,
                            connection_deadline,
                            fresh_after_pooled_recovery,
                        ));
                    }
                    Err(error) if advertised && permits_tcp_fallback(&error) => {
                        connection_deadline.request.check()?;
                        connection_deadline = timeouts.start_connection_for(recovery);
                        h3_alt_svc = None;
                        pool_key.h3_endpoint = None;
                        continue;
                    }
                    Err(error) => {
                        self.core.pool.record_checkout_miss();
                        return Err(error);
                    }
                }
            }
            let mut conn = if let Some(conn) = pooled_connection.take() {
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
                break None;
            };

            let coalesced = self.record_pooled_checkout(&conn, &pool_key, attempt_observer);
            let saved_request = can_stale_retry.then(|| ReplayableRequestHead::capture(&request));
            let req_method = request.method().clone();
            let req_body_empty = request.body().is_end_stream();
            observe_connection_acquired(&conn, ConnectionSource::Reused, attempt_observer);
            #[cfg(all(feature = "http3", feature = "rustls"))]
            if conn.is_h3() {
                recovery.guard_h3_opening(&mut request);
            }
            recovery.check()?;
            stale_replay_budget.sending(&conn);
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
            )? {
                PooledSendDecision::Response(resp) => {
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    self.core.alt_svc_cache.observe_h3_response(
                        &pool_key,
                        h3_alt_svc.is_some(),
                        resp.status(),
                    );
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
                        if balanced
                            && effective_protocol == ProtocolHint::Auto
                            && !self.core.prefer_h3
                        {
                            pool_key.h3_endpoint = None;
                        }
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
                    stale_error,
                } => {
                    observe_transport_retry(
                        &stale_error,
                        stale_replay_budget.reason(),
                        attempt_observer,
                    );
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
            if !balanced {
                break None;
            }
            connection_deadline = timeouts.start_connection_for(recovery);
        };

        if !balanced && fresh_after_pooled_recovery {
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
            if !balanced
                && direct_https
                && let Some(endpoint) = &self.core.h3_endpoint
            {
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
                // A recovered request can deliberately bypass its failed alternative.
                // Otherwise even a direct H3 dial is subject to a first advertisement.
                let bypass_failed_alternative = alternate && !used_alt_svc;
                let route_is_current = |key: &PoolKey| {
                    bypass_failed_alternative
                        || self.core.alt_svc_cache.still_selects(key, used_alt_svc)
                };
                if first_h3_dial.is_some() && !route_is_current(&pool_key) {
                    return Ok(h3::reroute(
                        request,
                        connection_deadline,
                        fresh_after_pooled_recovery,
                    ));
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
                let (dials, active_reservation) = match first_h3_dial {
                    Some(first) => first,
                    None if matches!(endpoint, Endpoints::Shared(_)) => {
                        self.core.pool.shared_h3_dials(&pool_key)
                    }
                    None => {
                        self.core
                            .pool
                            .acquire_fresh_dial::<R>(
                                &pool_key,
                                &mut connection_deadline,
                                attempt_observer,
                            )
                            .await?
                    }
                };
                let dial = direct.prepare_h3_dial(
                    &pool_key,
                    endpoint,
                    &addrs,
                    used_alt_svc,
                    connection_deadline,
                );
                let connect = self.core.dial_h3::<R>(
                    dial,
                    dials,
                    active_reservation,
                    connection_observation,
                    || route_is_current(&pool_key),
                );
                acquired_h3 = match pin!(connect).await {
                    Ok(Some(acquired)) => Some(acquired),
                    Ok(None) => {
                        return Ok(h3::reroute(
                            request,
                            connection_deadline,
                            fresh_after_pooled_recovery,
                        ));
                    }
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
            }

            if let Some(acquired) = acquired_h3 {
                let (mut pooled, source) = match acquired {
                    H3Acquisition::Fresh(conn) => (conn, ConnectionSource::Fresh),
                    H3Acquisition::Reuse(conn) => (conn, ConnectionSource::Reused),
                };
                let saved_request = body_replayability
                    .can_reproduce()
                    .then(|| ReplayableRequestHead::capture(&request));
                let req_method = request.method().clone();
                let req_body_empty = request.body().is_end_stream();
                observe_connection_acquired(&pooled, source, attempt_observer);
                recovery.guard_h3_opening(&mut request);
                stale_replay_budget.sending(&pooled);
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
                        self.core.alt_svc_cache.observe_h3_response(
                            &pool_key,
                            h3_alt_svc.is_some(),
                            resp.status(),
                        );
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
                let evidence = replay_evidence(&error);
                if HttpEngineCore::should_evict_after_send_failure(&pooled, &error) {
                    pooled.retire_multiplex_transport();
                }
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
                stale_replay_budget.peers.record(&pooled);
                drop(pooled);
                recovery = timeouts.recovery_deadline(first_byte_timeout);
                recovery.check()?;
                if let Some(original) = original {
                    return Ok(DispatchOutcome::Retry(*original));
                }
                let Some(saved_request) = saved_request else {
                    return Err(error);
                };
                observe_transport_retry(&error, stale_replay_budget.reason(), attempt_observer);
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
        let waited = if !balanced && admit_h2 && admitted_dial.is_none() {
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
            observe_connection_acquired(&conn, ConnectionSource::Reused, attempt_observer);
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
                    stale_error,
                    ..
                } => {
                    observe_transport_retry(
                        &stale_error,
                        stale_replay_budget.reason(),
                        attempt_observer,
                    );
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
        let (mut pooled, pending_h1_probe) = if let Some((connected, active)) = balanced_fresh {
            self.core.pool.record_checkout_miss();
            active_reservation = *active;
            connected
        } else if let Some(unix_path) = unix_socket {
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
                    R::spawn_send(observe.run());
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
            if let Some(proxy_plan) = proxy_plan.as_ref() {
                match proxy_plan {
                    ProxyPlan::AdaptiveH2c(adaptive) => {
                        let AdaptiveProxyPlan {
                            h2_plan,
                            h1_plan,
                            probe_key,
                        } = adaptive.as_ref();
                        let (conn, token) = self
                            .connect_via_proxy_plan_adaptive_h2c(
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
                            .connect_via_proxy_plan(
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
                let connection_observation = self.begin_connection_observation();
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

                let result = self
                    .ordinary_tcp(
                        &direct,
                        &mut dials,
                        &mut active_reservation,
                        connection_deadline,
                        &addrs,
                        connection_observation,
                    )
                    .await;
                if let Some(establishment) = establishment {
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
        observe_connection_acquired(&pooled, ConnectionSource::Fresh, attempt_observer);
        recovery.check()?;
        stale_replay_budget.sending(&pooled);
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
            &mut stale_replay_budget.peers,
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

    async fn send_on_connection_with_first_byte_timeout(
        &self,
        conn: &mut PooledConnection<BoxBodySend>,
        request: Request<BoxBodySend>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
    ) -> Result<Response, AioductError> {
        let (request, upload) = UploadProgress::prepare::<R, _>(
            request,
            conn.version(),
            write_timeout,
            crate::body::box_send_body,
        );
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare(request, crate::body::box_send_body),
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
        let fut = HttpEngineCore::send_on_connection(conn, request, original_uri);
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let fut = crate::alt_svc::RequestTime::measure(measure_tcp, R::now, fut);
        UploadProgress::watch::<R, _, _>(upload, fut).await
    }

    async fn try_send_on_pooled_connection_with_first_byte_timeout(
        &self,
        conn: &mut PooledConnection<BoxBodySend>,
        request: Request<BoxBodySend>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
    ) -> Result<Response, PooledSendError<BoxBodySend>> {
        let (request, upload) = UploadProgress::prepare::<R, _>(
            request,
            conn.version(),
            write_timeout,
            crate::body::box_send_body,
        );
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare(request, crate::body::box_send_body),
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
        let future = HttpEngineCore::try_send_on_pooled_connection(conn, request, original_uri);
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let future = crate::alt_svc::RequestTime::measure(measure_tcp, R::now, future);
        let result = UploadProgress::watch::<R, _, _>(upload, future).await;
        if matches!(result, Err(PooledSendError::Failed(_)))
            && let Some(clock) = first_byte_timeout
        {
            clock.clear();
        }
        result
    }
}
