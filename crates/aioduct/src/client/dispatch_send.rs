#[cfg(feature = "rustls")]
mod alias;

use bytes::Bytes;
use http::Uri;
use std::time::Duration;

use super::connection_lifecycle::{DispatchOutcome, H2ConnectGuard, H2Recovery, PooledSendError};
use super::replay::{ReplayReason, RequestReplayPolicy, StaleReplayBudget};
use super::{AttemptTimeouts, ConnectionDeadline, DispatchDeadline};
use super::{BodyReplayability, FreshConnectionRequired, HttpEngineCore, HttpEngineSend};
use crate::body::RequestBodySend;
use crate::error::AioductError;
use crate::h2c_probe::H2cProbeAction;
use crate::observer;
use crate::pool::{
    HttpConnection, PoolKey, PooledConnection, ProtocolHint, TcpAdmission, TcpReuse,
};
use crate::response::Response;
use crate::runtime::transport::DialTicket;
use crate::runtime::{ConnectorSend, RuntimePoll, SocketConfig};
use crate::timeout::FirstByte;

use super::request_replay::{ReplayableRequestHead, replay_request_send};

fn claim_dispatch_replay(
    budget: &mut StaleReplayBudget,
    policy: RequestReplayPolicy,
    reason: ReplayReason,
    allow_h3_version_fallback: bool,
) -> bool {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    if reason == ReplayReason::VersionFallback && !allow_h3_version_fallback {
        return false;
    }
    #[cfg(not(all(feature = "http3", feature = "rustls")))]
    let _ = allow_h3_version_fallback;
    budget.claim(policy, reason)
}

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
        // Transport recovery re-enters admission with the original deadline.
        let recovery_deadline = || timeouts.recovery_deadline(first_byte_timeout);
        let mut recovery = if stale_replay_budget.reason().is_some()
            || request
                .extensions()
                .get::<std::sync::Arc<crate::pool::RejectedAlias>>()
                .is_some()
        {
            recovery_deadline()
        } else {
            DispatchDeadline::default()
        };
        recovery.check()?;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let version_fallback = stale_replay_budget.reason() == Some(ReplayReason::VersionFallback);
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let version_fallback = false;
        let protocol = if version_fallback {
            ProtocolHint::Http1
        } else {
            protocol
        };
        let proxy_dispatch_route = crate::proxy::ProxyDispatchRoute::resolve(
            original_uri,
            self.core.proxy_chain.as_ref(),
            self.core.proxy.as_ref(),
            protocol.for_request_version(request.version())?,
            None,
        )?;
        let destination = proxy_dispatch_route.destination();
        let scheme = destination.scheme();
        let authority = destination.authority();
        let is_https = scheme == &http::uri::Scheme::HTTPS;
        let through_proxy = proxy_dispatch_route.is_proxied();
        #[cfg(unix)]
        let unix_socket = self.core.unix_socket.as_ref();
        #[cfg(not(unix))]
        let unix_socket: Option<&std::path::PathBuf> = None;

        #[cfg(feature = "rustls")]
        let direct_https = is_https && !through_proxy && unix_socket.is_none();
        let use_adaptive_h2c =
            protocol == ProtocolHint::AdaptiveH2c && !(through_proxy && is_https);
        let effective_protocol = if use_adaptive_h2c {
            ProtocolHint::AdaptiveH2c
        } else {
            proxy_dispatch_route.protocol_hint()
        };
        let h2c_probe_key = if effective_protocol == ProtocolHint::AdaptiveH2c && !is_https {
            Some(crate::h2c_probe::H2cProbeKey::new(
                scheme.clone(),
                authority.clone(),
                proxy_dispatch_route.pool_identity(),
                force_addr,
            ))
        } else {
            None
        };
        let proxy_establishment_plan = proxy_dispatch_route.establishment_plan_with_protocol(
            if through_proxy && effective_protocol == ProtocolHint::AdaptiveH2c {
                ProtocolHint::H2c
            } else {
                effective_protocol
            },
        )?;
        let proxy_h1_fallback_plan =
            if through_proxy && effective_protocol == ProtocolHint::AdaptiveH2c {
                proxy_dispatch_route.establishment_plan_with_protocol(ProtocolHint::Auto)?
            } else {
                None
            };
        let proxy_route = proxy_dispatch_route.pool_identity();
        if effective_protocol == ProtocolHint::Http3 {
            #[cfg(unix)]
            if self.core.unix_socket.is_some() {
                return Err(AioductError::Unsupported(
                    "HTTP/3 cannot use a Unix domain stream socket".to_owned(),
                ));
            }
            if through_proxy {
                return Err(AioductError::Unsupported(
                    "HTTP/3 through a proxy requires CONNECT-UDP and is not supported".to_owned(),
                ));
            }
            if !is_https {
                return Err(AioductError::Unsupported(
                    "HTTP/3 requires an HTTPS origin".to_owned(),
                ));
            }
            #[cfg(not(all(feature = "http3", feature = "rustls")))]
            return Err(AioductError::Unsupported(
                "HTTP/3 support is not enabled".to_owned(),
            ));
            #[cfg(all(feature = "http3", feature = "rustls"))]
            if self.core.h3_endpoint.is_none() {
                return Err(AioductError::Unsupported(
                    "HTTP/3 requires a client configured with http3(true) or alt_svc_h3(true)"
                        .to_owned(),
                ));
            }
        }

        let force_h2c = matches!(
            effective_protocol,
            ProtocolHint::Http2 | ProtocolHint::H2c | ProtocolHint::AdaptiveH2c
        );
        let force_h1 = effective_protocol == ProtocolHint::Http1;

        let mut pool_key = crate::pool::PoolKey::with_hint_and_route(
            scheme.clone(),
            authority.clone(),
            match effective_protocol {
                // The selected QUIC endpoint already separates H3 from TCP.
                // A version on an ordinary request can reuse its usual H3 pool.
                ProtocolHint::Http3 => protocol,
                ProtocolHint::H2c | ProtocolHint::AdaptiveH2c => ProtocolHint::H2c,
                other => other,
            },
            proxy_route.clone(),
        );
        pool_key.forced_addr = force_addr;
        let fresh_connection_required = request
            .extensions()
            .get::<FreshConnectionRequired>()
            .is_some();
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
        let replay_policy = RequestReplayPolicy::new(request.method(), body_replayability);
        #[cfg(all(feature = "http3", feature = "rustls"))]
        // Only replay a wire head that the HTTP/1.1 sender can encode.
        let allow_h3_version_fallback = effective_protocol == ProtocolHint::Auto
            && !self.core.prefer_h3
            && request.version() == http::Version::HTTP_11
            && h3_alt_svc.is_some();
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let allow_h3_version_fallback = false;
        let can_stale_retry = stale_replay_budget.reason().is_none()
            && !self.core.no_connection_reuse
            && replay_policy.permits(ReplayReason::ProvenUnprocessed);
        let can_use_pooled_connection =
            !self.core.no_connection_reuse && !fresh_connection_required;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if h3_dispatch_selected {
            pool_key.select_h3_endpoint(authority, h3_alt_svc.as_ref());
        }

        if !can_use_pooled_connection && let Some(observer) = attempt_observer.as_ref() {
            observer.acquisition_skipped(
                observer::ConnectionAcquisitionPhase::PoolLookup,
                observer::PhaseSkipReason::BypassedByConfiguration,
            );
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
        let mut adaptive_checkout = None;
        if can_use_pooled_connection
            && let Some(observer) = attempt_observer.as_ref()
            && observer.acquisition_enabled()
        {
            observer.acquisition_started(observer::ConnectionAcquisitionPhase::PoolLookup);
        }
        let pooled_connection = can_use_pooled_connection
            .then(|| {
                #[cfg(all(feature = "http3", feature = "rustls"))]
                if h3_dispatch_selected {
                    return self.core.pool.checkout_h3(&pool_key);
                }
                self.core
                    .pool
                    .checkout_tcp(&pool_key, tcp_reuse)
                    .or_else(|| {
                        if effective_protocol != ProtocolHint::AdaptiveH2c {
                            return None;
                        }
                        let mut owner = pool_key.clone();
                        owner.protocol = ProtocolHint::Auto;
                        let connection = self.core.pool.checkout(&owner)?;
                        adaptive_checkout = Some(owner);
                        Some(connection)
                    })
            })
            .flatten();
        if can_use_pooled_connection
            && let Some(observer) = attempt_observer.as_ref()
            && observer.acquisition_enabled()
        {
            observer.acquisition_completed(observer::ConnectionAcquisitionPhase::PoolLookup);
            observer.pool_lookup(if pooled_connection.is_some() {
                observer::PoolLookupResult::Hit
            } else {
                observer::PoolLookupResult::Miss
            });
        }
        if let Some(owner) = adaptive_checkout {
            pool_key = owner;
        }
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
            let resolved = deadline
                .run::<R, _, _>(async {
                    #[cfg(feature = "http3")]
                    if let Some((host, port)) = &key.h3_endpoint {
                        return self.core.resolve_h3_authority(host, *port).await;
                    }
                    #[cfg(not(feature = "http3"))]
                    let _ = key;
                    self.core
                        .resolve_all_authority_raw(
                            authority.host(),
                            authority.port_u16().unwrap_or(443),
                        )
                        .await
                })
                .await;
            if let Some(dns) = &mut dns {
                dns.result(&resolved);
            }
            resolved
        };
        let admit =
            async |key: &PoolKey,
                   alternate: bool,
                   reuse: bool,
                   bounded: bool,
                   resolved: &mut Option<Result<Vec<std::net::SocketAddr>, AioductError>>,
                   deadline: &mut ConnectionDeadline|
                   -> Result<Option<TcpAdmission<RequestBodySend>>, AioductError> {
                #[cfg(feature = "rustls")]
                if reuse && let Some(tls) = alias_tls {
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

        #[cfg(all(feature = "http3", feature = "rustls"))]
        let wait_h3 = h3_dispatch_selected && self.core.pool.has_physical_limit();
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let wait_h3 = false;
        let bounded_h2 = |key: &PoolKey| {
            #[cfg(unix)]
            if self.core.unix_socket.is_some() {
                return false;
            }
            self.core.pool.bounded_h2_admission(key)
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
                wait_h1 || wait_h3 || bounded_h2(&pool_key),
                resolved,
                &mut connection_deadline,
            )
            .await?
            {
                Some(TcpAdmission::Reuse(conn)) => Some(conn),
                Some(TcpAdmission::Dial(dials, active)) => {
                    admitted_dial = Some((dials, active));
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

            let saved_request = if can_stale_retry {
                Some(ReplayableRequestHead::capture(&request))
            } else {
                None
            };

            let req_method = request.method().clone();
            if let Some(observer) = attempt_observer.as_ref()
                && observer.acquisition_enabled()
            {
                observer.acquisition_acquired(
                    if conn.is_h2_or_h3() {
                        observer::ConnectionAcquisitionResource::Stream
                    } else {
                        observer::ConnectionAcquisitionResource::Connection
                    },
                    conn.metrics.association(),
                    conn.version(),
                );
            }
            #[cfg(all(feature = "http3", feature = "rustls"))]
            if conn.is_h3() {
                recovery.guard_h3_opening(&mut request);
            }
            recovery.check()?;
            match self
                .try_send_on_pooled_connection_with_first_byte_timeout(
                    &mut conn,
                    request,
                    original_uri.clone(),
                    write_timeout,
                    first_byte_timeout,
                )
                .await
            {
                Ok(mut resp) => {
                    if coalesced && resp.status() == http::StatusCode::MISDIRECTED_REQUEST {
                        let rejected = self.core.pool.reject_alias(&conn, &pool_key);
                        resp.extensions_mut().insert(rejected);
                    }
                    if let Some(owner) = auto_h1_owner
                        && conn.key.as_ref() == Some(&owner)
                    {
                        pool_key = owner;
                    }
                    resp.set_remote_addr(conn.remote_addr);
                    resp.set_tls_info(conn.tls_info.clone());
                    return Ok(DispatchOutcome::Response(
                        self.core
                            .finish_response_send::<R>(pool_key, conn, resp, &req_method),
                    ));
                }
                Err(PooledSendError::Recovered {
                    error,
                    request: recovered,
                }) if stale_replay_budget.claim_returned(replay_policy, conn.version()) => {
                    recovery = recovery_deadline();
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    if conn.is_h3() {
                        if crate::h3_transport::replay_evidence(&error)
                            == Some(crate::h3_transport::H3ReplayEvidence::ProvenUnprocessed)
                        {
                            recovery.check()?;
                            self.core.pool.record_stale_reuse_retry();
                            return Ok(DispatchOutcome::Retry(*recovered));
                        }
                        if crate::h3_transport::is_endpoint_failure(&error) {
                            // Recover this unsent request on the origin route.
                            h3_alt_svc = None;
                        }
                    }
                    HttpEngineCore::withdraw_rejected_sender(&conn, original_uri, &error);
                    recovery.check()?;
                    self.core.pool.record_stale_reuse_retry();
                    if matches!(conn.conn, HttpConnection::H2(_)) {
                        return Ok(DispatchOutcome::Retry(*recovered));
                    }
                    request = *recovered;
                }
                Err(PooledSendError::Failed(error))
                    if HttpEngineCore::is_h2_refusal(&conn, &error) =>
                {
                    return H2Recovery::dispatch(
                        error,
                        saved_request,
                        ReplayReason::ProvenUnprocessed,
                    );
                }
                Err(PooledSendError::Failed(e))
                    if saved_request.is_some()
                        && HttpEngineCore::<RequestBodySend>::stale_replay_reason(&conn, &e)
                            .is_some_and(|reason| {
                                claim_dispatch_replay(
                                    stale_replay_budget,
                                    replay_policy,
                                    reason,
                                    allow_h3_version_fallback,
                                )
                            }) =>
                {
                    if HttpEngineCore::should_evict_after_send_failure(&conn, &e) {
                        conn.retire_multiplex_transport();
                    }
                    recovery = recovery_deadline();
                    recovery.check()?;
                    #[cfg(feature = "tracing")]
                    tracing::debug!(
                        host = authority.host(),
                        error = %e,
                        "connection.pool.stale — retrying on fresh connection"
                    );
                    self.core.pool.record_stale_reuse_retry();
                    if let Some(observer) = attempt_observer.as_ref() {
                        observer.transport_retry(&e, observer::RetryReason::StaleConnection);
                    }
                    let Some(saved_request) = saved_request else {
                        return Err(e);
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
                    #[cfg(all(feature = "http3", feature = "rustls"))]
                    if conn.is_h3() {
                        use crate::h3_transport::H3ReplayEvidence;
                        if matches!(
                            crate::h3_transport::replay_evidence(&e),
                            Some(
                                H3ReplayEvidence::VersionFallback
                                    | H3ReplayEvidence::ProvenUnprocessed
                            )
                        ) {
                            return Ok(DispatchOutcome::Retry(request));
                        }
                    }
                }
                Err(error) => {
                    let e = error.into_error();
                    if HttpEngineCore::<RequestBodySend>::should_evict_after_send_failure(&conn, &e)
                    {
                        conn.retire_multiplex_transport();
                    }
                    return Err(e);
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
                    let lookup = self.core.resolve_h3_authority(connect_host, h3_port);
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
                let (first, notify) = self.core.share_multiplex(
                    &pool_key,
                    pooled,
                    !self.core.no_connection_reuse,
                    false,
                );
                pooled = first;
                if let Some(notify) = notify {
                    R::spawn_send(notify);
                }
                if !self.core.no_connection_reuse {
                    self.core.pool.ensure_reaper::<R>();
                }
                let req_method = request.method().clone();
                if let Some(observer) = attempt_observer.as_ref()
                    && observer.acquisition_enabled()
                {
                    observer.acquisition_acquired(
                        if pooled.is_h2_or_h3() {
                            observer::ConnectionAcquisitionResource::Stream
                        } else {
                            observer::ConnectionAcquisitionResource::Connection
                        },
                        pooled.metrics.association(),
                        pooled.version(),
                    );
                }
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
                            self.core.finish_response_send::<R>(
                                pool_key,
                                pooled,
                                resp,
                                &req_method,
                            ),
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
                recovery = recovery_deadline();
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

        // H2/H3 multiplexing: if another task is already establishing an H2
        // connection for this key, wait briefly and retry checkout instead of
        // opening a redundant connection.
        let may_h2 = !force_h1 && (force_h2c || is_https);
        let bounded_h2 = bounded_h2(&pool_key);
        let mut owns_h2_mark = false;
        let mut joined_existing_setup = false;
        let waited = if bounded_h2 && admitted_dial.is_none() {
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
                    admitted_dial = Some((dials, active));
                    None
                }
                None => unreachable!("bounded TCP admission always supplies a stream or dial"),
            }
        } else if !bounded_h2 && may_h2 && can_use_pooled_connection {
            owns_h2_mark = !self.core.pool.mark_connecting_h2(&pool_key);
            joined_existing_setup = !owns_h2_mark;
            if joined_existing_setup {
                self.core
                    .wait_for_connecting_h2::<R, _>(
                        &pool_key,
                        connection_deadline,
                        attempt_observer,
                    )
                    .await?
            } else {
                None
            }
        } else {
            None
        };
        if let Some(mut conn) = waited {
            let coalesced = self.record_pooled_checkout(&conn, &pool_key, attempt_observer);
            let saved_request = if can_stale_retry {
                Some(ReplayableRequestHead::capture(&request))
            } else {
                None
            };
            let req_method = request.method().clone();
            if let Some(observer) = attempt_observer.as_ref()
                && observer.acquisition_enabled()
            {
                observer.acquisition_acquired(
                    if conn.is_h2_or_h3() {
                        observer::ConnectionAcquisitionResource::Stream
                    } else {
                        observer::ConnectionAcquisitionResource::Connection
                    },
                    conn.metrics.association(),
                    conn.version(),
                );
            }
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
            match result {
                Ok(mut resp) => {
                    if coalesced && resp.status() == http::StatusCode::MISDIRECTED_REQUEST {
                        resp.extensions_mut()
                            .insert(self.core.pool.reject_alias(&conn, &pool_key));
                    }
                    resp.set_remote_addr(conn.remote_addr);
                    resp.set_tls_info(conn.tls_info.clone());
                    return Ok(DispatchOutcome::Response(
                        self.core
                            .finish_response_send::<R>(pool_key, conn, resp, &req_method),
                    ));
                }
                Err(PooledSendError::Recovered {
                    error,
                    request: recovered,
                }) if stale_replay_budget.claim_returned(replay_policy, conn.version()) => {
                    recovery = recovery_deadline();
                    HttpEngineCore::withdraw_rejected_sender(&conn, original_uri, &error);
                    recovery.check()?;
                    self.core.pool.record_stale_reuse_retry();
                    if matches!(conn.conn, HttpConnection::H2(_)) {
                        return Ok(DispatchOutcome::Retry(*recovered));
                    }
                    request = *recovered;
                    connection_deadline = timeouts.start_connection_for(recovery);
                }
                Err(PooledSendError::Failed(error))
                    if HttpEngineCore::is_h2_refusal(&conn, &error) =>
                {
                    return H2Recovery::dispatch(
                        error,
                        saved_request,
                        ReplayReason::ProvenUnprocessed,
                    );
                }
                Err(PooledSendError::Failed(e))
                    if saved_request.is_some()
                        && HttpEngineCore::<RequestBodySend>::stale_replay_reason(&conn, &e)
                            .is_some_and(|reason| {
                                claim_dispatch_replay(
                                    stale_replay_budget,
                                    replay_policy,
                                    reason,
                                    allow_h3_version_fallback,
                                )
                            }) =>
                {
                    #[cfg(feature = "tracing")]
                    tracing::debug!(
                        host = authority.host(),
                        error = %e,
                        "connection.pool.stale (h2 wait path) — retrying on fresh connection"
                    );
                    conn.retire_multiplex_transport();
                    recovery = recovery_deadline();
                    recovery.check()?;
                    self.core.pool.record_stale_reuse_retry();
                    if let Some(observer) = attempt_observer.as_ref() {
                        observer.transport_retry(&e, observer::RetryReason::StaleConnection);
                    }
                    let Some(saved_request) = saved_request else {
                        return Err(e);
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
                    connection_deadline = timeouts.start_connection_for(recovery);
                }
                Err(error) => {
                    let e = error.into_error();
                    if HttpEngineCore::<RequestBodySend>::should_evict_after_send_failure(&conn, &e)
                    {
                        conn.retire_multiplex_transport();
                    }
                    return Err(e);
                }
            }
        }
        if joined_existing_setup {
            owns_h2_mark = !self.core.pool.mark_connecting_h2(&pool_key);
        }

        let mut h2_guard = H2ConnectGuard {
            pool: &self.core.pool,
            key: &pool_key,
            active: may_h2 && owns_h2_mark,
        };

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
                let (dials, active) = self.core.pool.reserve_tcp(&pool_key)?;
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
                    let (candidate, ticket, observe) = dials.start().await?;
                    R::spawn_send(observe);
                    #[cfg(any(feature = "tokio", feature = "smol"))]
                    {
                        use crate::runtime::transport::{UnixTransport, connect_unix};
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
            let (dials, active) = match admitted_dial {
                Some(dial) => dial,
                None if wait_h1 || bounded_h2 => {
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
            if let Some(plan) = proxy_establishment_plan.as_ref() {
                let connect_fut = async {
                    if effective_protocol == ProtocolHint::AdaptiveH2c {
                        let fallback_plan = proxy_h1_fallback_plan.as_ref().ok_or_else(|| {
                            AioductError::Other(
                                "adaptive proxy probe is missing its H1 fallback plan".into(),
                            )
                        })?;
                        let probe_key = h2c_probe_key.as_ref().ok_or_else(|| {
                            AioductError::Other(
                                "adaptive proxy probe is missing its route identity".into(),
                            )
                        })?;
                        self.connect_via_proxy_plan_adaptive_h2c_send(
                            &dials,
                            plan,
                            fallback_plan,
                            force_addr,
                            probe_key,
                            attempt_observer,
                            connection_deadline,
                        )
                        .await
                    } else {
                        self.connect_via_proxy_plan_send(
                            &dials,
                            plan,
                            force_addr,
                            super::h2_peer_settings::H2PeerSettingsRequirement::NotRequired,
                            attempt_observer,
                            connection_deadline,
                        )
                        .await
                        .map(|connection| (connection, None))
                    }
                };
                connect_fut.await?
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
                    if let Some(observation) = connection_observation.as_ref()
                        && observation
                            .interest()
                            .contains(observer::Interest::CONNECTION_ESTABLISHMENT)
                    {
                        observation.emit(&observer::ConnectionObservationEvent::PhaseStarted {
                            phase: observer::ConnectionEstablishmentPhase::Dns,
                            at: observer::Instant::now(),
                        });
                    }
                    let mut dns_acquisition = attempt_observer.as_ref().and_then(|observer| {
                        observer.acquisition_scope(observer::ConnectionAcquisitionPhase::Dns)
                    });
                    let lookup = self.core.resolve_all_authority_raw(host, port);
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
                    if let Some(observation) = connection_observation.as_ref()
                        && observation
                            .interest()
                            .contains(observer::Interest::CONNECTION_ESTABLISHMENT)
                    {
                        observation.emit(&observer::ConnectionObservationEvent::PhaseCompleted {
                            phase: observer::ConnectionEstablishmentPhase::Dns,
                            at: observer::Instant::now(),
                        });
                    }
                    addrs
                };

                connection_deadline.check()?;
                let tcp_keepalive = self.core.tcp_keepalive;
                let tcp_keepalive_interval = self.core.tcp_keepalive_interval;
                let tcp_keepalive_retries = self.core.tcp_keepalive_retries;
                let tcp_fast_open = self.core.tcp_fast_open;
                #[cfg(target_os = "linux")]
                let interface = self.core.interface.as_deref();

                let mut tcp_acquisition = attempt_observer.as_ref().and_then(|observer| {
                    observer.acquisition_scope(observer::ConnectionAcquisitionPhase::TcpConnect)
                });
                let mut tls_acquisition = crate::observer::AcquisitionPhases::new(attempt_observer);
                let mut fallback_establishment = None;
                let connect_fut = async {
                    if let Some(observation) = connection_observation.as_ref()
                        && observation
                            .interest()
                            .contains(observer::Interest::CONNECTION_ESTABLISHMENT)
                    {
                        observation.emit(&observer::ConnectionObservationEvent::PhaseStarted {
                            phase: observer::ConnectionEstablishmentPhase::TcpConnect,
                            at: observer::Instant::now(),
                        });
                    }
                    #[cfg(feature = "tracing")]
                    tracing::trace!(addrs = ?addrs, "tcp.connect.start");

                    let ((tcp_stream, mut candidate), addr) = self
                        .dial_candidates(
                            &dials,
                            &addrs,
                            Some(original_uri),
                            connection_observation.as_ref(),
                        )
                        .await?;
                    if let Some(observation) = connection_observation.as_ref()
                        && observation
                            .interest()
                            .contains(observer::Interest::CONNECTION_ESTABLISHMENT)
                    {
                        observation.emit(&observer::ConnectionObservationEvent::PhaseCompleted {
                            phase: observer::ConnectionEstablishmentPhase::TcpConnect,
                            at: observer::Instant::now(),
                        });
                    }
                    if let Some(acquisition) = &mut tcp_acquisition {
                        acquisition.complete();
                    }

                    #[cfg(target_os = "linux")]
                    if let Some(iface) = interface {
                        tcp_stream
                            .bind_device(iface)
                            .map_err(|e| AioductError::Io(e).with_remote_addr(addr))?;
                    }
                    if let Some(time) = tcp_keepalive {
                        tcp_stream
                            .set_keepalive(time, tcp_keepalive_interval, tcp_keepalive_retries)
                            .map_err(|e| AioductError::Io(e).with_remote_addr(addr))?;
                    }
                    if tcp_fast_open {
                        let _ = tcp_stream.set_fast_open();
                    }
                    #[cfg(feature = "tracing")]
                    tracing::trace!(addr = %addr, "tcp.connect.done");

                    let mut pending_h1_probe = None;
                    let mut conn = if is_https {
                        tls_acquisition.start(observer::ConnectionAcquisitionPhase::TlsHandshake);
                        self.connect_tls_with_hint_observed_with_owner(
                            tcp_stream,
                            authority.host(),
                            effective_protocol,
                            connection_observation.take(),
                            candidate.group(),
                            |_, _| tls_acquisition.complete(),
                        )
                        .await
                        .map_err(|e| e.with_remote_addr(addr))?
                    } else if matches!(effective_protocol, ProtocolHint::AdaptiveH2c) {
                        let probe_key = h2c_probe_key.as_ref().ok_or_else(|| {
                            AioductError::Other(
                                "adaptive h2c probe is missing its route identity".into(),
                            )
                        })?;
                        match self
                            .core
                            .h2c_probe_cache
                            .begin_endpoint_probe(probe_key.endpoint(addr))
                        {
                            H2cProbeAction::UseH1 => self
                                .connect_h1_with_observation(
                                    tcp_stream,
                                    connection_observation.take(),
                                    candidate.group(),
                                )
                                .await
                                .map_err(|e| e.with_remote_addr(addr))?,
                            H2cProbeAction::Probe(token) => {
                                let h2c = self
                                    .connect_h2_prior_knowledge_confirmed_with_observation(
                                        tcp_stream,
                                        connection_observation.take(),
                                        candidate.group(),
                                    )
                                    .await
                                    .ok();
                                if let Some(connection) = h2c {
                                    self.core.h2c_probe_cache.confirm_h2c_endpoint(*token);
                                    connection
                                } else {
                                    self.core.h2c_probe_cache.reject_h2c_endpoint(&token);
                                    let mut fallback_observation =
                                        self.begin_connection_observation();
                                    fallback_establishment = fallback_observation
                                        .as_ref()
                                        .and_then(|owner| owner.establishment_scope());
                                    tls_acquisition
                                        .start(observer::ConnectionAcquisitionPhase::TcpConnect);
                                    drop(candidate);
                                    let ((stream2, fallback), _) = self
                                        .dial_candidates(
                                            &dials,
                                            &[addr],
                                            Some(original_uri),
                                            fallback_observation.as_ref(),
                                        )
                                        .await?;
                                    candidate = fallback;
                                    tls_acquisition.complete();
                                    #[cfg(target_os = "linux")]
                                    if let Some(iface) = interface {
                                        stream2.bind_device(iface).map_err(|e| {
                                            AioductError::Io(e).with_remote_addr(addr)
                                        })?;
                                    }
                                    if let Some(time) = tcp_keepalive {
                                        stream2
                                            .set_keepalive(
                                                time,
                                                tcp_keepalive_interval,
                                                tcp_keepalive_retries,
                                            )
                                            .map_err(|e| {
                                                AioductError::Io(e).with_remote_addr(addr)
                                            })?;
                                    }
                                    if tcp_fast_open {
                                        let _ = stream2.set_fast_open();
                                    }
                                    let mut c = self
                                        .connect_h1_with_observation(
                                            stream2,
                                            fallback_observation.take(),
                                            candidate.group(),
                                        )
                                        .await
                                        .map_err(|e| e.with_remote_addr(addr))?;
                                    c.remote_addr = Some(addr);
                                    pending_h1_probe = Some(*token);
                                    c
                                }
                            }
                        }
                    } else {
                        self.connect_plaintext_with_hint_observed(
                            tcp_stream,
                            force_h2c,
                            connection_observation.take(),
                            candidate.group(),
                        )
                        .await
                        .map_err(|e| e.with_remote_addr(addr))?
                    };
                    if conn.remote_addr.is_none() {
                        conn.remote_addr = Some(addr);
                    }
                    candidate.attach(&mut conn);
                    Ok::<_, AioductError>((conn, pending_h1_probe))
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
                let (conn, pending_h1_probe) = result?;
                (conn, pending_h1_probe)
            }
        };

        self.core
            .pool
            .attach_active_reservation(&mut pooled, &mut active_reservation);

        // Connection succeeded — deactivate the H2 guard so it won't unmark on
        // drop. The explicit unmark calls below handle the success path.
        h2_guard.active = false;
        drop(h2_guard);

        // Adjust pool key if adaptive probe fell back to h1.
        // Unmark the H2c key BEFORE mutating so the guard state is cleaned
        // up under the original key — not the mutated Auto key.
        if matches!(protocol, ProtocolHint::AdaptiveH2c)
            && matches!(pooled.conn, HttpConnection::H1(_))
        {
            if owns_h2_mark {
                self.core.pool.unmark_connecting_h2(&pool_key);
                owns_h2_mark = false;
            }
            // Move the active reservation from the H2c key to the Auto key
            // so check-in/drop decrements the correct counter and subsequent
            // Auto-key requests respect the cap.
            if let Some(ref old_key) = pooled.key {
                let mut new_key = old_key.clone();
                new_key.protocol = ProtocolHint::Auto;
                self.core
                    .pool
                    .rekey_active(old_key, &new_key, pooled.physical_id);
                pooled.key = Some(new_key);
            }
            pool_key.protocol = ProtocolHint::Auto;
        }

        // For H2/H3, check in the original connection immediately so concurrent
        // requests can multiplex onto it, and use a clone for this request.
        // Also, if another concurrent task already established an H2 connection
        // for this key, prefer that (discard the redundant new connection).
        if pooled.is_h2_or_h3() {
            if can_use_pooled_connection {
                self.core.pool.ensure_reaper::<R>();
            }
            let (first, notify) = self.core.share_multiplex(
                &pool_key,
                pooled,
                can_use_pooled_connection,
                !bounded_h2 && body_replayability.can_replace_fresh_connection(),
            );
            pooled = first;
            if let Some(notify) = notify {
                R::spawn_send(notify);
            }
        }
        active_reservation.negotiated();
        if owns_h2_mark {
            self.core.pool.unmark_connecting_h2(&pool_key);
        }

        let req_method = request.method().clone();
        if let Some(observer) = attempt_observer.as_ref()
            && observer.acquisition_enabled()
        {
            observer.acquisition_acquired(
                if pooled.is_h2_or_h3() {
                    observer::ConnectionAcquisitionResource::Stream
                } else {
                    observer::ConnectionAcquisitionResource::Connection
                },
                pooled.metrics.association(),
                pooled.version(),
            );
        }
        recovery.check()?;
        let saved_request = (pooled.version() == http::Version::HTTP_2
            && stale_replay_budget.reason().is_none()
            && replay_policy.permits(ReplayReason::ProvenUnprocessed))
        .then(|| ReplayableRequestHead::capture(&request));
        let result = self
            .send_on_connection_with_first_byte_timeout(
                &mut pooled,
                request,
                original_uri.clone(),
                write_timeout,
                first_byte_timeout,
            )
            .await;
        let mut resp = match result {
            Err(error) if HttpEngineCore::is_h2_refusal(&pooled, &error) => {
                return H2Recovery::dispatch(error, saved_request, ReplayReason::ProvenUnprocessed);
            }
            Err(error) if HttpEngineCore::is_h2_goaway(&pooled, &error) => {
                pooled.retire_multiplex_transport();
                return H2Recovery::dispatch(
                    error,
                    saved_request,
                    ReplayReason::AmbiguousTransportFailure,
                );
            }
            result => result?,
        };
        if let Some(token) = pending_h1_probe {
            self.core.h2c_probe_cache.confirm_h1_endpoint(token);
        }
        resp.set_remote_addr(pooled.remote_addr);
        resp.set_tls_info(pooled.tls_info.clone());
        Ok(DispatchOutcome::Response(
            self.core
                .finish_response_send::<R>(pool_key, pooled, resp, &req_method),
        ))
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
                let (candidate, ticket, observe) = dials.start().await?;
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
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare(request, http_body_util::BodyExt::boxed_unsync),
            None => request,
        };
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let _ = write_timeout;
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
        fut.await
    }

    async fn try_send_on_pooled_connection_with_first_byte_timeout(
        &self,
        conn: &mut PooledConnection<RequestBodySend>,
        request: http::Request<RequestBodySend>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
    ) -> Result<Response, PooledSendError<RequestBodySend>> {
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare(request, http_body_util::BodyExt::boxed_unsync),
            None => request,
        };
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let _ = write_timeout;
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
        let result = future.await;
        if matches!(result, Err(PooledSendError::Failed(_)))
            && let Some(clock) = first_byte_timeout
        {
            clock.clear();
        }
        result
    }
}
