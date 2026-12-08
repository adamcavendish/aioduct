use bytes::Bytes;
use http::Uri;
use std::net::SocketAddr;
use std::time::Duration;

use super::connection_lifecycle::{DispatchOutcome, H2ConnectGuard, H2Recovery, PooledSendError};
use super::replay::{ReplayReason, RequestReplayPolicy, StaleReplayBudget};
use super::request_replay::{ReplayableRequestHead, replay_request_local};
use super::{AttemptTimeouts, DispatchDeadline};
use super::{BodyReplayability, FreshConnectionRequired, HttpEngineCore, HttpEngineLocal};
use crate::body::RequestBodyLocal;
use crate::error::AioductError;
use crate::h2c_probe::H2cProbeAction;
use crate::observer;
use crate::pool::PooledConnection;
use crate::response::Response;
use crate::runtime::transport::DialTicket;
use crate::runtime::{ConnectorLocal, RuntimeLocal, SocketConfig};
use crate::timeout::FirstByte;

// ── Local path (RuntimeLocal + ConnectorLocal) ────────────────────────────────────

fn observe_request_source(
    request: http::Request<RequestBodyLocal>,
    observer: &Option<crate::observer::LocalAttemptObserver>,
) -> http::Request<RequestBodyLocal> {
    match observer
        .as_ref()
        .filter(|observer| observer.request_body_enabled())
    {
        Some(observer) => {
            request.map(|body| crate::body::observe_request_body_local(body, observer.clone()))
        }
        None => request,
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> HttpEngineLocal<R, C, O>
where
    O: crate::observer::Observer + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_single_local(
        &self,
        mut request: http::Request<RequestBodyLocal>,
        original_uri: &Uri,
        replay_body: Option<Bytes>,
        timeouts: AttemptTimeouts,
        _write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
        force_addr: Option<SocketAddr>,
        protocol_hint: crate::pool::ProtocolHint,
        sign_stale_retries: bool,
        body_replayability: BodyReplayability,
        attempt_observer: Option<crate::observer::LocalAttemptObserver>,
    ) -> Result<Response, AioductError> {
        HttpEngineCore::<RequestBodyLocal>::start_observed_attempt(
            &mut request,
            original_uri,
            &attempt_observer,
        );
        request = observe_request_source(request, &attempt_observer);
        if let Some(ref limiter) = self.core.rate_limiter {
            let admission = attempt_observer
                .as_ref()
                .and_then(|observer| observer.rate_limit());
            while !limiter.try_acquire() {
                let wait = limiter.wait_duration();
                R::sleep(wait).await;
            }
            if let Some(admission) = admission {
                admission.admitted();
            }
        }

        let mut budget = StaleReplayBudget::default();
        loop {
            let outcome = self
                .dispatch_request_local(
                    request,
                    original_uri,
                    &replay_body,
                    timeouts,
                    first_byte_timeout,
                    force_addr,
                    protocol_hint,
                    sign_stale_retries,
                    body_replayability,
                    &attempt_observer,
                    &mut budget,
                )
                .await?;
            let recovery = match outcome {
                DispatchOutcome::Response(response) => return Ok(response),
                DispatchOutcome::Retry(prepared) => {
                    request = prepared;
                    continue;
                }
                DispatchOutcome::RecoverH2(recovery) => recovery,
            };
            let (head, deadline) = recovery.claim(
                &mut budget,
                &self.core.pool,
                body_replayability,
                timeouts,
                first_byte_timeout,
                |error, reason| {
                    if let Some(observer) = &attempt_observer {
                        observer.transport_retry(error, reason);
                    }
                },
            )?;
            request = self
                .rebuild_request_local(
                    head,
                    &replay_body,
                    original_uri,
                    &attempt_observer,
                    sign_stale_retries,
                    deadline,
                )
                .await?;
        }
    }

    async fn rebuild_request_local(
        &self,
        head: ReplayableRequestHead,
        body: &Option<Bytes>,
        original_uri: &Uri,
        attempt_observer: &Option<observer::LocalAttemptObserver>,
        sign: bool,
        deadline: DispatchDeadline,
    ) -> Result<http::Request<RequestBodyLocal>, AioductError> {
        let mut request = replay_request_local(head, body);
        HttpEngineCore::<RequestBodyLocal>::start_observed_attempt(
            &mut request,
            original_uri,
            attempt_observer,
        );
        request = observe_request_source(request, attempt_observer);
        if sign
            && let Some(signature) = self
                .core
                .prepare_final_request_signature(original_uri, &mut request)?
        {
            deadline
                .before_dispatch(signature.sign_local())
                .await??
                .insert_into(request.headers_mut())?;
        }
        Ok(request)
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_request_local(
        &self,
        mut request: http::Request<RequestBodyLocal>,
        original_uri: &Uri,
        replay_body: &Option<Bytes>,
        timeouts: AttemptTimeouts,
        first_byte_timeout: Option<&FirstByte>,
        force_addr: Option<SocketAddr>,
        protocol_hint: crate::pool::ProtocolHint,
        sign_stale_retries: bool,
        body_replayability: BodyReplayability,
        attempt_observer: &Option<crate::observer::LocalAttemptObserver>,
        budget: &mut StaleReplayBudget,
    ) -> Result<DispatchOutcome<RequestBodyLocal>, AioductError> {
        let mut recovery = if budget.reason().is_some() {
            timeouts.recovery_deadline(first_byte_timeout)
        } else {
            DispatchDeadline::default()
        };
        recovery.check()?;
        let proxy_dispatch_route = crate::proxy::ProxyDispatchRoute::resolve(
            original_uri,
            self.core.proxy_chain.as_ref(),
            self.core.proxy.as_ref(),
            protocol_hint.for_request_version(request.version())?,
            None,
        )?;
        let destination = proxy_dispatch_route.destination();
        let scheme = destination.scheme();
        let authority = destination.authority();
        let is_https = scheme == &http::uri::Scheme::HTTPS;
        let through_proxy = proxy_dispatch_route.is_proxied();
        let use_adaptive_h2c =
            protocol_hint == crate::pool::ProtocolHint::AdaptiveH2c && !(through_proxy && is_https);
        let effective_hint = if use_adaptive_h2c {
            crate::pool::ProtocolHint::AdaptiveH2c
        } else {
            proxy_dispatch_route.protocol_hint()
        };
        let h2c_probe_key = if effective_hint == crate::pool::ProtocolHint::AdaptiveH2c && !is_https
        {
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
            if through_proxy && effective_hint == crate::pool::ProtocolHint::AdaptiveH2c {
                crate::pool::ProtocolHint::H2c
            } else {
                effective_hint
            },
        )?;
        let proxy_h1_fallback_plan =
            if through_proxy && effective_hint == crate::pool::ProtocolHint::AdaptiveH2c {
                proxy_dispatch_route
                    .establishment_plan_with_protocol(crate::pool::ProtocolHint::Auto)?
            } else {
                None
            };
        if effective_hint == crate::pool::ProtocolHint::Http3 {
            return Err(AioductError::Unsupported(
                "HTTP/3 is unavailable on Local runtimes".to_owned(),
            ));
        }

        let force_h2c = matches!(
            effective_hint,
            crate::pool::ProtocolHint::Http2
                | crate::pool::ProtocolHint::H2c
                | crate::pool::ProtocolHint::AdaptiveH2c
        );
        let force_h1 = effective_hint == crate::pool::ProtocolHint::Http1;

        let mut pool_key = crate::pool::PoolKey::with_hint_and_route(
            scheme.clone(),
            authority.clone(),
            match effective_hint {
                crate::pool::ProtocolHint::Http1 => crate::pool::ProtocolHint::Http1,
                crate::pool::ProtocolHint::Http2 => crate::pool::ProtocolHint::Http2,
                crate::pool::ProtocolHint::Http3 => crate::pool::ProtocolHint::Http3,
                crate::pool::ProtocolHint::H2c | crate::pool::ProtocolHint::AdaptiveH2c => {
                    crate::pool::ProtocolHint::H2c
                }
                crate::pool::ProtocolHint::Auto => crate::pool::ProtocolHint::Auto,
            },
            proxy_dispatch_route.pool_identity(),
        );
        pool_key.forced_addr = force_addr;
        let adaptive_h1_pool_key =
            (effective_hint == crate::pool::ProtocolHint::AdaptiveH2c).then(|| {
                let mut key = pool_key.clone();
                key.protocol = crate::pool::ProtocolHint::Auto;
                key
            });
        let may_h2 = !force_h1 && (is_https || force_h2c);

        let fresh_connection_required = request
            .extensions()
            .get::<FreshConnectionRequired>()
            .is_some();
        let replay_policy = RequestReplayPolicy::new(request.method(), body_replayability);
        let can_stale_retry = budget.reason().is_none()
            && !self.core.no_connection_reuse
            && replay_policy.permits(ReplayReason::ProvenUnprocessed);
        let can_use_pooled_connection =
            !self.core.no_connection_reuse && !fresh_connection_required;
        if !can_use_pooled_connection && let Some(observer) = attempt_observer.as_ref() {
            observer.acquisition_skipped(
                observer::ConnectionAcquisitionPhase::PoolLookup,
                observer::PhaseSkipReason::BypassedByConfiguration,
            );
        }
        self.h1_returns.flush::<R>();
        let mut checked_out_pool_key = pool_key.clone();
        if can_use_pooled_connection
            && let Some(observer) = attempt_observer.as_ref()
            && observer.acquisition_enabled()
        {
            observer.acquisition_started(observer::ConnectionAcquisitionPhase::PoolLookup);
        }
        let pooled_connection = can_use_pooled_connection.then(|| {
            self.core.pool.checkout(&pool_key).or_else(|| {
                adaptive_h1_pool_key.as_ref().and_then(|key| {
                    let connection = self.core.pool.checkout(key);
                    if connection.is_some() {
                        checked_out_pool_key = key.clone();
                    }
                    connection
                })
            })
        });
        if can_use_pooled_connection
            && let Some(observer) = attempt_observer.as_ref()
            && observer.acquisition_enabled()
        {
            observer.acquisition_completed(observer::ConnectionAcquisitionPhase::PoolLookup);
            observer.pool_lookup(if pooled_connection.as_ref().is_some_and(Option::is_some) {
                observer::PoolLookupResult::Hit
            } else {
                observer::PoolLookupResult::Miss
            });
        }
        let wait_h1 = self.core.pool.h1_wait_enabled(&pool_key);
        let pooled_connection = pooled_connection.flatten();
        let mut preselected_dial = None;
        let pooled_connection = if wait_h1 && pooled_connection.is_none() {
            let mut deadline = timeouts.start_connection_for(recovery);
            match self
                .core
                .pool
                .acquire_tcp::<R, _>(
                    &pool_key,
                    can_use_pooled_connection,
                    &mut deadline,
                    attempt_observer.as_ref(),
                )
                .await?
            {
                crate::pool::TcpAdmission::Reuse(connection) => Some(connection),
                crate::pool::TcpAdmission::Dial(dials, active) => {
                    preselected_dial = Some((deadline, (dials, active)));
                    None
                }
            }
        } else {
            pooled_connection
        };
        let mut recovered_direct = false;
        if let Some(mut conn) = pooled_connection {
            pool_key = checked_out_pool_key;
            self.core.pool.record_checkout_hit();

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
            match Self::try_send_on_pooled_connection_with_first_byte_timeout(
                &mut conn,
                request,
                original_uri.clone(),
                first_byte_timeout,
                attempt_observer.clone(),
            )
            .await
            {
                Ok(mut resp) => {
                    resp.set_remote_addr(conn.remote_addr);
                    resp.set_tls_info(conn.tls_info.clone());
                    return Ok(DispatchOutcome::Response(self.finish_response_local(
                        pool_key,
                        conn,
                        resp,
                        &req_method,
                    )));
                }
                Err(PooledSendError::Recovered {
                    error,
                    request: recovered,
                }) if budget.claim_returned(replay_policy, conn.version()) => {
                    HttpEngineCore::withdraw_rejected_sender(&conn, original_uri, &error);
                    recovery = timeouts.recovery_deadline(first_byte_timeout);
                    recovery.check()?;
                    self.core.pool.record_stale_reuse_retry();
                    if matches!(conn.conn, crate::pool::HttpConnection::H2(_)) {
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
                        && HttpEngineCore::<RequestBodyLocal>::stale_replay_reason(&conn, &e)
                            .is_some_and(|reason| budget.claim(replay_policy, reason)) =>
                {
                    #[cfg(feature = "tracing")]
                    tracing::debug!(
                        host = authority.host(),
                        error = %e,
                        "connection.pool.stale — retrying on fresh connection"
                    );
                    conn.retire_multiplex_transport();
                    recovery = timeouts.recovery_deadline(first_byte_timeout);
                    recovery.check()?;
                    self.core.pool.record_stale_reuse_retry();
                    if let Some(observer) = attempt_observer.as_ref() {
                        observer.transport_retry(&e, observer::RetryReason::StaleConnection);
                    }
                    // saved_request is guaranteed Some by the match arm guard.
                    let Some(saved_request) = saved_request else {
                        return Err(e);
                    };
                    request = self
                        .rebuild_request_local(
                            saved_request,
                            replay_body,
                            original_uri,
                            attempt_observer,
                            sign_stale_retries,
                            recovery,
                        )
                        .await?;
                }
                Err(error) => {
                    let e = error.into_error();
                    if HttpEngineCore::should_evict_after_send_failure(&conn, &e) {
                        conn.retire_multiplex_transport();
                    }
                    return Err(e);
                }
            }
            recovered_direct = true;
        }

        let (mut connection_deadline, mut admitted_dial) = match preselected_dial {
            Some((deadline, dial)) => (deadline, Some(dial)),
            None => (timeouts.start_connection_for(recovery), None),
        };
        let bounded_h2 = self.core.pool.bounded_h2_admission(&pool_key);
        let mut owns_h2_mark = false;
        let mut joined_existing_setup = false;
        let waited = if bounded_h2 {
            match self
                .core
                .pool
                .acquire_tcp::<R, _>(
                    &pool_key,
                    can_use_pooled_connection && !recovered_direct,
                    &mut connection_deadline,
                    attempt_observer.as_ref(),
                )
                .await?
            {
                crate::pool::TcpAdmission::Reuse(connection) => Some(connection),
                crate::pool::TcpAdmission::Dial(dials, active) => {
                    admitted_dial = Some((dials, active));
                    None
                }
            }
        } else if may_h2 && can_use_pooled_connection {
            owns_h2_mark = !self.core.pool.mark_connecting_h2(&pool_key);
            joined_existing_setup = !owns_h2_mark;
            if joined_existing_setup {
                self.core
                    .wait_for_connecting_h2::<R, _>(
                        &pool_key,
                        connection_deadline,
                        attempt_observer.as_ref(),
                    )
                    .await?
            } else {
                None
            }
        } else {
            None
        };
        if let Some(mut conn) = waited {
            self.core.pool.record_checkout_hit();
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
            match Self::try_send_on_pooled_connection_with_first_byte_timeout(
                &mut conn,
                request,
                original_uri.clone(),
                first_byte_timeout,
                attempt_observer.clone(),
            )
            .await
            {
                Ok(mut resp) => {
                    resp.set_remote_addr(conn.remote_addr);
                    resp.set_tls_info(conn.tls_info.clone());
                    return Ok(DispatchOutcome::Response(self.finish_response_local(
                        pool_key,
                        conn,
                        resp,
                        &req_method,
                    )));
                }
                Err(PooledSendError::Recovered {
                    error,
                    request: recovered,
                }) if budget.claim_returned(replay_policy, conn.version()) => {
                    HttpEngineCore::withdraw_rejected_sender(&conn, original_uri, &error);
                    recovery = timeouts.recovery_deadline(first_byte_timeout);
                    recovery.check()?;
                    self.core.pool.record_stale_reuse_retry();
                    if matches!(conn.conn, crate::pool::HttpConnection::H2(_)) {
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
                        && HttpEngineCore::<RequestBodyLocal>::stale_replay_reason(&conn, &e)
                            .is_some_and(|reason| budget.claim(replay_policy, reason)) =>
                {
                    #[cfg(feature = "tracing")]
                    tracing::debug!(
                        host = authority.host(),
                        error = %e,
                        "connection.pool.stale (h2 wait path) — retrying on fresh connection"
                    );
                    conn.retire_multiplex_transport();
                    recovery = timeouts.recovery_deadline(first_byte_timeout);
                    recovery.check()?;
                    self.core.pool.record_stale_reuse_retry();
                    if let Some(observer) = attempt_observer.as_ref() {
                        observer.transport_retry(&e, observer::RetryReason::StaleConnection);
                    }
                    let Some(saved_request) = saved_request else {
                        return Err(e);
                    };
                    request = self
                        .rebuild_request_local(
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
                    if HttpEngineCore::should_evict_after_send_failure(&conn, &e) {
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

        let (dials, mut active_reservation) = match admitted_dial {
            Some(dial) => dial,
            None if wait_h1 || bounded_h2 => {
                self.core
                    .pool
                    .acquire_fresh_dial::<R, _>(
                        &pool_key,
                        &mut connection_deadline,
                        attempt_observer.as_ref(),
                    )
                    .await?
            }
            None => self.core.pool.reserve_tcp(&pool_key)?,
        };
        connection_deadline.check()?;

        self.core.pool.record_checkout_miss();

        let (mut pooled, pending_h1_probe) = if let Some(plan) = proxy_establishment_plan.as_ref() {
            let connect_fut = async {
                if effective_hint == crate::pool::ProtocolHint::AdaptiveH2c {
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
                    self.connect_via_proxy_plan_adaptive_h2c_local(
                        &dials,
                        plan,
                        fallback_plan,
                        force_addr,
                        probe_key,
                        attempt_observer.as_ref(),
                        connection_deadline,
                    )
                    .await
                } else {
                    self.connect_via_proxy_plan_local(
                        &dials,
                        plan,
                        force_addr,
                        super::h2_peer_settings::H2PeerSettingsRequirement::NotRequired,
                        attempt_observer.as_ref(),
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

            let mut connection_observation = self.begin_connection_observation();
            let establishment = connection_observation
                .as_ref()
                .and_then(|owner| owner.establishment_scope());
            let addrs = if let Some(addr) = force_addr {
                if let Some(observer) = attempt_observer.as_ref() {
                    observer.acquisition_skipped(
                        observer::ConnectionAcquisitionPhase::Dns,
                        observer::PhaseSkipReason::BypassedByConfiguration,
                    );
                }
                vec![addr]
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
                let resolved = connection_deadline
                    .run::<R, _, _>(self.core.resolve_all_authority_raw(host, port))
                    .await;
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

            let mut tcp_acquisition = attempt_observer.as_ref().and_then(|observer| {
                observer.acquisition_scope(observer::ConnectionAcquisitionPhase::TcpConnect)
            });
            let mut tls_acquisition =
                crate::observer::AcquisitionPhases::new(attempt_observer.as_ref());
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

                if let Some(time) = self.core.tcp_keepalive {
                    tcp_stream
                        .set_keepalive(
                            time,
                            self.core.tcp_keepalive_interval,
                            self.core.tcp_keepalive_retries,
                        )
                        .map_err(|e| AioductError::Io(e).with_remote_addr(addr))?;
                }
                if self.core.tcp_fast_open {
                    let _ = tcp_stream.set_fast_open();
                }

                let mut pending_h1_probe = None;
                let mut conn = if is_https {
                    tls_acquisition.start(observer::ConnectionAcquisitionPhase::TlsHandshake);
                    self.connect_tls_local_with_hint_observed_with_owner(
                        tcp_stream,
                        authority.host(),
                        effective_hint,
                        connection_observation.take(),
                        candidate.group(),
                        |_, _| tls_acquisition.complete(),
                    )
                    .await
                    .map_err(|e| e.with_remote_addr(addr))?
                } else if force_h2c && effective_hint == crate::pool::ProtocolHint::AdaptiveH2c {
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
                            .connect_h1_local_with_observation(
                                tcp_stream,
                                connection_observation.take(),
                                candidate.group(),
                            )
                            .await
                            .map_err(|e| e.with_remote_addr(addr))?,
                        H2cProbeAction::Probe(token) => {
                            let h2c = self
                                .connect_h2_prior_knowledge_local_confirmed_with_observation(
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
                                let mut fallback_observation = self.begin_connection_observation();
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
                                if let Some(time) = self.core.tcp_keepalive {
                                    stream2
                                        .set_keepalive(
                                            time,
                                            self.core.tcp_keepalive_interval,
                                            self.core.tcp_keepalive_retries,
                                        )
                                        .map_err(|e| AioductError::Io(e).with_remote_addr(addr))?;
                                }
                                if self.core.tcp_fast_open {
                                    let _ = stream2.set_fast_open();
                                }
                                let mut c = self
                                    .connect_h1_local_with_observation(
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
                    self.connect_plaintext_local_with_hint_observed(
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
        };

        self.core
            .pool
            .attach_active_reservation(&mut pooled, &mut active_reservation);

        // H2 multiplexing: deactivate the guard and handle connection sharing
        h2_guard.active = false;
        drop(h2_guard);

        // Adjust pool key if adaptive probe fell back to h1.
        // Unmark the H2c key BEFORE mutating so the guard state is cleaned
        // up under the original key — not the mutated Auto key.
        if matches!(protocol_hint, crate::pool::ProtocolHint::AdaptiveH2c)
            && matches!(pooled.conn, crate::pool::HttpConnection::H1(_))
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
                new_key.protocol = crate::pool::ProtocolHint::Auto;
                self.core
                    .pool
                    .rekey_active(old_key, &new_key, pooled.physical_id);
                pooled.key = Some(new_key);
            }
            pool_key.protocol = crate::pool::ProtocolHint::Auto;
        }

        if pooled.is_h2_or_h3() {
            if can_use_pooled_connection {
                self.core.pool.ensure_reaper_local::<R>();
            }
            let (first, notify) = self.core.share_multiplex(
                &pool_key,
                pooled,
                can_use_pooled_connection,
                !bounded_h2 && body_replayability.can_replace_fresh_connection(),
            );
            pooled = first;
            if let Some(notify) = notify {
                R::spawn_local(notify);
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
            && budget.reason().is_none()
            && replay_policy.permits(ReplayReason::ProvenUnprocessed))
        .then(|| ReplayableRequestHead::capture(&request));
        let result = Self::send_on_connection_with_first_byte_timeout(
            &mut pooled,
            request,
            original_uri.clone(),
            first_byte_timeout,
            attempt_observer.clone(),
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
        Ok(DispatchOutcome::Response(self.finish_response_local(
            pool_key,
            pooled,
            resp,
            &req_method,
        )))
    }

    /// Direct singleton dials retain the configured Tower layer. Bound, racing,
    /// and first-proxy dials use the native connector as before.
    pub(super) async fn dial_candidates(
        &self,
        dials: &crate::pool::DialCandidates<PooledConnection<RequestBodyLocal>>,
        addrs: &[std::net::SocketAddr],
        direct_uri: Option<&Uri>,
        observation: Option<&crate::observer::LocalConnectionObservationOwner>,
    ) -> Result<
        (
            (
                C::Stream,
                crate::pool::Candidate<PooledConnection<RequestBodyLocal>>,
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
                R::spawn_local(observe);
                Ok((candidate, ticket))
            },
            |(candidate, ticket), addr, started| async move {
                let ticket = ticket.with_start(started);
                let result = if let Some(uri) = direct_uri.filter(|_| addrs.len() == 1) {
                    self.dial_tcp(uri, addr, local, ticket)
                        .await
                        .map_err(|error| AioductError::Io(error).with_remote_addr(addr))
                } else {
                    crate::runtime::transport::connect_local::<R, C>(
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
            && let Some(slot) = &self.tower_connector_local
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
        crate::runtime::transport::connect_local::<R, C>(&self.connector, addr, local, ticket).await
    }

    async fn send_on_connection_with_first_byte_timeout(
        conn: &mut PooledConnection<RequestBodyLocal>,
        request: http::Request<RequestBodyLocal>,
        original_uri: Uri,
        first_byte_timeout: Option<&FirstByte>,
        attempt_observer: Option<crate::observer::LocalAttemptObserver>,
    ) -> Result<Response, AioductError> {
        if let Some(handoff) = &conn.local_h1_handoff {
            handoff.request_started();
        }
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare(request, |body| Box::pin(body)),
            None => request,
        };
        HttpEngineCore::send_on_connection(conn, request, original_uri, attempt_observer).await
    }

    async fn try_send_on_pooled_connection_with_first_byte_timeout(
        conn: &mut PooledConnection<RequestBodyLocal>,
        request: http::Request<RequestBodyLocal>,
        original_uri: Uri,
        first_byte_timeout: Option<&FirstByte>,
        attempt_observer: Option<crate::observer::LocalAttemptObserver>,
    ) -> Result<Response, PooledSendError<RequestBodyLocal>> {
        if let Some(handoff) = &conn.local_h1_handoff {
            handoff.request_started();
        }
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare(request, |body| Box::pin(body)),
            None => request,
        };
        let result = HttpEngineCore::try_send_on_pooled_connection(
            conn,
            request,
            original_uri,
            attempt_observer,
        )
        .await;
        if matches!(result, Err(PooledSendError::Failed(_)))
            && let Some(clock) = first_byte_timeout
        {
            clock.clear();
        }
        result
    }
}
