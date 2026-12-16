use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri};
use http_body::Body as _;

use super::connection_lifecycle::{DispatchOutcome, PooledSendError};
use super::direct::{BalancedConnection, DirectRoute};
use super::dispatch_machine::{
    AdaptiveProxyPlan, DispatchMode, DispatchRouteInput, DispatchRoutePlan, FreshSendDecision,
    PooledSendContext, PooledSendDecision, ProxyPlan, capture_fresh_replay_head,
    classify_fresh_send_result, classify_pooled_send_result, observe_connection_acquired,
    observe_pool_lookup_result, observe_pool_lookup_start,
};
use super::h2_peer_settings::H2PeerSettingsRequirement;
use super::replay::StaleReplayBudget;
use super::request_replay::{ReplayableRequestHead, replay_request};
use super::{
    AttemptTimeouts, BodyReplayability, DispatchDeadline, FreshConnectionRequired, HttpEngineCore,
    HttpEngineLocal,
};
use crate::body::{BoxBodyLocal, observe_request_body_local};
use crate::error::AioductError;
use crate::mode::LocalMode;
use crate::observer::{
    ConnectionAcquisitionPhase, ConnectionEstablishmentPhase, EstablishmentReceiver,
    LocalAttemptObserver, Observer, PhaseSkipReason,
};
use crate::pool::{PooledConnection, ProtocolHint, TcpAdmission};
use crate::response::{Response, ResponseBody};
use crate::runtime::{ConnectorLocal, RuntimeLocal};
use crate::timeout::{FirstByte, UploadProgress};

// ── Local path (RuntimeLocal + ConnectorLocal) ────────────────────────────────────

fn observe_request_source(
    request: Request<BoxBodyLocal>,
    observer: &Option<LocalAttemptObserver>,
) -> Request<BoxBodyLocal> {
    match observer
        .as_ref()
        .filter(|observer| observer.request_body_enabled())
    {
        Some(observer) => request.map(|body| observe_request_body_local(body, observer.clone())),
        None => request,
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> HttpEngineLocal<R, C, O>
where
    O: Observer + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_single_local(
        &self,
        mut request: Request<BoxBodyLocal>,
        original_uri: &Uri,
        replay_body: Option<Bytes>,
        timeouts: AttemptTimeouts,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
        force_addr: Option<SocketAddr>,
        protocol_hint: ProtocolHint,
        sign_stale_retries: bool,
        body_replayability: BodyReplayability,
        attempt_observer: Option<LocalAttemptObserver>,
    ) -> Result<Response<ResponseBody<LocalMode>>, AioductError> {
        HttpEngineCore::<BoxBodyLocal>::start_observed_attempt(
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
                    write_timeout,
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
        attempt_observer: &Option<LocalAttemptObserver>,
        sign: bool,
        deadline: DispatchDeadline,
    ) -> Result<Request<BoxBodyLocal>, AioductError> {
        let mut request = replay_request::<LocalMode>(head, body);
        HttpEngineCore::<BoxBodyLocal>::start_observed_attempt(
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
        mut request: Request<BoxBodyLocal>,
        original_uri: &Uri,
        replay_body: &Option<Bytes>,
        timeouts: AttemptTimeouts,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
        force_addr: Option<SocketAddr>,
        protocol_hint: ProtocolHint,
        sign_stale_retries: bool,
        body_replayability: BodyReplayability,
        attempt_observer: &Option<LocalAttemptObserver>,
        budget: &mut StaleReplayBudget,
    ) -> Result<DispatchOutcome<BoxBodyLocal, LocalMode>, AioductError> {
        let fresh_connection_required = request
            .extensions()
            .get::<FreshConnectionRequired>()
            .is_some();
        let plan = DispatchRoutePlan::resolve(
            &self.core,
            DispatchRouteInput {
                original_uri,
                request_method: request.method(),
                request_version: request.version(),
                fresh_connection_required,
                has_rejected_alias: false,
                protocol_hint,
                force_addr,
                body_replayability,
                budget,
                timeouts,
                first_byte_timeout,
                mode: DispatchMode::Local,
            },
        )?;

        let DispatchRoutePlan {
            mut recovery,
            destination,
            balanced,
            h2c_probe_key,
            proxy_plan,
            mut pool_key,
            replay_policy,
            can_stale_retry,
            can_use_pooled_connection,
            ..
        } = plan;
        let authority = destination.authority();

        let direct = DirectRoute {
            uri: original_uri,
            destination: &destination,
            probe_key: h2c_probe_key.as_deref(),
            observer: attempt_observer.as_ref(),
        };
        let pooled_connection = if balanced {
            None
        } else {
            observe_pool_lookup_start(can_use_pooled_connection, attempt_observer);
            let pooled_connection = can_use_pooled_connection
                .then(|| self.core.pool.checkout(&pool_key))
                .flatten();
            observe_pool_lookup_result(
                can_use_pooled_connection,
                pooled_connection.is_some(),
                attempt_observer,
            );
            pooled_connection
        };

        let admit_tcp = self.core.pool.h1_wait_enabled(&pool_key) || pool_key.allows_tcp_h2();
        let mut connection_deadline = timeouts.start_connection_for(recovery);
        let mut admitted_dial = None;
        let mut pooled_connection = if !balanced && admit_tcp && pooled_connection.is_none() {
            match self
                .core
                .pool
                .acquire_tcp::<R, _>(
                    &pool_key,
                    can_use_pooled_connection,
                    &mut connection_deadline,
                    attempt_observer.as_ref(),
                )
                .await?
            {
                TcpAdmission::Reuse(connection) => Some(connection),
                TcpAdmission::Dial(dials, active) => {
                    admitted_dial = Some((dials, *active));
                    None
                }
            }
        } else {
            pooled_connection
        };

        let mut fresh_after_pooled_recovery = false;
        // Keep discovery active until the sender has been published or consumed.
        let mut _activity;
        let balanced_fresh = loop {
            let mut conn = if balanced {
                let reuse = can_use_pooled_connection && !fresh_after_pooled_recovery;
                let (activity, connection) = self
                    .balanced_tcp(&direct, &pool_key, reuse, connection_deadline, |deadline| {
                        self.discover(original_uri, deadline)
                    })
                    .await?;
                _activity = activity;
                match connection {
                    BalancedConnection::Fresh(connected, active) => {
                        break Some((connected, active));
                    }
                    BalancedConnection::Reuse(conn) => conn,
                }
            } else if let Some(conn) = pooled_connection.take() {
                conn
            } else {
                break None;
            };

            self.core.pool.record_checkout_hit();
            let saved_request = can_stale_retry.then(|| ReplayableRequestHead::capture(&request));
            let req_method = request.method().clone();
            let req_body_empty = request.body().is_end_stream();
            observe_connection_acquired(&conn, attempt_observer);
            recovery.check()?;
            let send_result = Self::try_send_on_pooled_connection_with_first_byte_timeout(
                &mut conn,
                request,
                original_uri.clone(),
                write_timeout,
                first_byte_timeout,
                attempt_observer.clone(),
            )
            .await;
            let ctx = PooledSendContext {
                original_uri,
                host: authority.host(),
                pool_key: &pool_key,
                coalesced: false,
                allow_h3_version_fallback: false,
                replay_policy,
                timeouts,
                first_byte_timeout,
            };
            match classify_pooled_send_result(
                &self.core,
                &mut conn,
                send_result,
                saved_request,
                budget,
                &ctx,
                attempt_observer,
            )? {
                PooledSendDecision::Response(resp) => {
                    return Ok(DispatchOutcome::Response(
                        self.finish_response_local(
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
                }
                PooledSendDecision::RebuildAndRetry {
                    saved_request,
                    recovery: next_recovery,
                    ..
                } => {
                    recovery = next_recovery;
                    request = self
                        .rebuild_request_local(
                            *saved_request,
                            replay_body,
                            original_uri,
                            attempt_observer,
                            sign_stale_retries,
                            recovery,
                        )
                        .await?;
                }
            }
            connection_deadline = timeouts.start_connection_for(recovery);
            fresh_after_pooled_recovery = true;
            if !balanced {
                break None;
            }
        };

        let mut active_reservation;
        let (mut pooled, pending_h1_probe) = if let Some((connected, active)) = balanced_fresh {
            self.core.pool.record_checkout_miss();
            active_reservation = *active;
            connected
        } else {
            let (mut dials, active) = match admitted_dial {
                Some(dial) => dial,
                None if admit_tcp => {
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
            active_reservation = active;
            connection_deadline.check()?;

            self.core.pool.record_checkout_miss();

            if let Some(proxy_plan) = proxy_plan.as_ref() {
                match proxy_plan {
                    ProxyPlan::AdaptiveH2c(adaptive) => {
                        let AdaptiveProxyPlan {
                            h2_plan,
                            h1_plan,
                            probe_key,
                        } = adaptive.as_ref();
                        let (conn, token) = self
                            .connect_via_proxy_plan_adaptive_h2c_local(
                                &dials,
                                h2_plan,
                                h1_plan,
                                force_addr,
                                probe_key,
                                attempt_observer.as_ref(),
                                connection_deadline,
                            )
                            .await?;
                        (conn, token.map(Box::new))
                    }
                    ProxyPlan::Standard(plan) => {
                        let conn = self
                            .connect_via_proxy_plan_local(
                                &dials,
                                plan,
                                force_addr,
                                H2PeerSettingsRequirement::NotRequired,
                                attempt_observer.as_ref(),
                                connection_deadline,
                            )
                            .await?;
                        (conn, None)
                    }
                }
            } else {
                let host = authority.host();
                let port = destination.effective_port();

                let connection_observation = self.begin_connection_observation();
                let establishment = connection_observation
                    .as_ref()
                    .and_then(|owner| owner.establishment_scope());
                let addrs = if let Some(addr) = force_addr {
                    if let Some(observer) = attempt_observer.as_ref() {
                        observer.acquisition_skipped(
                            ConnectionAcquisitionPhase::Dns,
                            PhaseSkipReason::BypassedByConfiguration,
                        );
                    }
                    vec![addr]
                } else {
                    if let Some(observation) = connection_observation.as_ref() {
                        observation
                            .emit_establishment_phase_started(ConnectionEstablishmentPhase::Dns);
                    }
                    let mut dns_acquisition = attempt_observer.as_ref().and_then(|observer| {
                        observer.acquisition_scope(ConnectionAcquisitionPhase::Dns)
                    });
                    let resolved = connection_deadline
                        .run::<R, _, _>(self.core.resolve_all_authority_on::<R>(
                            host,
                            port,
                            connection_deadline.acquisition_deadline().end,
                        ))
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
                    if let Some(observation) = connection_observation.as_ref() {
                        observation
                            .emit_establishment_phase_completed(ConnectionEstablishmentPhase::Dns);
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

        if pooled.is_h2_or_h3() {
            if can_use_pooled_connection {
                self.core.pool.ensure_reaper_local::<R>();
            }
            let (first, notify) =
                self.core
                    .share_multiplex(&pool_key, pooled, can_use_pooled_connection);
            pooled = first;
            R::spawn_local(notify);
        }
        active_reservation.established(&pooled);

        let req_method = request.method().clone();
        let req_body_empty = request.body().is_end_stream();
        observe_connection_acquired(&pooled, attempt_observer);
        recovery.check()?;
        let saved_request = capture_fresh_replay_head(&pooled, &request, budget, replay_policy);
        let result = Self::send_on_connection_with_first_byte_timeout(
            &mut pooled,
            request,
            original_uri.clone(),
            write_timeout,
            first_byte_timeout,
            attempt_observer.clone(),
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
                self.finish_response_local(pool_key, pooled, resp, &req_method, req_body_empty)
                    .await,
            )),
            FreshSendDecision::RecoverH2(h2_recovery) => {
                Ok(DispatchOutcome::RecoverH2(h2_recovery))
            }
        }
    }

    async fn send_on_connection_with_first_byte_timeout(
        conn: &mut PooledConnection<BoxBodyLocal>,
        request: Request<BoxBodyLocal>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
        attempt_observer: Option<LocalAttemptObserver>,
    ) -> Result<Response<ResponseBody<LocalMode>>, AioductError> {
        if let Some(handoff) = &conn.local_h1_handoff {
            handoff.request_started();
        }
        let (request, upload) =
            UploadProgress::prepare(request, conn.version(), write_timeout, |body| {
                Box::pin(body)
            });
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare(request, |body| Box::pin(body)),
            None => request,
        };
        let send = HttpEngineCore::send_on_connection::<LocalMode, _>(
            conn,
            request,
            original_uri,
            attempt_observer,
        );
        UploadProgress::watch::<R, _, _>(upload, send).await
    }

    async fn try_send_on_pooled_connection_with_first_byte_timeout(
        conn: &mut PooledConnection<BoxBodyLocal>,
        request: Request<BoxBodyLocal>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
        attempt_observer: Option<LocalAttemptObserver>,
    ) -> Result<Response<ResponseBody<LocalMode>>, PooledSendError<BoxBodyLocal>> {
        if let Some(handoff) = &conn.local_h1_handoff {
            handoff.request_started();
        }
        let (request, upload) =
            UploadProgress::prepare(request, conn.version(), write_timeout, |body| {
                Box::pin(body)
            });
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare(request, |body| Box::pin(body)),
            None => request,
        };
        let send = HttpEngineCore::try_send_on_pooled_connection::<LocalMode, _>(
            conn,
            request,
            original_uri,
            attempt_observer,
        );
        let result = UploadProgress::watch::<R, _, _>(upload, send).await;
        if matches!(result, Err(PooledSendError::Failed(_)))
            && let Some(clock) = first_byte_timeout
        {
            clock.clear();
        }
        result
    }
}
