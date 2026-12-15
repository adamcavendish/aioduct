use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri};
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
use super::h2_peer_settings::H2PeerSettingsRequirement;
use super::replay::StaleReplayBudget;
use super::request_replay::{ReplayableRequestHead, replay_request_local};
use super::{
    AttemptTimeouts, BodyReplayability, DispatchDeadline, FreshConnectionRequired, HttpEngineCore,
    HttpEngineLocal,
};
use crate::body::{RequestBodyLocal, observe_request_body_local};
use crate::error::AioductError;
use crate::observer::{
    AcquisitionPhases, ConnectionAcquisitionPhase, ConnectionEstablishmentPhase,
    LocalAttemptObserver, LocalConnectionObservationOwner, Observer, PhaseSkipReason,
    TransportKind,
};
use crate::pool::{Candidate, DialCandidates, PooledConnection, ProtocolHint, TcpAdmission};
use crate::response::Response;
use crate::runtime::transport::{DialTicket, connect_local};
use crate::runtime::{ConnectorLocal, RuntimeLocal};
use crate::timeout::{FirstByte, UploadProgress};

// ── Local path (RuntimeLocal + ConnectorLocal) ────────────────────────────────────

fn observe_request_source(
    request: Request<RequestBodyLocal>,
    observer: &Option<LocalAttemptObserver>,
) -> Request<RequestBodyLocal> {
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
        mut request: Request<RequestBodyLocal>,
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
    ) -> Result<Request<RequestBodyLocal>, AioductError> {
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
        mut request: Request<RequestBodyLocal>,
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
    ) -> Result<DispatchOutcome<RequestBodyLocal>, AioductError> {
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
        let is_https = plan.is_https();
        let DispatchRoutePlan {
            mut recovery,
            destination,
            h2c_probe_key,
            proxy_plan,
            mut pool_key,
            replay_policy,
            can_stale_retry,
            can_use_pooled_connection,
            ..
        } = plan;
        let authority = destination.authority();

        self.h1_returns.flush::<R>();
        observe_pool_lookup_start(can_use_pooled_connection, attempt_observer);
        let pooled_connection = can_use_pooled_connection
            .then(|| self.core.pool.checkout(&pool_key))
            .flatten();
        observe_pool_lookup_result(
            can_use_pooled_connection,
            pooled_connection.is_some(),
            attempt_observer,
        );

        let admit_tcp = self.core.pool.h1_wait_enabled(&pool_key) || pool_key.allows_tcp_h2();
        let mut preselected_dial = None;
        let pooled_connection = if admit_tcp && pooled_connection.is_none() {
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
                TcpAdmission::Reuse(connection) => Some(connection),
                TcpAdmission::Dial(dials, active) => {
                    preselected_dial = Some((deadline, (dials, *active)));
                    None
                }
            }
        } else {
            pooled_connection
        };

        if let Some(mut conn) = pooled_connection {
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
        }

        let (mut connection_deadline, admitted_dial) = match preselected_dial {
            Some((deadline, dial)) => (deadline, Some(dial)),
            None => (timeouts.start_connection_for(recovery), None),
        };
        let (mut dials, mut active_reservation) = match admitted_dial {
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
        connection_deadline.check()?;

        self.core.pool.record_checkout_miss();

        let (mut pooled, pending_h1_probe) = if let Some(proxy_plan) = proxy_plan.as_ref() {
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

            let mut connection_observation = self.begin_connection_observation();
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
                    observation.emit_establishment_phase_started(ConnectionEstablishmentPhase::Dns);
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

            if let Err(error) = connection_deadline.check() {
                if let Some(establishment) = &establishment {
                    establishment.failed(&error);
                }
                return Err(error);
            }
            let effective_hint = select_direct_protocol(
                &self.core,
                &mut dials,
                &addrs,
                &mut active_reservation,
                h2c_probe_key.as_deref(),
            );
            let mut tcp_acquisition = attempt_observer.as_ref().and_then(|observer| {
                observer.acquisition_scope(ConnectionAcquisitionPhase::TcpConnect)
            });
            let mut tls_acquisition = AcquisitionPhases::new(attempt_observer.as_ref());
            let mut fallback_establishment = None;
            let connect_fut = async {
                let mut machine = DirectConnectMachine::new(
                    &self.core,
                    &addrs,
                    host,
                    is_https,
                    effective_hint,
                    h2c_probe_key.as_deref(),
                );
                let mut event = DirectConnectEvent::Start;
                let mut current_stream = None;
                let mut current_candidate: Option<Candidate<PooledConnection<RequestBodyLocal>>> =
                    None;
                let mut current_observation = connection_observation.take();

                loop {
                    match machine.step(event) {
                        DirectConnectAction::DialTcp(DirectDialTarget::Initial(addrs)) => {
                            if let Some(observation) = current_observation.as_ref() {
                                observation.emit_establishment_phase_started(
                                    ConnectionEstablishmentPhase::TcpConnect,
                                );
                            }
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
                                            ConnectionEstablishmentPhase::TcpConnect,
                                        );
                                    }
                                    if let Some(acquisition) = &mut tcp_acquisition {
                                        acquisition.complete();
                                    }
                                    match configure_tcp_socket(&self.core, &tcp_stream, addr) {
                                        Ok(()) => {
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
                            tls_acquisition.start(ConnectionAcquisitionPhase::TcpConnect);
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
                                    "direct TCP stream or candidate unexpectedly missing".into(),
                                ));
                            };
                            let group = candidate.group();
                            let observation = current_observation.take();
                            let established = match protocol {
                                DirectOriginProtocol::Tls {
                                    server_name,
                                    protocol_hint,
                                } => {
                                    tls_acquisition.start(ConnectionAcquisitionPhase::TlsHandshake);
                                    self.connect_tls_local_with_hint_observed_with_owner(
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
                                    self.connect_h1_local_with_observation(
                                        tcp_stream,
                                        observation,
                                        group,
                                    )
                                    .await
                                }
                                DirectOriginProtocol::Http2 { settings } => {
                                    self.handshake_h2_local(
                                        tcp_stream,
                                        observation,
                                        settings,
                                        group,
                                    )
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
                                            let Some(candidate) = current_candidate.take() else {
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
                                            return Ok::<_, AioductError>((conn, pending_h1_probe));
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
                                Err(error) => DirectConnectEvent::ProtocolEstablished(Err(error)),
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

    /// Direct singleton dials retain the configured Tower layer. Bound, racing,
    /// and first-proxy dials use the native connector as before.
    pub(super) async fn dial_candidates(
        &self,
        dials: &DialCandidates<PooledConnection<RequestBodyLocal>>,
        addrs: &[SocketAddr],
        direct_uri: Option<&Uri>,
        observation: Option<&LocalConnectionObservationOwner>,
    ) -> Result<
        (
            (C::Stream, Candidate<PooledConnection<RequestBodyLocal>>),
            SocketAddr,
        ),
        AioductError,
    > {
        let local = self.core.local_address;
        crate::happy_eyeballs::race::<R, _, _, _, _>(
            addrs,
            TransportKind::Tcp,
            observation,
            || async {
                let (candidate, ticket, observe) = dials.start::<R>().await?;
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
                    connect_local::<R, C>(&self.connector, addr, local, ticket)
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
        addr: SocketAddr,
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
        connect_local::<R, C>(&self.connector, addr, local, ticket).await
    }

    async fn send_on_connection_with_first_byte_timeout(
        conn: &mut PooledConnection<RequestBodyLocal>,
        request: Request<RequestBodyLocal>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
        attempt_observer: Option<LocalAttemptObserver>,
    ) -> Result<Response, AioductError> {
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
        let send =
            HttpEngineCore::send_on_connection(conn, request, original_uri, attempt_observer);
        UploadProgress::watch::<R, _, _>(upload, send).await
    }

    async fn try_send_on_pooled_connection_with_first_byte_timeout(
        conn: &mut PooledConnection<RequestBodyLocal>,
        request: Request<RequestBodyLocal>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
        attempt_observer: Option<LocalAttemptObserver>,
    ) -> Result<Response, PooledSendError<RequestBodyLocal>> {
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
        let send = HttpEngineCore::try_send_on_pooled_connection(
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
