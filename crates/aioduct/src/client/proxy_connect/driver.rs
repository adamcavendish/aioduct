use std::net::SocketAddr;

use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::error::AioductError;
use crate::h2c_probe::{H2cProbeKey, H2cProbeToken};
use crate::observer::{
    AcquisitionPhases, ConnectionAcquisitionPhase, ConnectionEstablishmentPhase,
    ConnectionObservationOwner, EstablishmentReceiver, LocalAttemptObserver,
    LocalConnectionObservationOwner, Observer, SendAttemptObserver,
};
use crate::pool::{Candidate, DialCandidates, PooledConnection};
use crate::proxy::ProxyEstablishmentPlan;
use crate::runtime::task_group::TaskGroup;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};

use super::super::connection_deadline::{ConnectionDeadline, ProxyStepResult};
use super::super::h2_peer_settings::H2PeerSettingsRequirement;
use super::super::proxy_stream::{ProxyStreamLocal, ProxyStreamSend};
use super::super::{HttpEngineLocal, HttpEngineSend};
use super::{
    ProxyConnectAction, ProxyConnectCandidates, ProxyConnectComplete, ProxyConnectEvent,
    ProxyConnectMachine, ProxyConnectMode, ProxyDialTarget, ProxyNegotiationError,
    ProxyOriginProtocol, configure_proxy_socket, negotiate_proxy_stream,
};

#[cfg(not(feature = "rustls"))]
const TLS_MISSING_ERROR: &str =
    "HTTPS origins and proxies require the `rustls` TLS backend feature";

const fn tls_missing_error() -> Option<&'static str> {
    #[cfg(feature = "rustls")]
    {
        None
    }
    #[cfg(not(feature = "rustls"))]
    {
        Some(TLS_MISSING_ERROR)
    }
}

fn finish_proxy_connection<B>(
    established_connection: Option<PooledConnection<B>>,
    current_candidate: Option<Candidate<PooledConnection<B>>>,
    complete: ProxyConnectComplete,
) -> Result<(PooledConnection<B>, Option<H2cProbeToken>), AioductError> {
    let (Some(mut connection), Some(candidate)) = (established_connection, current_candidate)
    else {
        return Err(AioductError::Other(
            "proxy connection unexpectedly missing at completion".into(),
        ));
    };
    candidate.attach(&mut connection);
    connection.remote_addr = Some(complete.remote_addr);
    Ok((connection, complete.probe_token))
}

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

impl<R: RuntimePoll, C: ConnectorSend, O> HttpEngineSend<R, C, O>
where
    O: Observer + Send + Sync + 'static,
    O::ConnectionObservation: Send + Sync,
{
    #[allow(clippy::too_many_arguments)]
    pub(in crate::client) async fn connect_via_proxy_plan_adaptive_h2c_send(
        &self,
        dials: &DialCandidates<PooledConnection<BoxBodySend>>,
        h2_plan: &ProxyEstablishmentPlan,
        h1_plan: &ProxyEstablishmentPlan,
        force_addr: Option<SocketAddr>,
        probe_key: &H2cProbeKey,
        attempt_observer: Option<&SendAttemptObserver>,
        deadline: ConnectionDeadline,
    ) -> Result<(PooledConnection<BoxBodySend>, Option<H2cProbeToken>), AioductError> {
        self.drive_proxy_connect_send(
            dials,
            ProxyConnectMode::AdaptiveH2c {
                h2_plan,
                h1_plan,
                probe_key,
            },
            force_addr,
            attempt_observer,
            deadline,
        )
        .await
    }

    pub(in crate::client) async fn connect_via_proxy_plan_send(
        &self,
        dials: &DialCandidates<PooledConnection<BoxBodySend>>,
        plan: &ProxyEstablishmentPlan,
        force_addr: Option<SocketAddr>,
        h2_peer_settings: H2PeerSettingsRequirement,
        attempt_observer: Option<&SendAttemptObserver>,
        deadline: ConnectionDeadline,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError> {
        let (connection, _) = self
            .drive_proxy_connect_send(
                dials,
                ProxyConnectMode::Standard {
                    plan,
                    h2_peer_settings,
                },
                force_addr,
                attempt_observer,
                deadline,
            )
            .await?;
        Ok(connection)
    }

    async fn drive_proxy_connect_send(
        &self,
        dials: &DialCandidates<PooledConnection<BoxBodySend>>,
        mode: ProxyConnectMode<'_>,
        force_addr: Option<SocketAddr>,
        attempt_observer: Option<&SendAttemptObserver>,
        deadline: ConnectionDeadline,
    ) -> Result<(PooledConnection<BoxBodySend>, Option<H2cProbeToken>), AioductError> {
        let mut machine = ProxyConnectMachine::new(&self.core, mode, tls_missing_error());
        let mut event = ProxyConnectEvent::Start;

        let mut current_observation: Option<ConnectionObservationOwner> = None;
        let mut current_establishment = None;
        let mut acquisition = AcquisitionPhases::new(attempt_observer);
        let mut current_candidate: Option<Candidate<PooledConnection<BoxBodySend>>> = None;
        let mut current_stream: Option<ProxyStreamSend> = None;
        let mut established_connection: Option<PooledConnection<BoxBodySend>> = None;

        loop {
            match machine.step(event) {
                ProxyConnectAction::ResolveCandidates { plan } => {
                    let mut dns_acquisition = attempt_observer.and_then(|observer| {
                        observer.acquisition_scope(ConnectionAcquisitionPhase::Dns)
                    });
                    let resolve_deadline = deadline.acquisition_deadline().end;
                    let resolved = deadline
                        .run::<R, _, _>(ProxyConnectCandidates::resolve::<R, _>(
                            &self.core,
                            plan,
                            force_addr,
                            resolve_deadline,
                        ))
                        .await;
                    if let Some(scope) = &mut dns_acquisition {
                        scope.result(&resolved);
                    }
                    event = ProxyConnectEvent::CandidatesResolved(resolved);
                }
                ProxyConnectAction::DialFirstProxy(target) => {
                    let observation = self.begin_connection_observation();
                    let establishment = observation
                        .as_ref()
                        .and_then(|owner| owner.establishment_scope());
                    let mut tcp_acquisition = attempt_observer.and_then(|observer| {
                        observer.acquisition_scope(ConnectionAcquisitionPhase::TcpConnect)
                    });
                    let redial_addr;
                    let (addrs, redial) = match target {
                        ProxyDialTarget::FirstProxy(addrs) => (addrs, None),
                        ProxyDialTarget::H1Redial(addr) => {
                            redial_addr = [addr];
                            (&redial_addr[..], Some(dials.h1_redial()))
                        }
                    };
                    let active_dials = redial.as_ref().unwrap_or(dials);
                    let transport = deadline
                        .run::<R, _, _>(self.connect_first_proxy_send(
                            active_dials,
                            addrs,
                            observation.clone(),
                        ))
                        .await;
                    if let Some(scope) = &mut tcp_acquisition {
                        scope.result(&transport);
                    }
                    if let Some(scope) = &establishment {
                        scope.result(&transport);
                    }
                    match transport {
                        Ok(((stream, candidate), remote_addr)) => {
                            current_observation = observation;
                            current_establishment = establishment;
                            current_candidate = Some(candidate);
                            current_stream = Some(ProxyStreamSend::new(stream));
                            event = ProxyConnectEvent::Dialed(Ok(remote_addr));
                        }
                        Err(error) => {
                            current_observation = None;
                            current_establishment = None;
                            current_candidate = None;
                            current_stream = None;
                            event = ProxyConnectEvent::Dialed(Err(error));
                        }
                    }
                }
                ProxyConnectAction::CommitH1 => {
                    if let Some(candidate) = &current_candidate {
                        candidate.commit_h1();
                    }
                    event = ProxyConnectEvent::CommittedH1;
                }
                ProxyConnectAction::WrapProxyTls { server_name } => {
                    let Some(stream) = current_stream.take() else {
                        event = ProxyConnectEvent::ProxyTls(Err(AioductError::Other(
                            "proxy stream unexpectedly missing before TLS handshake".into(),
                        )));
                        continue;
                    };
                    #[cfg(feature = "rustls")]
                    {
                        let Some(connector) = self.core.tls.as_deref() else {
                            event = ProxyConnectEvent::ProxyTls(Err(AioductError::Tls(
                                "no TLS connector configured".into(),
                            )));
                            continue;
                        };
                        let step = deadline
                            .run_proxy_step::<R, _, _, _>(async {
                                if let Some(observation) = current_observation.as_ref() {
                                    observation.emit_establishment_phase_started(
                                        ConnectionEstablishmentPhase::TlsHandshake,
                                    );
                                }
                                acquisition.start(ConnectionAcquisitionPhase::TlsHandshake);
                                super::super::proxy_tls::connect_send(
                                    connector,
                                    server_name,
                                    stream,
                                )
                                .await
                            })
                            .await;
                        event = match step {
                            ProxyStepResult::Ready(Ok(tls_stream)) => {
                                acquisition.complete();
                                if let Some(observation) = current_observation.as_ref() {
                                    observation.emit_establishment_phase_completed(
                                        ConnectionEstablishmentPhase::TlsHandshake,
                                    );
                                }
                                current_stream = Some(ProxyStreamSend::new(tls_stream));
                                ProxyConnectEvent::ProxyTls(Ok(()))
                            }
                            ProxyStepResult::Ready(Err(error)) => {
                                ProxyConnectEvent::ProxyTls(Err(error))
                            }
                            ProxyStepResult::DeadlineExpired(error) => {
                                ProxyConnectEvent::StepDeadlineExpired(error)
                            }
                        };
                    }
                    #[cfg(not(feature = "rustls"))]
                    {
                        let _ = (server_name, stream);
                        event = ProxyConnectEvent::ProxyTls(Err(AioductError::Tls(
                            TLS_MISSING_ERROR.into(),
                        )));
                    }
                }
                ProxyConnectAction::NegotiateProxy(negotiation) => {
                    let Some(stream) = current_stream.take() else {
                        event = ProxyConnectEvent::Negotiated(Err(
                            ProxyNegotiationError::HttpConnect(AioductError::Other(
                                "proxy stream unexpectedly missing before negotiation".into(),
                            )),
                        ));
                        continue;
                    };
                    let step = deadline
                        .run_proxy_step::<R, _, _, _>(async {
                            acquisition.start(ConnectionAcquisitionPhase::ProxyConnect);
                            if let Some(observation) = current_observation.as_ref() {
                                observation.emit_establishment_phase_started(
                                    ConnectionEstablishmentPhase::ProxyConnect,
                                );
                            }
                            negotiate_proxy_stream(stream, negotiation).await
                        })
                        .await;
                    event = match step {
                        ProxyStepResult::Ready(Ok(stream)) => {
                            acquisition.complete();
                            if let Some(observation) = current_observation.as_ref() {
                                observation.emit_establishment_phase_completed(
                                    ConnectionEstablishmentPhase::ProxyConnect,
                                );
                            }
                            current_stream = Some(stream);
                            ProxyConnectEvent::Negotiated(Ok(()))
                        }
                        ProxyStepResult::Ready(Err(error)) => {
                            ProxyConnectEvent::Negotiated(Err(error))
                        }
                        ProxyStepResult::DeadlineExpired(error) => {
                            ProxyConnectEvent::StepDeadlineExpired(error)
                        }
                    };
                }
                ProxyConnectAction::EstablishOrigin {
                    protocol,
                    h2_peer_settings,
                } => {
                    let (Some(stream), Some(candidate)) =
                        (current_stream.take(), current_candidate.as_ref())
                    else {
                        event = ProxyConnectEvent::OriginEstablished(Err(AioductError::Other(
                            "proxy stream or candidate unexpectedly missing before origin setup"
                                .into(),
                        )));
                        continue;
                    };
                    let group = candidate.group();
                    let observation = current_observation.take();
                    let step = deadline
                        .run_proxy_step::<R, _, _, _>(self.connect_proxy_origin_send(
                            group,
                            stream,
                            protocol,
                            h2_peer_settings,
                            observation,
                            &mut acquisition,
                        ))
                        .await;
                    event = match step {
                        ProxyStepResult::Ready(Ok(connection)) => {
                            acquisition.finish(None);
                            established_connection = Some(connection);
                            ProxyConnectEvent::OriginEstablished(Ok(()))
                        }
                        ProxyStepResult::Ready(Err(error)) => {
                            ProxyConnectEvent::OriginEstablished(Err(error))
                        }
                        ProxyStepResult::DeadlineExpired(error) => {
                            ProxyConnectEvent::StepDeadlineExpired(error)
                        }
                    };
                }
                ProxyConnectAction::AbortAttempt { error } => {
                    current_stream = None;
                    current_candidate = None;
                    current_observation = None;
                    established_connection = None;
                    acquisition.finish(Some(&error));
                    if let Some(establishment) = current_establishment.take() {
                        establishment.failed(&error);
                    }
                    event = ProxyConnectEvent::AttemptAborted;
                }
                ProxyConnectAction::Finish(Ok(complete)) => {
                    return finish_proxy_connection(
                        established_connection.take(),
                        current_candidate.take(),
                        complete,
                    );
                }
                ProxyConnectAction::Finish(Err(error)) => {
                    drop(current_stream);
                    drop(current_candidate);
                    drop(current_observation);
                    drop(established_connection);
                    acquisition.finish(Some(&error));
                    if let Some(establishment) = current_establishment.take() {
                        establishment.failed(&error);
                    }
                    return Err(error);
                }
            }
        }
    }

    async fn connect_first_proxy_send(
        &self,
        dials: &DialCandidates<PooledConnection<BoxBodySend>>,
        addrs: &[SocketAddr],
        observation: Option<ConnectionObservationOwner>,
    ) -> Result<
        (
            (C::Stream, Candidate<PooledConnection<BoxBodySend>>),
            SocketAddr,
        ),
        AioductError,
    > {
        if let Some(observation) = observation.as_ref() {
            observation.emit_establishment_phase_started(ConnectionEstablishmentPhase::TcpConnect);
        }
        let connect = self
            .dial_candidates(dials, addrs, None, observation.as_ref())
            .await;
        let ((stream, candidate), remote_addr) = connect.inspect_err(|error| {
            if let Some(observation) = observation.as_ref() {
                observation.establishment_failed(error);
            }
        })?;
        if let Some(observation) = observation.as_ref() {
            observation
                .emit_establishment_phase_completed(ConnectionEstablishmentPhase::TcpConnect);
        }

        if let Err(error) = configure_proxy_socket(&self.core, &stream) {
            if let Some(observation) = observation.as_ref() {
                observation.establishment_failed(&error);
            }
            return Err(error);
        }

        Ok(((stream, candidate), remote_addr))
    }

    async fn connect_proxy_origin_send(
        &self,
        group: TaskGroup,
        stream: ProxyStreamSend,
        protocol: ProxyOriginProtocol<'_>,
        h2_peer_settings: H2PeerSettingsRequirement,
        connection_observation: Option<ConnectionObservationOwner>,
        acquisition: &mut AcquisitionPhases<'_, SendAttemptObserver>,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError> {
        match protocol {
            ProxyOriginProtocol::Tls {
                server_name,
                protocol_hint,
            } => {
                acquisition.start(ConnectionAcquisitionPhase::TlsHandshake);
                #[cfg(feature = "rustls")]
                {
                    self.connect_tls_with_hint_observed_with_owner(
                        stream,
                        server_name,
                        protocol_hint,
                        connection_observation,
                        group,
                        |_, _| acquisition.complete(),
                    )
                    .await
                }
                #[cfg(not(feature = "rustls"))]
                {
                    let _ = (
                        group,
                        stream,
                        server_name,
                        protocol_hint,
                        connection_observation,
                    );
                    Err(AioductError::Tls(TLS_MISSING_ERROR.into()))
                }
            }
            ProxyOriginProtocol::Http1 => {
                self.connect_h1_with_observation(stream, connection_observation, group)
                    .await
            }
            ProxyOriginProtocol::Http2 if h2_peer_settings.is_required() => {
                self.connect_h2_prior_knowledge_confirmed_with_observation(
                    stream,
                    connection_observation,
                    group,
                )
                .await
            }
            ProxyOriginProtocol::Http2 => {
                self.connect_h2_prior_knowledge_with_observation(
                    stream,
                    connection_observation,
                    group,
                )
                .await
            }
        }
    }
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> HttpEngineLocal<R, C, O>
where
    O: Observer + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub(in crate::client) async fn connect_via_proxy_plan_adaptive_h2c_local(
        &self,
        dials: &DialCandidates<PooledConnection<BoxBodyLocal>>,
        h2_plan: &ProxyEstablishmentPlan,
        h1_plan: &ProxyEstablishmentPlan,
        force_addr: Option<SocketAddr>,
        probe_key: &H2cProbeKey,
        attempt_observer: Option<&LocalAttemptObserver>,
        deadline: ConnectionDeadline,
    ) -> Result<(PooledConnection<BoxBodyLocal>, Option<H2cProbeToken>), AioductError> {
        self.drive_proxy_connect_local(
            dials,
            ProxyConnectMode::AdaptiveH2c {
                h2_plan,
                h1_plan,
                probe_key,
            },
            force_addr,
            attempt_observer,
            deadline,
        )
        .await
    }

    pub(in crate::client) async fn connect_via_proxy_plan_local(
        &self,
        dials: &DialCandidates<PooledConnection<BoxBodyLocal>>,
        plan: &ProxyEstablishmentPlan,
        force_addr: Option<SocketAddr>,
        h2_peer_settings: H2PeerSettingsRequirement,
        attempt_observer: Option<&LocalAttemptObserver>,
        deadline: ConnectionDeadline,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError> {
        let (connection, _) = self
            .drive_proxy_connect_local(
                dials,
                ProxyConnectMode::Standard {
                    plan,
                    h2_peer_settings,
                },
                force_addr,
                attempt_observer,
                deadline,
            )
            .await?;
        Ok(connection)
    }

    async fn drive_proxy_connect_local(
        &self,
        dials: &DialCandidates<PooledConnection<BoxBodyLocal>>,
        mode: ProxyConnectMode<'_>,
        force_addr: Option<SocketAddr>,
        attempt_observer: Option<&LocalAttemptObserver>,
        deadline: ConnectionDeadline,
    ) -> Result<(PooledConnection<BoxBodyLocal>, Option<H2cProbeToken>), AioductError> {
        let mut machine = ProxyConnectMachine::new(&self.core, mode, tls_missing_error());
        let mut event = ProxyConnectEvent::Start;

        let mut current_observation: Option<LocalConnectionObservationOwner> = None;
        let mut current_establishment = None;
        let mut acquisition = AcquisitionPhases::new(attempt_observer);
        let mut current_candidate: Option<Candidate<PooledConnection<BoxBodyLocal>>> = None;
        let mut current_stream: Option<ProxyStreamLocal> = None;
        let mut established_connection: Option<PooledConnection<BoxBodyLocal>> = None;

        loop {
            match machine.step(event) {
                ProxyConnectAction::ResolveCandidates { plan } => {
                    let mut dns_acquisition = attempt_observer.and_then(|observer| {
                        observer.acquisition_scope(ConnectionAcquisitionPhase::Dns)
                    });
                    let resolve_deadline = deadline.acquisition_deadline().end;
                    let resolved = deadline
                        .run::<R, _, _>(ProxyConnectCandidates::resolve::<R, _>(
                            &self.core,
                            plan,
                            force_addr,
                            resolve_deadline,
                        ))
                        .await;
                    if let Some(scope) = &mut dns_acquisition {
                        scope.result(&resolved);
                    }
                    event = ProxyConnectEvent::CandidatesResolved(resolved);
                }
                ProxyConnectAction::DialFirstProxy(target) => {
                    let observation = self.begin_connection_observation();
                    let establishment = observation
                        .as_ref()
                        .and_then(|owner| owner.establishment_scope());
                    let mut tcp_acquisition = attempt_observer.and_then(|observer| {
                        observer.acquisition_scope(ConnectionAcquisitionPhase::TcpConnect)
                    });
                    let redial_addr;
                    let (addrs, redial) = match target {
                        ProxyDialTarget::FirstProxy(addrs) => (addrs, None),
                        ProxyDialTarget::H1Redial(addr) => {
                            redial_addr = [addr];
                            (&redial_addr[..], Some(dials.h1_redial()))
                        }
                    };
                    let active_dials = redial.as_ref().unwrap_or(dials);
                    let transport = deadline
                        .run::<R, _, _>(self.connect_first_proxy_local(
                            active_dials,
                            addrs,
                            observation.clone(),
                        ))
                        .await;
                    if let Some(scope) = &mut tcp_acquisition {
                        scope.result(&transport);
                    }
                    if let Some(scope) = &establishment {
                        scope.result(&transport);
                    }
                    match transport {
                        Ok(((stream, candidate), remote_addr)) => {
                            current_observation = observation;
                            current_establishment = establishment;
                            current_candidate = Some(candidate);
                            current_stream = Some(ProxyStreamLocal::new(stream));
                            event = ProxyConnectEvent::Dialed(Ok(remote_addr));
                        }
                        Err(error) => {
                            current_observation = None;
                            current_establishment = None;
                            current_candidate = None;
                            current_stream = None;
                            event = ProxyConnectEvent::Dialed(Err(error));
                        }
                    }
                }
                ProxyConnectAction::CommitH1 => {
                    if let Some(candidate) = &current_candidate {
                        candidate.commit_h1();
                    }
                    event = ProxyConnectEvent::CommittedH1;
                }
                ProxyConnectAction::WrapProxyTls { server_name } => {
                    let Some(stream) = current_stream.take() else {
                        event = ProxyConnectEvent::ProxyTls(Err(AioductError::Other(
                            "proxy stream unexpectedly missing before TLS handshake".into(),
                        )));
                        continue;
                    };
                    #[cfg(feature = "rustls")]
                    {
                        let Some(connector) = self.core.tls.as_deref() else {
                            event = ProxyConnectEvent::ProxyTls(Err(AioductError::Tls(
                                "no TLS connector configured".into(),
                            )));
                            continue;
                        };
                        let step = deadline
                            .run_proxy_step::<R, _, _, _>(async {
                                if let Some(observation) = current_observation.as_ref() {
                                    observation.emit_establishment_phase_started(
                                        ConnectionEstablishmentPhase::TlsHandshake,
                                    );
                                }
                                acquisition.start(ConnectionAcquisitionPhase::TlsHandshake);
                                super::super::proxy_tls::connect_local(
                                    connector,
                                    server_name,
                                    stream,
                                )
                                .await
                            })
                            .await;
                        event = match step {
                            ProxyStepResult::Ready(Ok(tls_stream)) => {
                                acquisition.complete();
                                if let Some(observation) = current_observation.as_ref() {
                                    observation.emit_establishment_phase_completed(
                                        ConnectionEstablishmentPhase::TlsHandshake,
                                    );
                                }
                                current_stream = Some(ProxyStreamLocal::new(tls_stream));
                                ProxyConnectEvent::ProxyTls(Ok(()))
                            }
                            ProxyStepResult::Ready(Err(error)) => {
                                ProxyConnectEvent::ProxyTls(Err(error))
                            }
                            ProxyStepResult::DeadlineExpired(error) => {
                                ProxyConnectEvent::StepDeadlineExpired(error)
                            }
                        };
                    }
                    #[cfg(not(feature = "rustls"))]
                    {
                        let _ = (server_name, stream);
                        event = ProxyConnectEvent::ProxyTls(Err(AioductError::Tls(
                            TLS_MISSING_ERROR.into(),
                        )));
                    }
                }
                ProxyConnectAction::NegotiateProxy(negotiation) => {
                    let Some(stream) = current_stream.take() else {
                        event = ProxyConnectEvent::Negotiated(Err(
                            ProxyNegotiationError::HttpConnect(AioductError::Other(
                                "proxy stream unexpectedly missing before negotiation".into(),
                            )),
                        ));
                        continue;
                    };
                    let step = deadline
                        .run_proxy_step::<R, _, _, _>(async {
                            acquisition.start(ConnectionAcquisitionPhase::ProxyConnect);
                            if let Some(observation) = current_observation.as_ref() {
                                observation.emit_establishment_phase_started(
                                    ConnectionEstablishmentPhase::ProxyConnect,
                                );
                            }
                            negotiate_proxy_stream(stream, negotiation).await
                        })
                        .await;
                    event = match step {
                        ProxyStepResult::Ready(Ok(stream)) => {
                            acquisition.complete();
                            if let Some(observation) = current_observation.as_ref() {
                                observation.emit_establishment_phase_completed(
                                    ConnectionEstablishmentPhase::ProxyConnect,
                                );
                            }
                            current_stream = Some(stream);
                            ProxyConnectEvent::Negotiated(Ok(()))
                        }
                        ProxyStepResult::Ready(Err(error)) => {
                            ProxyConnectEvent::Negotiated(Err(error))
                        }
                        ProxyStepResult::DeadlineExpired(error) => {
                            ProxyConnectEvent::StepDeadlineExpired(error)
                        }
                    };
                }
                ProxyConnectAction::EstablishOrigin {
                    protocol,
                    h2_peer_settings,
                } => {
                    let (Some(stream), Some(candidate)) =
                        (current_stream.take(), current_candidate.as_ref())
                    else {
                        event = ProxyConnectEvent::OriginEstablished(Err(AioductError::Other(
                            "proxy stream or candidate unexpectedly missing before origin setup"
                                .into(),
                        )));
                        continue;
                    };
                    let group = candidate.group();
                    let observation = current_observation.take();
                    let step = deadline
                        .run_proxy_step::<R, _, _, _>(self.connect_proxy_origin_local(
                            group,
                            stream,
                            protocol,
                            h2_peer_settings,
                            observation,
                            &mut acquisition,
                        ))
                        .await;
                    event = match step {
                        ProxyStepResult::Ready(Ok(connection)) => {
                            acquisition.finish(None);
                            established_connection = Some(connection);
                            ProxyConnectEvent::OriginEstablished(Ok(()))
                        }
                        ProxyStepResult::Ready(Err(error)) => {
                            ProxyConnectEvent::OriginEstablished(Err(error))
                        }
                        ProxyStepResult::DeadlineExpired(error) => {
                            ProxyConnectEvent::StepDeadlineExpired(error)
                        }
                    };
                }
                ProxyConnectAction::AbortAttempt { error } => {
                    current_stream = None;
                    current_candidate = None;
                    current_observation = None;
                    established_connection = None;
                    acquisition.finish(Some(&error));
                    if let Some(establishment) = current_establishment.take() {
                        establishment.failed(&error);
                    }
                    event = ProxyConnectEvent::AttemptAborted;
                }
                ProxyConnectAction::Finish(Ok(complete)) => {
                    return finish_proxy_connection(
                        established_connection.take(),
                        current_candidate.take(),
                        complete,
                    );
                }
                ProxyConnectAction::Finish(Err(error)) => {
                    drop(current_stream);
                    drop(current_candidate);
                    drop(current_observation);
                    drop(established_connection);
                    acquisition.finish(Some(&error));
                    if let Some(establishment) = current_establishment.take() {
                        establishment.failed(&error);
                    }
                    return Err(error);
                }
            }
        }
    }

    async fn connect_first_proxy_local(
        &self,
        dials: &DialCandidates<PooledConnection<BoxBodyLocal>>,
        addrs: &[SocketAddr],
        observation: Option<LocalConnectionObservationOwner>,
    ) -> Result<
        (
            (C::Stream, Candidate<PooledConnection<BoxBodyLocal>>),
            SocketAddr,
        ),
        AioductError,
    > {
        if let Some(observation) = observation.as_ref() {
            observation.emit_establishment_phase_started(ConnectionEstablishmentPhase::TcpConnect);
        }
        let connect = self
            .dial_candidates(dials, addrs, None, observation.as_ref())
            .await;
        let ((stream, candidate), remote_addr) = connect.inspect_err(|error| {
            if let Some(observation) = observation.as_ref() {
                observation.establishment_failed(error);
            }
        })?;
        if let Some(observation) = observation.as_ref() {
            observation
                .emit_establishment_phase_completed(ConnectionEstablishmentPhase::TcpConnect);
        }

        if let Err(error) = configure_proxy_socket(&self.core, &stream) {
            if let Some(observation) = observation.as_ref() {
                observation.establishment_failed(&error);
            }
            return Err(error);
        }

        Ok(((stream, candidate), remote_addr))
    }

    async fn connect_proxy_origin_local(
        &self,
        group: TaskGroup,
        stream: ProxyStreamLocal,
        protocol: ProxyOriginProtocol<'_>,
        h2_peer_settings: H2PeerSettingsRequirement,
        connection_observation: Option<LocalConnectionObservationOwner>,
        acquisition: &mut AcquisitionPhases<'_, LocalAttemptObserver>,
    ) -> Result<PooledConnection<BoxBodyLocal>, AioductError> {
        match protocol {
            ProxyOriginProtocol::Tls {
                server_name,
                protocol_hint,
            } => {
                acquisition.start(ConnectionAcquisitionPhase::TlsHandshake);
                #[cfg(feature = "rustls")]
                {
                    self.connect_tls_local_with_hint_observed_with_owner(
                        stream,
                        server_name,
                        protocol_hint,
                        connection_observation,
                        group,
                        |_, _| acquisition.complete(),
                    )
                    .await
                }
                #[cfg(not(feature = "rustls"))]
                {
                    let _ = (
                        group,
                        stream,
                        server_name,
                        protocol_hint,
                        connection_observation,
                    );
                    Err(AioductError::Tls(TLS_MISSING_ERROR.into()))
                }
            }
            ProxyOriginProtocol::Http1 => {
                self.connect_h1_local_with_observation(stream, connection_observation, group)
                    .await
            }
            ProxyOriginProtocol::Http2 if h2_peer_settings.is_required() => {
                self.connect_h2_prior_knowledge_local_confirmed_with_observation(
                    stream,
                    connection_observation,
                    group,
                )
                .await
            }
            ProxyOriginProtocol::Http2 => {
                self.connect_h2_prior_knowledge_local_with_observation(
                    stream,
                    connection_observation,
                    group,
                )
                .await
            }
        }
    }
}
