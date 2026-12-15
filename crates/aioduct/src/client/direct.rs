//! Direct TCP setup for both execution modes. Discovery and a warm handoff
//! happen before the request body enters a transport. Only protocol I/O depends on
//! the runtime's Send bounds.

use std::net::SocketAddr;
use std::pin::pin;

use http::Uri;
use http::uri::Scheme;

use super::dispatch_machine::{
    DirectConnectAction, DirectConnectEvent, DirectConnectMachine, DirectDialTarget,
    DirectOriginProtocol, configure_tcp_socket, finalize_direct_connection,
    observe_pool_lookup_result, observe_pool_lookup_start, select_direct_protocol,
};
use super::tcp_dial::TcpMode;
use super::{ConnectionDeadline, DispatchDeadline, HttpEngine};
use crate::AioductError;
use crate::h2c_probe::{H2cProbeKey, H2cProbeToken};
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AcquisitionPhases, AttemptDiagnostics, AttemptDispatchObserver, ConnectionAcquisitionPhase,
    ConnectionEstablishmentPhase, EstablishmentReceiver, LocalAttemptObserver, Observer,
    SendAttemptObserver,
};
use crate::pool::{
    ActiveReservation, BalancedDial, Candidate, DialCandidates, PoolKey, PooledConnection,
    TcpAdmission, TcpReuse,
};
use crate::proxy::ProxyDestination;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll};

pub(super) trait DirectMode<R, C, O>: TcpMode<R, C> {
    type Attempt: AttemptDiagnostics + AttemptDispatchObserver;

    fn observe(engine: &HttpEngine<R, C, O, Self>) -> Option<Self::Observation>;

    async fn establish(
        engine: &HttpEngine<R, C, O, Self>,
        protocol: DirectOriginProtocol<'_>,
        stream: Self::Stream,
        candidate: &Candidate<PooledConnection<Self::PoolBody>>,
        observation: Option<Self::Observation>,
        phases: &mut AcquisitionPhases<'_, Self::Attempt>,
    ) -> Result<PooledConnection<Self::PoolBody>, AioductError>;
}

impl<R: RuntimePoll, C: ConnectorSend, O> DirectMode<R, C, O> for SendMode
where
    O: Observer + Send + Sync + 'static,
    O::ConnectionObservation: Send + Sync,
{
    type Attempt = SendAttemptObserver;

    fn observe(engine: &HttpEngine<R, C, O, Self>) -> Option<Self::Observation> {
        engine.begin_connection_observation()
    }

    async fn establish(
        engine: &HttpEngine<R, C, O, Self>,
        protocol: DirectOriginProtocol<'_>,
        stream: C::Stream,
        candidate: &Candidate<PooledConnection<Self::PoolBody>>,
        observation: Option<Self::Observation>,
        phases: &mut AcquisitionPhases<'_, Self::Attempt>,
    ) -> Result<PooledConnection<Self::PoolBody>, AioductError> {
        let group = candidate.group();
        match protocol {
            DirectOriginProtocol::Tls {
                server_name,
                protocol_hint,
            } => {
                phases.start(ConnectionAcquisitionPhase::TlsHandshake);
                engine
                    .connect_tls_with_hint_observed_with_owner(
                        stream,
                        server_name,
                        protocol_hint,
                        observation,
                        group,
                        |_, _| phases.complete(),
                    )
                    .await
            }
            DirectOriginProtocol::Http1 { .. } => {
                engine
                    .connect_h1_with_observation(stream, observation, group)
                    .await
            }
            DirectOriginProtocol::Http2 { settings } => {
                engine
                    .handshake_h2(stream, observation, settings, group)
                    .await
            }
        }
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> DirectMode<R, C, O> for LocalMode
where
    O: Observer + 'static,
{
    type Attempt = LocalAttemptObserver;

    fn observe(engine: &HttpEngine<R, C, O, Self>) -> Option<Self::Observation> {
        engine.begin_connection_observation()
    }

    async fn establish(
        engine: &HttpEngine<R, C, O, Self>,
        protocol: DirectOriginProtocol<'_>,
        stream: C::Stream,
        candidate: &Candidate<PooledConnection<Self::PoolBody>>,
        observation: Option<Self::Observation>,
        phases: &mut AcquisitionPhases<'_, Self::Attempt>,
    ) -> Result<PooledConnection<Self::PoolBody>, AioductError> {
        let group = candidate.group();
        match protocol {
            DirectOriginProtocol::Tls {
                server_name,
                protocol_hint,
            } => {
                phases.start(ConnectionAcquisitionPhase::TlsHandshake);
                engine
                    .connect_tls_local_with_hint_observed_with_owner(
                        stream,
                        server_name,
                        protocol_hint,
                        observation,
                        group,
                        |_, _| phases.complete(),
                    )
                    .await
            }
            DirectOriginProtocol::Http1 { .. } => {
                engine
                    .connect_h1_local_with_observation(stream, observation, group)
                    .await
            }
            DirectOriginProtocol::Http2 { settings } => {
                engine
                    .handshake_h2_local(stream, observation, settings, group)
                    .await
            }
        }
    }
}

pub(super) struct DirectRoute<'a, A> {
    pub(super) uri: &'a Uri,
    pub(super) destination: &'a ProxyDestination,
    pub(super) probe_key: Option<&'a H2cProbeKey>,
    pub(super) observer: Option<&'a A>,
}

type Established<B> = (PooledConnection<B>, Option<Box<H2cProbeToken>>);

pub(super) enum BalancedConnection<B> {
    Reuse(PooledConnection<B>),
    Fresh(Established<B>, Box<ActiveReservation<B>>),
}

enum Setup<B> {
    Connected(Established<B>),
    Reuse(PooledConnection<B>),
    Reroute,
}

impl<R: RuntimeCompletion, C, O, M: ExecutionMode> HttpEngine<R, C, O, M> {
    /// One acquisition budget covers discovery, FIFO admission, all TCP
    /// candidates and any re-selection before the first exchange is claimed.
    /// Return the activity guard so refresh stays live through publication.
    pub(super) async fn balanced_tcp<A, F>(
        &self,
        route: &DirectRoute<'_, M::Attempt>,
        key: &PoolKey,
        reuse: bool,
        mut deadline: ConnectionDeadline,
        discover: impl Fn(DispatchDeadline) -> F,
    ) -> Result<(A, BalancedConnection<M::PoolBody>), AioductError>
    where
        M: DirectMode<R, C, O>,
        F: Future<Output = Result<Option<A>, AioductError>>,
    {
        let lookup = TcpReuse::Balanced {
            family: self.core.address_family,
            reuse,
        };
        loop {
            let activity = {
                let mut phase = route
                    .observer
                    .and_then(|o| o.acquisition_scope(ConnectionAcquisitionPhase::Dns));
                let result = discover(deadline.acquisition_deadline()).await;
                if let Some(phase) = &mut phase {
                    phase.result(&result);
                }
                result?.ok_or_else(|| {
                    AioductError::Unsupported(
                        "missing endpoint discovery for balanced route".into(),
                    )
                })?
            };
            observe_pool_lookup_start(reuse, &route.observer);
            let admitted = self
                .core
                .pool
                .acquire_tcp::<R, _>(key, lookup, &mut deadline, route.observer)
                .await;
            observe_pool_lookup_result(
                reuse,
                matches!(admitted, Ok(TcpAdmission::Reuse(_))),
                &route.observer,
            );
            let admitted = admitted?;
            deadline.check()?;
            let (mut dials, mut active) = match admitted {
                TcpAdmission::Reuse(conn) => {
                    return Ok((activity, BalancedConnection::Reuse(conn)));
                }
                TcpAdmission::Dial(dials, active) => (dials, active),
            };
            let observation = M::observe(self);
            let establishment = observation
                .as_ref()
                .and_then(EstablishmentReceiver::establishment_scope);
            let Some(leader) = dials.member_address() else {
                return Err(AioductError::Other(
                    "balanced TCP admission lost its member".into(),
                ));
            };
            let result = self
                .setup_tcp(
                    route,
                    &mut dials,
                    &mut active,
                    deadline,
                    &[leader],
                    observation,
                )
                .await;
            if let Some(establishment) = establishment {
                establishment.result(&result);
            }
            let connection = match result? {
                Setup::Reuse(conn) => BalancedConnection::Reuse(conn),
                Setup::Reroute => continue,
                Setup::Connected(connected) => BalancedConnection::Fresh(connected, active),
            };
            return Ok((activity, connection));
        }
    }

    pub(super) async fn ordinary_tcp(
        &self,
        route: &DirectRoute<'_, M::Attempt>,
        dials: &mut DialCandidates<PooledConnection<M::PoolBody>>,
        active: &mut ActiveReservation<M::PoolBody>,
        deadline: ConnectionDeadline,
        addrs: &[SocketAddr],
        observation: Option<M::Observation>,
    ) -> Result<Established<M::PoolBody>, AioductError>
    where
        M: DirectMode<R, C, O>,
    {
        match self
            .setup_tcp(route, dials, active, deadline, addrs, observation)
            .await?
        {
            Setup::Connected(connected) => Ok(connected),
            Setup::Reroute | Setup::Reuse(_) => unreachable!("ordinary dials have no membership"),
        }
    }

    async fn setup_tcp(
        &self,
        route: &DirectRoute<'_, M::Attempt>,
        dials: &mut DialCandidates<PooledConnection<M::PoolBody>>,
        active: &mut ActiveReservation<M::PoolBody>,
        deadline: ConnectionDeadline,
        addrs: &[SocketAddr],
        mut observation: Option<M::Observation>,
    ) -> Result<Setup<M::PoolBody>, AioductError>
    where
        M: DirectMode<R, C, O>,
    {
        deadline.check()?;
        // A queued follower can commit to H1 only on its selected generation.
        // Otherwise the adaptive probe uses the actual winner of the race.
        let hint = select_direct_protocol(&self.core, dials, addrs, active, route.probe_key);
        let mut machine = DirectConnectMachine::new(
            &self.core,
            addrs,
            route.destination.authority().host(),
            route.destination.scheme() == &Scheme::HTTPS,
            hint,
            route.probe_key,
        );
        let mut phases = AcquisitionPhases::new(route.observer);
        let mut fallback_establishment = None;
        let connect = async {
            let mut action = machine.step(DirectConnectEvent::Start);
            loop {
                let DirectConnectAction::DialTcp(target) = action else {
                    return Err(AioductError::Other("expected a direct TCP dial".into()));
                };
                let mut redial;
                let (attempts, addresses) = match target {
                    DirectDialTarget::Initial(addrs) => (&mut *dials, addrs),
                    DirectDialTarget::H1Redial(ref addr) => {
                        observation = M::observe(self);
                        fallback_establishment = observation
                            .as_ref()
                            .and_then(EstablishmentReceiver::establishment_scope);
                        redial = dials.h1_redial();
                        (&mut redial, std::slice::from_ref(addr))
                    }
                };
                phases.start(ConnectionAcquisitionPhase::TcpConnect);
                if let Some(owner) = &observation {
                    owner
                        .emit_establishment_phase_started(ConnectionEstablishmentPhase::TcpConnect);
                }
                let (stream, candidate, addr) = if attempts.member_generation().is_some() {
                    match self
                        .dial_balanced(attempts, active, deadline, route.uri, observation.as_ref())
                        .await?
                    {
                        BalancedDial::Connected(stream, candidate, addr) => {
                            (stream, candidate, addr)
                        }
                        BalancedDial::Reuse(conn) => return Ok(Setup::Reuse(*conn)),
                        BalancedDial::Reroute => return Ok(Setup::Reroute),
                    }
                } else {
                    #[cfg(feature = "tracing")]
                    tracing::trace!(addrs = ?addresses, "tcp.connect.start");
                    let ((stream, candidate), addr) = self
                        .dial_candidates(attempts, addresses, Some(route.uri), observation.as_ref())
                        .await?;
                    (stream, candidate, addr)
                };
                phases.complete();
                if let Some(owner) = &observation {
                    owner.emit_establishment_phase_completed(
                        ConnectionEstablishmentPhase::TcpConnect,
                    );
                }
                configure_tcp_socket(&self.core, &stream, addr)?;
                #[cfg(feature = "tracing")]
                tracing::trace!(addr = %addr, "tcp.connect.done");

                machine.set_member_generation(attempts.member_generation());
                let (protocol, remote_addr) =
                    match machine.step(DirectConnectEvent::Dialed(Ok(addr))) {
                        DirectConnectAction::EstablishProtocol {
                            protocol,
                            remote_addr,
                        } => (protocol, remote_addr),
                        DirectConnectAction::Finish(Err(error)) => return Err(error),
                        _ => return Err(AioductError::Other("expected a direct handshake".into())),
                    };
                if matches!(protocol, DirectOriginProtocol::Http1 { commit_h1: true }) {
                    candidate.commit_h1();
                }
                let id = candidate.physical_id();
                let handshake = M::establish(
                    self,
                    protocol,
                    stream,
                    &candidate,
                    observation.take(),
                    &mut phases,
                );
                // Pass the pinned handshake by reference. The cancellation race
                // must not hold another copy of the full TLS/H2 future.
                let result = attempts.while_current::<R, _>(pin!(handshake)).await;
                let Some(result) = result else {
                    drop(candidate);
                    attempts.release_withdrawn(id).await;
                    return Ok(Setup::Reroute);
                };
                let mut conn = match result {
                    Ok(conn) => conn,
                    Err(error) => {
                        action = machine.step(DirectConnectEvent::ProtocolEstablished(Err(
                            error.with_remote_addr(remote_addr)
                        )));
                        if let DirectConnectAction::Finish(Err(error)) = action {
                            return Err(error);
                        }
                        // Drop this candidate before reserving its H1 replacement.
                        continue;
                    }
                };
                let DirectConnectAction::Finish(complete) =
                    machine.step(DirectConnectEvent::ProtocolEstablished(Ok(())))
                else {
                    return Err(AioductError::Other(
                        "expected a completed direct handshake".into(),
                    ));
                };
                let complete = complete?;
                deadline.check()?;
                if !finalize_direct_connection(&mut conn, candidate, complete.remote_addr) {
                    if attempts.member_withdrawn() {
                        drop(conn);
                        attempts.release_withdrawn(id).await;
                        return Ok(Setup::Reroute);
                    }
                    return Err(
                        std::io::Error::other("direct connection closed during setup").into(),
                    );
                }
                return Ok(Setup::Connected((conn, complete.pending_h1_probe)));
            }
        };
        let result = deadline.run::<R, _, _>(pin!(connect)).await;
        phases.finish(result.as_ref().err());
        if let Some(establishment) = fallback_establishment {
            establishment.result(&result);
        }
        result
    }
}
