use std::net::SocketAddr;
use std::time::Instant;

use hyper::rt::{Read, Write};

use crate::error::AioductError;
use crate::h2c_probe::{H2cProbeKey, H2cProbeToken};
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AcquisitionPhases, AttemptObserver, ConnectionAcquisitionPhase, ConnectionEstablishmentPhase,
    ConnectionObservationOwner, Observer,
};
use crate::pool::{Candidate, DialCandidates, PooledConnection};
use crate::proxy::ProxyEstablishmentPlan;
use crate::runtime::task_group::TaskGroup;
use crate::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
};
use crate::socks4::{socks4_handshake_async, socks4a_handshake_async};
use crate::socks5::socks5_handshake_async;
#[cfg(feature = "rustls")]
use crate::tls::TlsStream;

use super::super::connect_handshake::do_connect_handshake;
use super::super::connection_deadline::{ConnectionDeadline, ProxyStepResult};
use super::super::h2_peer_settings::H2PeerSettingsRequirement;
use super::super::proxy_stream::{ProxyStreamLocal, ProxyStreamSend};
#[cfg(feature = "rustls")]
use super::super::proxy_tls;
use super::super::tcp_dial::TcpMode;
use super::super::{HttpEngine, HttpEngineCore};
use super::machine::{
    ProxyConnectAction, ProxyConnectCandidates, ProxyConnectComplete, ProxyConnectEvent,
    ProxyConnectMachine, ProxyConnectMode, ProxyDialTarget, ProxyNegotiationError,
};
use super::policy::{
    HopTargetResolutionPlan, ProxyNegotiation, ProxyOriginProtocol, ProxyTargetResolution,
    filter_resolved_target_addrs, plan_candidate_resolution,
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

pub(in crate::client) fn configure_proxy_socket<B, S>(
    core: &HttpEngineCore<B>,
    stream: &S,
) -> Result<(), AioductError>
where
    S: SocketConfig,
{
    #[cfg(target_os = "linux")]
    if let Some(ref interface) = core.interface {
        stream.bind_device(interface).map_err(AioductError::Io)?;
    }
    if let Some(time) = core.tcp_keepalive {
        stream
            .set_keepalive(
                time,
                core.tcp_keepalive_interval,
                core.tcp_keepalive_retries,
            )
            .map_err(AioductError::Io)?;
    }
    if core.tcp_fast_open {
        let _ = stream.set_fast_open();
    }
    Ok(())
}

async fn resolve_proxy_candidates<R: RuntimeCompletion, B: 'static>(
    core: &HttpEngineCore<B>,
    plan: &ProxyEstablishmentPlan,
    force_addr: Option<SocketAddr>,
    deadline: Option<Instant>,
) -> Result<ProxyConnectCandidates, AioductError> {
    let resolution_plan = plan_candidate_resolution(plan, force_addr)?;
    let first_proxy = plan.first().endpoint();
    let first_proxy_addrs = core
        .resolve_all_authority_on::<R>(first_proxy.host(), first_proxy.port(), deadline)
        .await?;
    let first_target_addrs = resolve_target::<R, _>(core, resolution_plan.first, deadline).await?;
    let second_target_addrs = match resolution_plan.second {
        Some(second_hop) => resolve_target::<R, _>(core, second_hop, deadline).await?,
        None => vec![None],
    };

    Ok(ProxyConnectCandidates {
        first_proxy_addrs,
        first_target_addrs,
        second_target_addrs,
    })
}

async fn resolve_target<R: RuntimeCompletion, B: 'static>(
    core: &HttpEngineCore<B>,
    hop: HopTargetResolutionPlan<'_>,
    deadline: Option<Instant>,
) -> Result<Vec<Option<SocketAddr>>, AioductError> {
    match hop.resolution {
        ProxyTargetResolution::Ready(addr) => Ok(vec![addr]),
        ProxyTargetResolution::ResolveLocally(scheme) => {
            let addrs = core
                .resolve_all_authority_on::<R>(hop.target.host(), hop.target.port(), deadline)
                .await?;
            filter_resolved_target_addrs(scheme, hop.target, &addrs)
        }
    }
}

/// Run a single HTTP CONNECT, SOCKS4, SOCKS4a, or SOCKS5 handshake over any
/// `hyper::rt` byte stream (`ProxyStreamSend` or `ProxyStreamLocal`).
async fn negotiate_proxy_stream<S>(
    mut stream: S,
    negotiation: ProxyNegotiation<'_>,
) -> Result<S, ProxyNegotiationError>
where
    S: Read + Write + Unpin + 'static,
{
    match negotiation {
        ProxyNegotiation::HttpConnect {
            proxy,
            connect_target,
        } => do_connect_handshake(stream, proxy, connect_target.as_ref())
            .await
            .map_err(ProxyNegotiationError::HttpConnect),
        ProxyNegotiation::Socks4Local { address, auth, .. } => {
            socks4_handshake_async(&mut stream, *address.ip(), address.port(), auth)
                .await
                .map_err(ProxyNegotiationError::Socks4)?;
            Ok(stream)
        }
        ProxyNegotiation::Socks4aRemote { host, port, auth } => {
            socks4a_handshake_async(&mut stream, host, port, auth)
                .await
                .map_err(ProxyNegotiationError::Socks4)?;
            Ok(stream)
        }
        ProxyNegotiation::Socks5 {
            host,
            port,
            auth,
            dns,
            resolved_addr,
            ..
        } => {
            socks5_handshake_async(&mut stream, host, port, auth, dns, resolved_addr)
                .await
                .map_err(ProxyNegotiationError::Socks5)?;
            Ok(stream)
        }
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
    connection.remote_addr = Some(complete.remote_addr);
    if !candidate.attach(&mut connection) {
        return Err(AioductError::Other(
            "proxy connection candidate could not be attached".into(),
        ));
    }
    Ok((connection, complete.probe_token))
}

pub(in crate::client) trait ProxyMode<R, C, O>: TcpMode<R, C> {
    type ProxyStream: Read + Write + Unpin + 'static;

    fn wrap_stream(stream: Self::Stream) -> Self::ProxyStream;

    #[cfg(feature = "rustls")]
    fn wrap_tls_stream(stream: TlsStream<Self::ProxyStream>) -> Self::ProxyStream;

    async fn establish_origin(
        engine: &HttpEngine<R, C, O, Self>,
        group: TaskGroup,
        stream: Self::ProxyStream,
        protocol: ProxyOriginProtocol<'_>,
        h2_peer_settings: H2PeerSettingsRequirement,
        connection_observation: Option<ConnectionObservationOwner>,
        acquisition: &mut AcquisitionPhases<'_>,
    ) -> Result<PooledConnection<Self::BoxBody>, AioductError>;
}

impl<R: RuntimePoll, C: ConnectorSend, O: Observer> ProxyMode<R, C, O> for SendMode {
    type ProxyStream = ProxyStreamSend;

    fn wrap_stream(stream: C::Stream) -> Self::ProxyStream {
        ProxyStreamSend::new(stream)
    }

    #[cfg(feature = "rustls")]
    fn wrap_tls_stream(stream: TlsStream<Self::ProxyStream>) -> Self::ProxyStream {
        ProxyStreamSend::new(stream)
    }

    async fn establish_origin(
        engine: &HttpEngine<R, C, O, Self>,
        group: TaskGroup,
        stream: Self::ProxyStream,
        protocol: ProxyOriginProtocol<'_>,
        h2_peer_settings: H2PeerSettingsRequirement,
        connection_observation: Option<ConnectionObservationOwner>,
        acquisition: &mut AcquisitionPhases<'_>,
    ) -> Result<PooledConnection<Self::BoxBody>, AioductError> {
        match protocol {
            ProxyOriginProtocol::Tls {
                server_name,
                protocol_hint,
            } => {
                acquisition.start(ConnectionAcquisitionPhase::TlsHandshake);
                engine
                    .connect_tls_with_hint_observed_with_owner(
                        stream,
                        server_name,
                        protocol_hint,
                        connection_observation,
                        group,
                        |_, _| acquisition.complete(),
                    )
                    .await
            }
            ProxyOriginProtocol::Http1 => {
                engine
                    .connect_h1_with_observation(stream, connection_observation, group)
                    .await
            }
            ProxyOriginProtocol::Http2 if h2_peer_settings.is_required() => {
                engine
                    .connect_h2_prior_knowledge_confirmed_with_observation(
                        stream,
                        connection_observation,
                        group,
                    )
                    .await
            }
            ProxyOriginProtocol::Http2 => {
                engine
                    .connect_h2_prior_knowledge_with_observation(
                        stream,
                        connection_observation,
                        group,
                    )
                    .await
            }
        }
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer> ProxyMode<R, C, O> for LocalMode {
    type ProxyStream = ProxyStreamLocal;

    fn wrap_stream(stream: C::Stream) -> Self::ProxyStream {
        ProxyStreamLocal::new(stream)
    }

    #[cfg(feature = "rustls")]
    fn wrap_tls_stream(stream: TlsStream<Self::ProxyStream>) -> Self::ProxyStream {
        ProxyStreamLocal::new(stream)
    }

    async fn establish_origin(
        engine: &HttpEngine<R, C, O, Self>,
        group: TaskGroup,
        stream: Self::ProxyStream,
        protocol: ProxyOriginProtocol<'_>,
        h2_peer_settings: H2PeerSettingsRequirement,
        connection_observation: Option<ConnectionObservationOwner>,
        acquisition: &mut AcquisitionPhases<'_>,
    ) -> Result<PooledConnection<Self::BoxBody>, AioductError> {
        match protocol {
            ProxyOriginProtocol::Tls {
                server_name,
                protocol_hint,
            } => {
                acquisition.start(ConnectionAcquisitionPhase::TlsHandshake);
                engine
                    .connect_tls_local_with_hint_observed_with_owner(
                        stream,
                        server_name,
                        protocol_hint,
                        connection_observation,
                        group,
                        |_, _| acquisition.complete(),
                    )
                    .await
            }
            ProxyOriginProtocol::Http1 => {
                engine
                    .connect_h1_local_with_observation(stream, connection_observation, group)
                    .await
            }
            ProxyOriginProtocol::Http2 if h2_peer_settings.is_required() => {
                engine
                    .connect_h2_prior_knowledge_local_confirmed_with_observation(
                        stream,
                        connection_observation,
                        group,
                    )
                    .await
            }
            ProxyOriginProtocol::Http2 => {
                engine
                    .connect_h2_prior_knowledge_local_with_observation(
                        stream,
                        connection_observation,
                        group,
                    )
                    .await
            }
        }
    }
}

impl<R: RuntimeCompletion, C, O, M: ExecutionMode> HttpEngine<R, C, O, M> {
    async fn connect_first_proxy(
        &self,
        dials: &DialCandidates<PooledConnection<M::BoxBody>>,
        addrs: &[SocketAddr],
        observation: Option<ConnectionObservationOwner>,
    ) -> Result<
        (
            (M::Stream, Candidate<PooledConnection<M::BoxBody>>),
            SocketAddr,
        ),
        AioductError,
    >
    where
        M: TcpMode<R, C>,
    {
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
}

impl<R: RuntimeCompletion, C, O: Observer, M: ExecutionMode> HttpEngine<R, C, O, M> {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::client) async fn connect_via_proxy_plan_adaptive_h2c(
        &self,
        dials: &DialCandidates<PooledConnection<M::BoxBody>>,
        h2_plan: &ProxyEstablishmentPlan,
        h1_plan: &ProxyEstablishmentPlan,
        force_addr: Option<SocketAddr>,
        probe_key: &H2cProbeKey,
        attempt_observer: Option<&AttemptObserver>,
        deadline: ConnectionDeadline,
    ) -> Result<(PooledConnection<M::BoxBody>, Option<H2cProbeToken>), AioductError>
    where
        M: ProxyMode<R, C, O>,
    {
        self.drive_proxy_connect(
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

    pub(in crate::client) async fn connect_via_proxy_plan(
        &self,
        dials: &DialCandidates<PooledConnection<M::BoxBody>>,
        plan: &ProxyEstablishmentPlan,
        force_addr: Option<SocketAddr>,
        h2_peer_settings: H2PeerSettingsRequirement,
        attempt_observer: Option<&AttemptObserver>,
        deadline: ConnectionDeadline,
    ) -> Result<PooledConnection<M::BoxBody>, AioductError>
    where
        M: ProxyMode<R, C, O>,
    {
        let (connection, _) = self
            .drive_proxy_connect(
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

    async fn drive_proxy_connect(
        &self,
        dials: &DialCandidates<PooledConnection<M::BoxBody>>,
        mode: ProxyConnectMode<'_>,
        force_addr: Option<SocketAddr>,
        attempt_observer: Option<&AttemptObserver>,
        deadline: ConnectionDeadline,
    ) -> Result<(PooledConnection<M::BoxBody>, Option<H2cProbeToken>), AioductError>
    where
        M: ProxyMode<R, C, O>,
    {
        let mut machine = ProxyConnectMachine::new(&self.core, mode, tls_missing_error());
        let mut event = ProxyConnectEvent::Start;

        let mut current_observation: Option<ConnectionObservationOwner> = None;
        let mut current_establishment = None;
        let mut acquisition = AcquisitionPhases::new(attempt_observer);
        let mut current_candidate: Option<Candidate<PooledConnection<M::BoxBody>>> = None;
        let mut current_stream: Option<M::ProxyStream> = None;
        let mut established_connection: Option<PooledConnection<M::BoxBody>> = None;

        loop {
            match machine.step(event) {
                ProxyConnectAction::ResolveCandidates { plan } => {
                    let mut dns_acquisition = attempt_observer.and_then(|observer| {
                        observer.acquisition_scope(ConnectionAcquisitionPhase::Dns)
                    });
                    let resolve_deadline = deadline.acquisition_deadline().end;
                    let resolved = deadline
                        .run::<R, _, _>(resolve_proxy_candidates::<R, _>(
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
                        .run::<R, _, _>(self.connect_first_proxy(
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
                            current_stream = Some(M::wrap_stream(stream));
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
                                proxy_tls::connect(connector, server_name, stream).await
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
                                current_stream = Some(M::wrap_tls_stream(tls_stream));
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
                        .run_proxy_step::<R, _, _, _>(M::establish_origin(
                            self,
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
                    )
                    .inspect_err(|error| {
                        acquisition.finish(Some(error));
                        if let Some(establishment) = current_establishment.take() {
                            establishment.failed(error);
                        }
                    });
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
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use futures_util::FutureExt as _;
    use http::uri::Scheme;

    use crate::ResolveRequest;
    use crate::body::{BoxBodyLocal, BoxBodySend};
    use crate::client::HttpEngineSend;
    use crate::h2c_probe::{H2cProbeAction, H2cProbeCache};
    use crate::pool::{ConnectionPool, PoolKey, ProtocolHint, ProxyRoute};
    use crate::proxy::{ProxyChain, ProxyConfig, ProxyDispatchRoute};
    use crate::runtime::TransportLifetime;
    use crate::runtime::fake::FakeRuntime;

    use super::*;

    struct DummyIo;

    impl Read for DummyIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl Write for DummyIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SocketConfig for DummyIo {
        fn set_keepalive(
            &self,
            _time: Duration,
            _interval: Option<Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct DummyConnector;

    impl ConnectorSend for DummyConnector {
        type Stream = DummyIo;

        async fn connect(
            &self,
            _addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            lifetime.finish(Ok(()));
            Err(io::Error::other("unused in unit test"))
        }
    }

    fn proxy_plan(proxies: Vec<ProxyConfig>) -> ProxyEstablishmentPlan {
        let origin = "https://origin.example/".parse().unwrap();
        let chain = ProxyChain::new(proxies);
        ProxyDispatchRoute::resolve(&origin, Some(&chain), None, ProtocolHint::Http1, None)
            .unwrap()
            .establishment_plan()
            .unwrap()
            .expect("proxy plan")
    }

    fn dummy_h1_connection() -> PooledConnection<BoxBodySend> {
        let (sender, _conn) = hyper::client::conn::http1::handshake(DummyIo)
            .now_or_never()
            .expect("h1 handshake must not yield")
            .expect("h1 handshake");
        PooledConnection::new_h1_with_observation(sender, None, FakeRuntime::now())
    }

    #[test]
    fn unified_proxy_driver_preserves_send_and_accepts_local_modes() {
        fn assert_send<F: Future + Send>(_fut: F) {}
        fn assert_future<F: Future>(_fut: F) {}

        struct DriverCheckInputs<'a, B> {
            dials: &'a DialCandidates<PooledConnection<B>>,
            plan: &'a ProxyEstablishmentPlan,
            h1_plan: &'a ProxyEstablishmentPlan,
            probe_key: &'a H2cProbeKey,
            observer: Option<&'a AttemptObserver>,
            deadline: ConnectionDeadline,
        }

        #[allow(dead_code)]
        fn check_send_mode<R: RuntimePoll, C: ConnectorSend, O: Observer>(
            engine: &HttpEngine<R, C, O, SendMode>,
            inputs: DriverCheckInputs<'_, BoxBodySend>,
            stream: ProxyStreamSend,
            negotiation: ProxyNegotiation<'_>,
        ) {
            assert_send(engine.connect_via_proxy_plan(
                inputs.dials,
                inputs.plan,
                None,
                H2PeerSettingsRequirement::NotRequired,
                inputs.observer,
                inputs.deadline,
            ));
            assert_send(engine.connect_via_proxy_plan_adaptive_h2c(
                inputs.dials,
                inputs.plan,
                inputs.h1_plan,
                None,
                inputs.probe_key,
                inputs.observer,
                inputs.deadline,
            ));
            assert_send(negotiate_proxy_stream(stream, negotiation));
        }

        #[allow(dead_code)]
        fn check_local_mode<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer>(
            engine: &HttpEngine<R, C, O, LocalMode>,
            inputs: DriverCheckInputs<'_, BoxBodyLocal>,
            stream: ProxyStreamLocal,
            negotiation: ProxyNegotiation<'_>,
        ) {
            assert_future(engine.connect_via_proxy_plan(
                inputs.dials,
                inputs.plan,
                None,
                H2PeerSettingsRequirement::NotRequired,
                inputs.observer,
                inputs.deadline,
            ));
            assert_future(engine.connect_via_proxy_plan_adaptive_h2c(
                inputs.dials,
                inputs.plan,
                inputs.h1_plan,
                None,
                inputs.probe_key,
                inputs.observer,
                inputs.deadline,
            ));
            assert_future(negotiate_proxy_stream(stream, negotiation));
        }
    }

    #[test]
    fn finish_proxy_connection_handles_missing_parts_and_attaches_candidate_on_success() {
        FakeRuntime::enter(|rt| {
            rt.block_on(async {
                let remote_addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
                let pool = ConnectionPool::<BoxBodySend>::new().with_clock(FakeRuntime::now);
                let key = PoolKey::new(Scheme::HTTP, "origin.example".parse().unwrap());
                let cache = H2cProbeCache::new_with_clock(FakeRuntime::now);
                let probe_key = H2cProbeKey::new(
                    Scheme::HTTP,
                    "origin.example:80".parse().unwrap(),
                    ProxyRoute::Direct,
                    None,
                );
                let endpoint = probe_key.endpoint(remote_addr);

                // (None, None) -> error and drops probe token cleanly
                let dropped_token = match cache.begin_endpoint_probe(endpoint.clone()) {
                    H2cProbeAction::Probe(token) => *token,
                    _ => panic!("expected Probe token"),
                };
                let err = finish_proxy_connection::<BoxBodySend>(
                    None,
                    None,
                    ProxyConnectComplete {
                        remote_addr,
                        probe_token: Some(dropped_token),
                    },
                )
                .err()
                .expect("missing connection and candidate must fail");
                assert!(matches!(
                    err,
                    AioductError::Other(ref source)
                        if source
                            .to_string()
                            .contains("proxy connection unexpectedly missing at completion")
                ));
                assert!(!cache.can_follow_h1(&endpoint));

                // (None, Some(candidate)) -> error and retires candidate group
                let (dials, _active) = pool.reserve_tcp(&key).unwrap();
                let (candidate, _ticket, _observe) = dials.start::<FakeRuntime>().await.unwrap();
                let err_group = candidate.group();
                let err = finish_proxy_connection::<BoxBodySend>(
                    None,
                    Some(candidate),
                    ProxyConnectComplete {
                        remote_addr,
                        probe_token: None,
                    },
                )
                .err()
                .expect("missing connection must fail");
                assert!(matches!(
                    err,
                    AioductError::Other(ref source)
                        if source
                            .to_string()
                            .contains("proxy connection unexpectedly missing at completion")
                ));
                assert!(err_group.is_closing());

                // (Some(connection), None) -> error
                let err = finish_proxy_connection(
                    Some(dummy_h1_connection()),
                    None,
                    ProxyConnectComplete {
                        remote_addr,
                        probe_token: None,
                    },
                )
                .err()
                .expect("missing candidate must fail");
                assert!(matches!(
                    err,
                    AioductError::Other(ref source)
                        if source
                            .to_string()
                            .contains("proxy connection unexpectedly missing at completion")
                ));

                // (Some(connection), Some(candidate)) when pool has been dropped -> attach fails
                let orphan_candidate = {
                    let ephemeral_pool =
                        ConnectionPool::<BoxBodySend>::new().with_clock(FakeRuntime::now);
                    let (ephemeral_dials, _ephemeral_active) =
                        ephemeral_pool.reserve_tcp(&key).unwrap();
                    let (candidate, _ticket, _observe) =
                        ephemeral_dials.start::<FakeRuntime>().await.unwrap();
                    candidate
                };
                let orphan_group = orphan_candidate.group();
                let err = finish_proxy_connection(
                    Some(dummy_h1_connection()),
                    Some(orphan_candidate),
                    ProxyConnectComplete {
                        remote_addr,
                        probe_token: None,
                    },
                )
                .err()
                .expect("unattachable candidate must fail");
                assert!(matches!(
                    err,
                    AioductError::Other(ref source)
                        if source
                            .to_string()
                            .contains("proxy connection candidate could not be attached")
                ));
                assert!(orphan_group.is_closing());

                // (Some(connection), Some(candidate)) -> attaches exact candidate, keeps group
                // open, records remote_addr, and returns live probe_token intact
                let (dials, _active) = pool.reserve_tcp(&key).unwrap();
                let (candidate, _ticket, _observe) = dials.start::<FakeRuntime>().await.unwrap();
                let expected_id = candidate.physical_id();
                let ok_group = candidate.group();
                let token = match cache.begin_endpoint_probe(endpoint.clone()) {
                    H2cProbeAction::Probe(token) => *token,
                    _ => panic!("expected Probe token"),
                };
                let (connection, returned_token) = finish_proxy_connection(
                    Some(dummy_h1_connection()),
                    Some(candidate),
                    ProxyConnectComplete {
                        remote_addr,
                        probe_token: Some(token),
                    },
                )
                .expect("valid connection and candidate must succeed");
                assert_eq!(connection.physical_id, Some(expected_id));
                assert!(!ok_group.is_closing());
                assert_eq!(connection.remote_addr, Some(remote_addr));
                cache.confirm_h1_endpoint(returned_token.expect("probe token preserved"));
                assert_eq!(cache.lookup_endpoint(&endpoint), Some(false));
            });
        });
    }

    #[test]
    fn resolve_proxy_candidates_resolves_hops_and_filters_targets() {
        FakeRuntime::enter(|rt| {
            rt.block_on(async {
                let p1_v4: SocketAddr = "192.0.2.1:1080".parse().unwrap();
                let p2_v4: SocketAddr = "192.0.2.2:1081".parse().unwrap();
                let p2_v6: SocketAddr = "[2001:db8::2]:1081".parse().unwrap();
                let origin_v4: SocketAddr = "192.0.2.10:443".parse().unwrap();
                let origin_v6: SocketAddr = "[2001:db8::10]:443".parse().unwrap();
                let forced_v6: SocketAddr = "[2001:db8::99]:443".parse().unwrap();
                let deadline = Some(FakeRuntime::now() + Duration::from_secs(5));

                let queries = Arc::new(Mutex::new(Vec::<(String, u16, Option<Instant>)>::new()));
                let queries_ref = Arc::clone(&queries);
                let resolver = move |request: ResolveRequest| {
                    let queries = Arc::clone(&queries_ref);
                    async move {
                        queries.lock().unwrap().push((
                            request.host.clone(),
                            request.port,
                            request.deadline,
                        ));
                        let addrs = match request.host.as_str() {
                            "proxy1.example" => vec![p1_v4],
                            "proxy2.example" => vec![p2_v6, p2_v4],
                            "proxy2-v6-only.example" => vec![p2_v6],
                            "origin.example" => vec![origin_v6, origin_v4],
                            other => {
                                return Err(AioductError::Io(io::Error::new(
                                    io::ErrorKind::NotFound,
                                    format!("unexpected host {other}"),
                                )));
                            }
                        };
                        Ok(addrs)
                    }
                };
                let builder =
                    HttpEngineSend::<FakeRuntime, DummyConnector>::builder().resolver(resolver);
                #[cfg(feature = "rustls")]
                let builder = {
                    crate::tls::install_default_crypto_provider();
                    builder.tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
                };
                let core = builder.build().unwrap().core;

                // 1-hop SOCKS4 without force_addr: resolves proxy1 + origin with deadline,
                // filters IPv6 out, and fills second_target_addrs with [None].
                let single_s4 = proxy_plan(vec![
                    ProxyConfig::socks4("socks4://proxy1.example:1080").unwrap(),
                ]);
                let candidates =
                    resolve_proxy_candidates::<FakeRuntime, _>(&core, &single_s4, None, deadline)
                        .await
                        .unwrap();
                assert_eq!(candidates.first_proxy_addrs, vec![p1_v4]);
                assert_eq!(candidates.first_target_addrs, vec![Some(origin_v4)]);
                assert_eq!(candidates.second_target_addrs, vec![None]);
                assert_eq!(
                    *queries.lock().unwrap(),
                    vec![
                        ("proxy1.example".to_owned(), 1080, deadline),
                        ("origin.example".to_owned(), 443, deadline),
                    ]
                );

                // 1-hop SOCKS5 with force_addr: skips target DNS while still resolving proxy1.
                queries.lock().unwrap().clear();
                let single_s5 = proxy_plan(vec![
                    ProxyConfig::socks5("socks5://proxy1.example:1080").unwrap(),
                ]);
                let candidates = resolve_proxy_candidates::<FakeRuntime, _>(
                    &core,
                    &single_s5,
                    Some(forced_v6),
                    deadline,
                )
                .await
                .unwrap();
                assert_eq!(candidates.first_proxy_addrs, vec![p1_v4]);
                assert_eq!(candidates.first_target_addrs, vec![Some(forced_v6)]);
                assert_eq!(candidates.second_target_addrs, vec![None]);
                assert_eq!(
                    *queries.lock().unwrap(),
                    vec![("proxy1.example".to_owned(), 1080, deadline)]
                );

                // 2-hop SOCKS4 -> SOCKS5 without force_addr: resolves proxy1, proxy2 (IPv4
                // filtered for hop 0 SOCKS4), and origin (retaining both IPv6 & IPv4 for hop 1
                // SOCKS5), propagating the deadline to every hop.
                queries.lock().unwrap().clear();
                let chained = proxy_plan(vec![
                    ProxyConfig::socks4("socks4://proxy1.example:1080").unwrap(),
                    ProxyConfig::socks5("socks5://proxy2.example:1081").unwrap(),
                ]);
                let candidates =
                    resolve_proxy_candidates::<FakeRuntime, _>(&core, &chained, None, deadline)
                        .await
                        .unwrap();
                assert_eq!(candidates.first_proxy_addrs, vec![p1_v4]);
                assert_eq!(candidates.first_target_addrs, vec![Some(p2_v4)]);
                assert_eq!(
                    candidates.second_target_addrs,
                    vec![Some(origin_v6), Some(origin_v4)]
                );
                assert_eq!(
                    *queries.lock().unwrap(),
                    vec![
                        ("proxy1.example".to_owned(), 1080, deadline),
                        ("proxy2.example".to_owned(), 1081, deadline),
                        ("origin.example".to_owned(), 443, deadline),
                    ]
                );

                // 2-hop SOCKS4 -> SOCKS5 with IPv6 force_addr: resolves proxy1 and proxy2 (IPv4
                // filtered for hop 0 SOCKS4), skips origin DNS, and applies force_addr to hop 1.
                queries.lock().unwrap().clear();
                let candidates = resolve_proxy_candidates::<FakeRuntime, _>(
                    &core,
                    &chained,
                    Some(forced_v6),
                    deadline,
                )
                .await
                .unwrap();
                assert_eq!(candidates.first_proxy_addrs, vec![p1_v4]);
                assert_eq!(candidates.first_target_addrs, vec![Some(p2_v4)]);
                assert_eq!(candidates.second_target_addrs, vec![Some(forced_v6)]);
                assert_eq!(
                    *queries.lock().unwrap(),
                    vec![
                        ("proxy1.example".to_owned(), 1080, deadline),
                        ("proxy2.example".to_owned(), 1081, deadline),
                    ]
                );

                // Invalid force_addr fails upfront with zero DNS queries.
                queries.lock().unwrap().clear();
                let invalid_s5_s4 = proxy_plan(vec![
                    ProxyConfig::socks5("socks5://proxy1.example:1080").unwrap(),
                    ProxyConfig::socks4("socks4://proxy2.example:1081").unwrap(),
                ]);
                let err = resolve_proxy_candidates::<FakeRuntime, _>(
                    &core,
                    &invalid_s5_s4,
                    Some(forced_v6),
                    deadline,
                )
                .await
                .err()
                .expect("IPv6 force_addr on final SOCKS4 hop must fail");
                assert!(matches!(err, AioductError::Unsupported(_)));
                assert!(queries.lock().unwrap().is_empty());

                // Hop-0 SOCKS4 with IPv6-only hop-1 proxy returns AddrNotAvailable and
                // short-circuits before querying origin.example.
                queries.lock().unwrap().clear();
                let chained_v6_only_hop2 = proxy_plan(vec![
                    ProxyConfig::socks4("socks4://proxy1.example:1080").unwrap(),
                    ProxyConfig::socks5("socks5://proxy2-v6-only.example:1081").unwrap(),
                ]);
                let err = resolve_proxy_candidates::<FakeRuntime, _>(
                    &core,
                    &chained_v6_only_hop2,
                    None,
                    deadline,
                )
                .await
                .err()
                .expect("IPv6-only hop-1 target for SOCKS4 must fail");
                assert!(matches!(
                    err,
                    AioductError::Io(ref io_err)
                        if io_err.kind() == io::ErrorKind::AddrNotAvailable
                ));
                assert_eq!(
                    *queries.lock().unwrap(),
                    vec![
                        ("proxy1.example".to_owned(), 1080, deadline),
                        ("proxy2-v6-only.example".to_owned(), 1081, deadline),
                    ]
                );

                // First-proxy DNS failure short-circuits before any target DNS query.
                queries.lock().unwrap().clear();
                let missing_first = proxy_plan(vec![
                    ProxyConfig::socks4("socks4://missing-proxy.example:1080").unwrap(),
                ]);
                let err = resolve_proxy_candidates::<FakeRuntime, _>(
                    &core,
                    &missing_first,
                    None,
                    deadline,
                )
                .await
                .err()
                .expect("first proxy DNS failure must propagate");
                assert!(matches!(
                    err,
                    AioductError::InvalidUrl(ref message)
                        if message.contains("missing-proxy.example:1080")
                            && message.contains("unexpected host missing-proxy.example")
                ));
                assert_eq!(
                    *queries.lock().unwrap(),
                    vec![("missing-proxy.example".to_owned(), 1080, deadline)]
                );
            });
        });
    }
}
