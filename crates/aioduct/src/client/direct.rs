//! Direct admission and TCP setup for both execution modes. Discovery and a warm handoff
//! happen before the request body enters a transport. Only protocol I/O depends on
//! the runtime's Send bounds.

use std::net::SocketAddr;
use std::pin::pin;

use http::Uri;
use http::uri::Scheme;

use super::connect_protocol::ConnectProtocolMode;
use super::connection_lifecycle::{observe_pool_lookup_result, observe_pool_lookup_start};
use super::dispatch_machine::{
    DirectConnectAction, DirectConnectEvent, DirectConnectMachine, DirectDialTarget,
    DirectOriginProtocol, finalize_direct_connection, select_direct_protocol,
};
use super::proxy_connect::configure_proxy_socket;
use super::tcp_dial::TcpMode;
use super::{ConnectionDeadline, DispatchDeadline, HttpEngineCore, HttpEngineInner};
use crate::AioductError;
use crate::h2c_probe::{H2cProbeKey, H2cProbeToken};
use crate::mode::ExecutionMode;
use crate::observer::{
    AcquisitionPhases, AttemptObserver, ConnectionAcquisitionPhase, ConnectionEstablishmentPhase,
    ConnectionObservationOwner,
};
use crate::pool::{
    ActiveReservation, BalancedDial, Candidate, DialCandidates, PoolKey, PooledConnection,
    RecoveryPeers, TcpAdmission, TcpFailover, TcpReuse,
};
use crate::proxy::ProxyDestination;
use crate::runtime::{RuntimeCompletion, SocketConfig};

/// Apply configured TCP socket options (interface binding, keepalive, fast open)
/// to a newly dialed direct TCP stream, attaching `remote_addr` on failure.
fn configure_tcp_socket<B, S>(
    core: &HttpEngineCore<B>,
    stream: &S,
    remote_addr: SocketAddr,
) -> Result<(), AioductError>
where
    S: SocketConfig,
{
    configure_proxy_socket(core, stream).map_err(|error| error.with_remote_addr(remote_addr))
}

pub(super) struct DirectRoute<'a> {
    pub(super) uri: &'a Uri,
    pub(super) destination: &'a ProxyDestination,
    pub(super) probe_key: Option<&'a H2cProbeKey>,
    pub(super) auto_h1_owner: Option<&'a PoolKey>,
    pub(super) observer: Option<&'a AttemptObserver>,
}

impl DirectRoute<'_> {
    /// DNS has no transport-specific fallback. Complete it before deciding
    /// whether a QUIC admission or setup failure can switch to TCP.
    pub(super) async fn discover<A>(
        &self,
        lookup: impl Future<Output = Result<Option<A>, AioductError>>,
    ) -> Result<A, AioductError> {
        let mut phase = self
            .observer
            .and_then(|o| o.acquisition_scope(ConnectionAcquisitionPhase::Dns));
        let result = lookup.await;
        if let Some(phase) = &mut phase {
            phase.result(&result);
        }
        result?.ok_or_else(|| {
            AioductError::Unsupported("missing endpoint discovery for balanced route".into())
        })
    }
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

impl<R: RuntimeCompletion, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    async fn establish_direct_protocol(
        &self,
        protocol: DirectOriginProtocol<'_>,
        stream: M::Stream,
        candidate: &Candidate<PooledConnection<M::BoxBody>>,
        observation: Option<ConnectionObservationOwner>,
        phases: &mut AcquisitionPhases<'_>,
    ) -> Result<PooledConnection<M::BoxBody>, AioductError>
    where
        M: TcpMode<R, C> + ConnectProtocolMode<R, M::Stream>,
    {
        let group = candidate.group();
        match protocol {
            DirectOriginProtocol::Tls {
                server_name,
                protocol_hint,
            } => {
                phases.start(ConnectionAcquisitionPhase::TlsHandshake);
                self.connect_tls_with_hint_observed_with_owner(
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
                self.connect_h1_with_observation(stream, observation, group)
                    .await
            }
            DirectOriginProtocol::Http2 { settings } => {
                self.handshake_h2(stream, observation, settings, group)
                    .await
            }
        }
    }

    /// Discovery and pool admission use the same origin for TCP and QUIC.
    /// The route key selects the transport's own physical capacity.
    pub(super) async fn balanced_admission(
        &self,
        route: &DirectRoute<'_>,
        key: &PoolKey,
        reuse: bool,
        deadline: &mut ConnectionDeadline,
        failover: Option<&mut TcpFailover>,
        peers: &RecoveryPeers,
    ) -> Result<TcpAdmission<M::BoxBody>, AioductError> {
        let family = self.core.address_family;
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let family = match (&key.h3_endpoint, &self.h3_endpoint) {
            (Some(_), Some(endpoint)) => M::h3_admission_family(endpoint, family),
            _ => family,
        };
        let lookup = TcpReuse::Balanced {
            recovery_peers: peers.clone(),
            failover,
            family,
            reuse,
            auto_h1: route.auto_h1_owner.filter(|_| reuse),
        };
        observe_pool_lookup_start(reuse, route.observer);
        let admitted = self
            .core
            .pool
            .acquire_tcp::<R>(key, lookup, deadline, route.observer)
            .await;
        observe_pool_lookup_result(
            reuse,
            matches!(admitted, Ok(TcpAdmission::Reuse(_))),
            route.observer,
        );
        let admitted = admitted?;
        deadline.check()?;
        Ok(admitted)
    }

    /// One acquisition budget covers discovery, FIFO admission, all TCP
    /// candidates and any re-selection before the first exchange is claimed.
    /// Return the activity guard so refresh stays live through publication.
    pub(super) async fn balanced_tcp<A, F>(
        &self,
        route: &DirectRoute<'_>,
        key: &PoolKey,
        reuse: bool,
        mut deadline: ConnectionDeadline,
        peers: &RecoveryPeers,
        discover: impl Fn(DispatchDeadline) -> F,
    ) -> Result<(A, BalancedConnection<M::BoxBody>), AioductError>
    where
        M: TcpMode<R, C> + ConnectProtocolMode<R, M::Stream>,
        F: Future<Output = Result<Option<A>, AioductError>>,
    {
        let mut failover = TcpFailover::default();
        loop {
            let lookup = discover(deadline.acquisition_deadline());
            let activity = route.discover(lookup).await?;
            deadline.check()?;
            let admitted = self
                .balanced_admission(route, key, reuse, &mut deadline, Some(&mut failover), peers)
                .await?;
            let (mut dials, mut active) = match admitted {
                TcpAdmission::Reuse(conn) => {
                    return Ok((activity, BalancedConnection::Reuse(conn)));
                }
                TcpAdmission::Dial(dials, active) => (dials, active),
            };
            // A pre-dial Alt-Svc change can carry a FIFO deadline into TCP.
            deadline.end_pool_wait();
            let observation = self.begin_connection_observation();
            let establishment = observation
                .as_ref()
                .and_then(ConnectionObservationOwner::establishment_scope);
            let Some(leader) = dials.member_address() else {
                return Err(AioductError::Internal {
                    message: "balanced TCP admission lost its member",
                });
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
            let connection = match result {
                Ok(Setup::Reuse(conn)) => BalancedConnection::Reuse(conn),
                Ok(Setup::Connected(connected)) => BalancedConnection::Fresh(connected, active),
                Ok(Setup::Reroute) => {
                    if let Some(error) = dials.take_prior_failure() {
                        failover.error = Some(error);
                    }
                    failover.tried = dials.take_tried().unwrap_or_default();
                    continue;
                }
                Err(error) => {
                    drop(active);
                    if !dials.wait_for_failover::<R>(deadline).await? {
                        return Err(error);
                    }
                    failover.tried = dials.take_tried().unwrap_or_default();
                    failover.error = Some(Box::new(error));
                    continue;
                }
            };
            return Ok((activity, connection));
        }
    }

    pub(super) async fn ordinary_tcp(
        &self,
        route: &DirectRoute<'_>,
        dials: &mut DialCandidates<PooledConnection<M::BoxBody>>,
        active: &mut ActiveReservation<M::BoxBody>,
        deadline: ConnectionDeadline,
        addrs: &[SocketAddr],
        observation: Option<ConnectionObservationOwner>,
    ) -> Result<Established<M::BoxBody>, AioductError>
    where
        M: TcpMode<R, C> + ConnectProtocolMode<R, M::Stream>,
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
        route: &DirectRoute<'_>,
        dials: &mut DialCandidates<PooledConnection<M::BoxBody>>,
        active: &mut ActiveReservation<M::BoxBody>,
        deadline: ConnectionDeadline,
        addrs: &[SocketAddr],
        mut observation: Option<ConnectionObservationOwner>,
    ) -> Result<Setup<M::BoxBody>, AioductError>
    where
        M: TcpMode<R, C> + ConnectProtocolMode<R, M::Stream>,
    {
        deadline.check()?;
        // A queued follower can commit to H1 only on its selected generation.
        // Otherwise the adaptive probe uses the actual winner of the race.
        let hint = select_direct_protocol(&self.core, dials, addrs, active, route.probe_key);
        //= references/rfc/rfc9460.txt#section-9.4
        //# Note that the TLS SNI (and also the HTTP "Host" or ":authority") will
        //# indicate the origin, not the TargetName.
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
                    return Err(AioductError::Internal {
                        message: "expected a direct TCP dial",
                    });
                };
                let addresses = match target {
                    DirectDialTarget::Initial(addrs) => addrs,
                    DirectDialTarget::H1Redial(ref addr) => {
                        observation = self.begin_connection_observation();
                        fallback_establishment = observation
                            .as_ref()
                            .and_then(ConnectionObservationOwner::establishment_scope);
                        dials.prepare_direct_h1_redial();
                        std::slice::from_ref(addr)
                    }
                };
                phases.start(ConnectionAcquisitionPhase::TcpConnect);
                if let Some(owner) = &observation {
                    owner
                        .emit_establishment_phase_started(ConnectionEstablishmentPhase::TcpConnect);
                }
                let (stream, candidate, addr) = if dials.member_generation().is_some() {
                    if let (Some(request), Some(owner)) = (route.observer, observation.as_ref()) {
                        request.link_dial(owner);
                    }
                    match self
                        .dial_balanced(dials, active, deadline, route.uri, observation.as_ref())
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
                        .dial_candidates(dials, addresses, Some(route.uri), observation.as_ref())
                        .await?;
                    (stream, candidate, addr)
                };
                let handoff = dials.member_generation().map(|_| dials.now());
                phases.complete();
                if let Some(owner) = &observation {
                    owner.emit_establishment_phase_completed(
                        ConnectionEstablishmentPhase::TcpConnect,
                    );
                }
                configure_tcp_socket(&self.core, &stream, addr)?;
                #[cfg(feature = "tracing")]
                tracing::trace!(addr = %addr, "tcp.connect.done");

                machine.set_member_generation(dials.member_generation());
                let (protocol, remote_addr) =
                    match machine.step(DirectConnectEvent::Dialed(Ok(addr))) {
                        DirectConnectAction::EstablishProtocol {
                            protocol,
                            remote_addr,
                        } => (protocol, remote_addr),
                        DirectConnectAction::Finish(Err(error)) => return Err(error),
                        _ => {
                            return Err(AioductError::Internal {
                                message: "expected a direct handshake",
                            });
                        }
                    };
                if matches!(protocol, DirectOriginProtocol::Http1 { commit_h1: true }) {
                    candidate.commit_h1();
                }
                let id = candidate.physical_id();
                let handshake = self.establish_direct_protocol(
                    protocol,
                    stream,
                    &candidate,
                    observation.take(),
                    &mut phases,
                );
                // Pass the pinned handshake by reference. The cancellation race
                // must not hold another copy of the full TLS/H2 future.
                let result = dials
                    .while_current::<R, _>(id, deadline.acquisition_deadline(), pin!(handshake))
                    .await;
                let Some(result) = result else {
                    drop(candidate);
                    dials.release_withdrawn(id).await;
                    return Ok(Setup::Reroute);
                };
                let mut conn = match result {
                    Ok(conn) => conn,
                    Err(error) => {
                        action = machine.step(DirectConnectEvent::ProtocolEstablished(Err(
                            error.with_remote_addr(remote_addr)
                        )));
                        if let DirectConnectAction::Finish(Err(error)) = action {
                            if let Some(handoff) = handoff {
                                dials.tcp_setup_failed(id, &error, handoff);
                            }
                            return Err(error);
                        }
                        // Drop this candidate before reserving its H1 replacement.
                        continue;
                    }
                };
                let DirectConnectAction::Finish(complete) =
                    machine.step(DirectConnectEvent::ProtocolEstablished(Ok(())))
                else {
                    return Err(AioductError::Internal {
                        message: "expected a completed direct handshake",
                    });
                };
                let complete = complete?;
                deadline.check()?;
                if !finalize_direct_connection(&mut conn, candidate, complete.remote_addr) {
                    if dials.member_withdrawn() {
                        drop(conn);
                        dials.release_withdrawn(id).await;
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use http::HeaderMap;

    use crate::address_family::AddressFamily;
    use crate::decompress::AcceptEncoding;
    use crate::h2c_probe::H2cProbeCache;
    use crate::pool::ConnectionPool;
    use crate::redirect::RedirectPolicy;
    use crate::runtime::SocketConfig;

    use super::{HttpEngineCore, configure_tcp_socket};

    type KeepaliveCall = (Duration, Option<Duration>, Option<u32>);

    #[derive(Default)]
    struct MockSocketConfig {
        keepalive_calls: RefCell<Vec<KeepaliveCall>>,
        fast_open_calls: RefCell<usize>,
        fail_keepalive: bool,
        fail_fast_open: bool,
        #[cfg(target_os = "linux")]
        bind_device_calls: RefCell<Vec<String>>,
        #[cfg(target_os = "linux")]
        fail_bind_device: bool,
    }

    impl SocketConfig for MockSocketConfig {
        fn set_keepalive(
            &self,
            time: Duration,
            interval: Option<Duration>,
            retries: Option<u32>,
        ) -> io::Result<()> {
            self.keepalive_calls
                .borrow_mut()
                .push((time, interval, retries));
            if self.fail_keepalive {
                return Err(io::Error::other("keepalive failed"));
            }
            Ok(())
        }

        #[cfg(target_os = "linux")]
        fn bind_device(&self, interface: &str) -> io::Result<()> {
            self.bind_device_calls
                .borrow_mut()
                .push(interface.to_owned());
            if self.fail_bind_device {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "bind_device failed",
                ));
            }
            Ok(())
        }

        fn set_fast_open(&self) -> io::Result<()> {
            *self.fast_open_calls.borrow_mut() += 1;
            if self.fail_fast_open {
                return Err(io::Error::other("tfo unsupported"));
            }
            Ok(())
        }
    }

    fn empty_core() -> HttpEngineCore<()> {
        let clock = crate::clock::LazyMonoClock::fixed(crate::clock::MonoClock::system());
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let alt_svc_cache = crate::alt_svc::AltSvcCache::new_with_clock(clock.clone());
        HttpEngineCore {
            clock: clock.clone(),
            pool: ConnectionPool::from_lazy_clock(clock.clone()),
            wall_now: std::time::SystemTime::now,
            fill_random: crate::entropy::fill_os_random,
            base_url: None,
            address_family: AddressFamily::default(),
            redirect_policy: RedirectPolicy::default(),
            timeout: None,
            connect_timeout: None,
            read_timeout: None,
            write_timeout: None,
            tcp_keepalive: None,
            tcp_keepalive_interval: None,
            tcp_keepalive_retries: None,
            local_address: None,
            #[cfg(target_os = "linux")]
            interface: None,
            #[cfg(unix)]
            unix_socket: None,
            https_only: false,
            https_service_binding: true,
            referer: false,
            no_connection_reuse: false,
            tcp_fast_open: false,
            accept_encoding: AcceptEncoding::default(),
            accept_encoding_header: None,
            default_headers: Arc::new(HeaderMap::new()),
            default_headers_with_accept_encoding: Arc::new(HeaderMap::new()),
            default_headers_has_framing: false,
            retry: None,
            cookie_jar: None,
            proxy: None,
            proxy_chain: None,
            client_side_load_balancing: false,
            resolver: None,
            auto_tune: None,
            http2: None,
            netrc: None,
            rate_limiter: None,
            bandwidth_limiter: None,
            digest_auth: None,
            message_signature: None,
            automatic_content_digest: false,
            cache: None,
            hsts: None,
            adaptive_h2c: false,
            h2c_probe_cache: H2cProbeCache::new_with_clock(clock),
            connection_coalescing: false,
            sensitive_headers: HashSet::new(),
            #[cfg(feature = "rustls")]
            tls: None,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_enabled: false,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            prefer_h3: false,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            alt_svc_cache,
        }
    }

    #[test]
    fn configure_tcp_socket_forwards_options_ignores_tfo_and_attaches_remote_addr() {
        let mut core = empty_core();
        let remote: SocketAddr = "192.0.2.50:443".parse().unwrap();
        core.tcp_keepalive = Some(Duration::from_secs(30));
        core.tcp_keepalive_interval = Some(Duration::from_secs(10));
        core.tcp_keepalive_retries = Some(3);
        core.tcp_fast_open = true;

        let ok_sock = MockSocketConfig {
            fail_fast_open: true,
            ..Default::default()
        };
        configure_tcp_socket(&core, &ok_sock, remote).expect("TFO failure is ignored");
        assert_eq!(
            ok_sock.keepalive_calls.borrow().as_slice(),
            &[(
                Duration::from_secs(30),
                Some(Duration::from_secs(10)),
                Some(3)
            )]
        );
        assert_eq!(*ok_sock.fast_open_calls.borrow(), 1);

        let bad_keepalive = MockSocketConfig {
            fail_keepalive: true,
            ..Default::default()
        };
        let err = configure_tcp_socket(&core, &bad_keepalive, remote)
            .expect_err("keepalive failure must propagate");
        assert_eq!(err.remote_addr(), Some(remote));

        #[cfg(target_os = "linux")]
        {
            core.interface = Some("eth0".to_owned());
            let bad_bind = MockSocketConfig {
                fail_bind_device: true,
                ..Default::default()
            };
            let err = configure_tcp_socket(&core, &bad_bind, remote)
                .expect_err("bind_device failure must propagate");
            assert_eq!(err.remote_addr(), Some(remote));
            assert_eq!(bad_bind.bind_device_calls.borrow().as_slice(), &["eth0"]);
        }
    }

    #[test]
    fn unified_direct_driver_preserves_send_and_accepts_local_modes() {
        use std::future::Future;

        use crate::client::{ConnectionDeadline, DispatchDeadline};
        use crate::mode::{LocalMode, SendMode};
        use crate::observer::{AcquisitionPhases, ConnectionObservationOwner};
        use crate::pool::{
            ActiveReservation, Candidate, DialCandidates, PoolKey, PooledConnection, RecoveryPeers,
        };
        use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};

        use super::super::HttpEngineInner;
        use super::super::dispatch_machine::DirectOriginProtocol;
        use super::DirectRoute;

        fn assert_send<F: Future + Send>(_fut: F) {}
        fn assert_future<F: Future>(_fut: F) {}

        #[allow(dead_code, clippy::too_many_arguments)]
        fn check_send_mode<R, C, F>(
            engine: &HttpEngineInner<R, C, SendMode>,
            route: &DirectRoute<'_>,
            key: &PoolKey,
            dials: &mut DialCandidates<PooledConnection<crate::body::BoxBodySend>>,
            active: &mut ActiveReservation<crate::body::BoxBodySend>,
            deadline: ConnectionDeadline,
            peers: &RecoveryPeers,
            addrs: &[SocketAddr],
            protocol: DirectOriginProtocol<'_>,
            stream: C::Stream,
            candidate: &Candidate<PooledConnection<crate::body::BoxBodySend>>,
            observation: Option<ConnectionObservationOwner>,
            phases: &mut AcquisitionPhases<'_>,
            discover: impl Fn(DispatchDeadline) -> F + Send + Sync,
        ) where
            R: RuntimePoll,
            C: ConnectorSend,
            F: Future<Output = Result<Option<()>, crate::AioductError>> + Send,
        {
            assert_send(engine.balanced_tcp(route, key, true, deadline, peers, discover));
            assert_send(engine.ordinary_tcp(
                route,
                dials,
                active,
                deadline,
                addrs,
                observation.clone(),
            ));
            assert_send(engine.establish_direct_protocol(
                protocol,
                stream,
                candidate,
                observation,
                phases,
            ));
        }

        #[allow(dead_code, clippy::too_many_arguments)]
        fn check_local_mode<R, C, F>(
            engine: &HttpEngineInner<R, C, LocalMode>,
            route: &DirectRoute<'_>,
            key: &PoolKey,
            dials: &mut DialCandidates<PooledConnection<crate::body::BoxBodyLocal>>,
            active: &mut ActiveReservation<crate::body::BoxBodyLocal>,
            deadline: ConnectionDeadline,
            peers: &RecoveryPeers,
            addrs: &[SocketAddr],
            protocol: DirectOriginProtocol<'_>,
            stream: C::Stream,
            candidate: &Candidate<PooledConnection<crate::body::BoxBodyLocal>>,
            observation: Option<ConnectionObservationOwner>,
            phases: &mut AcquisitionPhases<'_>,
            discover: impl Fn(DispatchDeadline) -> F,
        ) where
            R: RuntimeLocal,
            C: ConnectorLocal + Clone,
            F: Future<Output = Result<Option<()>, crate::AioductError>>,
        {
            assert_future(engine.balanced_tcp(route, key, true, deadline, peers, discover));
            assert_future(engine.ordinary_tcp(
                route,
                dials,
                active,
                deadline,
                addrs,
                observation.clone(),
            ));
            assert_future(engine.establish_direct_protocol(
                protocol,
                stream,
                candidate,
                observation,
                phases,
            ));
        }
    }
}
