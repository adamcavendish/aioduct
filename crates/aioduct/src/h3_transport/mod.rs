#[cfg(all(feature = "http3", feature = "rustls"))]
use std::any::TypeId;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::borrow::Cow;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::future::poll_fn;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::io;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::net::{IpAddr, SocketAddr};
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::pin::pin;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::sync::Arc;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::task::Poll;

#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::AddressFamily;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::body::BoxBodySend;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::client::DispatchDeadline;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::endpoint_discovery::membership::canonical_address;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::error::{AioductError, NoEndpointsReason};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::observer::{ConnectionObservationOwner, TransportKind};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::pool::{ActiveReservation, BalancedDial, DialCandidates, PooledConnection};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::RuntimePoll;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::task_group::TaskGroup;

mod admission;
mod driver;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod endpoint;
pub(crate) mod error;
#[cfg(feature = "__fuzz")]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness;
mod handshake;
#[cfg(all(test, feature = "tokio", feature = "http3", feature = "rustls"))]
pub(crate) use endpoint::ClientEndpoint;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub use endpoint::H3UdpSocketFactory;
#[cfg(all(feature = "http3", feature = "rustls"))]
use endpoint::SharedEndpoints;
#[cfg(all(feature = "http3", feature = "rustls"))]
use handshake::finish_connect;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use handshake::{HandshakeFailure, classify as handshake_failure, identity_failure};

mod lifecycle;
mod ownership;
mod quinn_adapter;
mod request;
#[cfg(all(feature = "http3", feature = "rustls"))]
mod request_open;
mod response;
#[cfg(all(test, feature = "tokio", feature = "http3", feature = "rustls"))]
pub(crate) mod test_peer;

#[cfg(all(test, feature = "tokio", feature = "http3", feature = "rustls"))]
pub(crate) use request::send_on_h3;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use request::{
    H3ReplayEvidence, H3SendOutcome, connection_is_unusable, is_endpoint_failure, replay_evidence,
    send_request, send_request_pooled,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use transport_impl::{
    DialTarget, Endpoints, ExclusiveConfig, H3Acquisition, H3Connection, H3SendRequest,
    connect_h3_addrs, permits_tcp_fallback, transport_addr,
};
#[cfg(all(test, feature = "tokio", feature = "http3", feature = "rustls"))]
pub(crate) use transport_impl::{connect_h3, quinn_client_config};

#[cfg(all(feature = "http3", feature = "rustls"))]
mod transport_impl {
    use super::*;

    pub(crate) type H3SendRequest =
        h3::client::SendRequest<quinn_adapter::OpenStreams, bytes::Bytes>;

    pub(crate) struct H3Connection {
        pub(super) send_request: ownership::Sender,
        pub(super) request_streams: quinn_adapter::RequestStreamRegistry,
        pub(super) lifecycle: Arc<lifecycle::Lifecycle>,
    }

    impl H3Connection {
        fn new(
            send_request: H3SendRequest,
            request_streams: quinn_adapter::RequestStreamRegistry,
            lifecycle: Arc<lifecycle::Lifecycle>,
        ) -> Self {
            Self {
                send_request: lifecycle.requests.sender(send_request),
                request_streams,
                lifecycle,
            }
        }

        pub(crate) fn is_ready(&self) -> bool {
            !self.lifecycle.tasks.is_closing() && self.send_request.is_ready()
        }

        pub(crate) fn admission_closed(&self) -> impl std::future::Future<Output = ()> + use<> {
            self.request_streams.admission().clone().closed()
        }
    }

    impl Clone for H3Connection {
        fn clone(&self) -> Self {
            Self {
                send_request: self.send_request.clone(),
                request_streams: self.request_streams.clone(),
                lifecycle: self.lifecycle.clone(),
            }
        }
    }

    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn connect_h3<R: RuntimePoll>(
        quinn_conn: endpoint::Connection,
        observation: Option<ConnectionObservationOwner>,
    ) -> impl std::future::Future<Output = Result<PooledConnection<BoxBodySend>, AioductError>>
    {
        connect_h3_with_group::<R>(
            lifecycle::HandshakeGuard::new(quinn_conn),
            observation,
            TaskGroup::default(),
        )
    }

    async fn connect_h3_with_group<R: RuntimePoll>(
        handshake: lifecycle::HandshakeGuard,
        observation: Option<ConnectionObservationOwner>,
        tasks: TaskGroup,
    ) -> Result<PooledConnection<BoxBodySend>, AioductError> {
        let lifecycle = Arc::new(lifecycle::Lifecycle::new(
            handshake.connection.driver.clone(),
            tasks,
        ));
        let driver_connection = handshake.connection.clone();
        let h3_conn = handshake.adapter::<R>();
        let request_streams = h3_conn.request_streams();
        let admission = request_streams.admission().clone();
        let result = lifecycle::until_quinn_ends(&lifecycle.quinn, h3::client::new(h3_conn)).await;
        let (mut driver, send_request) = result
            .map(|inner| inner.map_err(error::from_h3_connection_error))
            .unwrap_or_else(|outcome| {
                Err(lifecycle::setup_driver_cause(
                    outcome,
                    driver_connection.close_reason(),
                ))
            })
            .map_err(|e| {
                let e = lifecycle::prefer_quinn_cause(e, &lifecycle.quinn);
                let error = lifecycle::connection_error(e);
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                error
            })?;

        let mut pooled = PooledConnection::new_h3_with_observation(
            H3Connection::new(send_request, request_streams, lifecycle.clone()),
            observation,
            R::now(),
        );
        pooled.observe_established();
        let metrics = std::sync::Arc::clone(&pooled.metrics);
        let outcome = lifecycle.driver(metrics, driver_connection);
        let quinn = lifecycle.quinn.clone();
        let driver = async move {
            let result = lifecycle::until_quinn_ends(
                &quinn,
                poll_fn(|cx| {
                    use h3::ConnectionState as _;
                    admission.drive(|| {
                        (
                            driver.poll_close(cx).map(error::from_h3_connection_error),
                            driver.is_closing(),
                        )
                    })
                }),
            )
            .await
            .unwrap_or_else(lifecycle::quinn_cause);
            outcome.finish(result);
            drop(driver);
        };
        let driver = lifecycle.tasks.track(driver).ok_or_else(|| {
            lifecycle::connection_error(lifecycle.cause().unwrap_or_else(lifecycle::driver_lost))
        })?;
        R::spawn_send(driver);
        pooled.task_group = Some(lifecycle.tasks.clone());
        handshake.disarm();

        Ok(pooled)
    }

    #[derive(Clone)]
    pub(crate) enum Endpoints {
        Shared(Arc<SharedEndpoints>),
        Exclusive(ExclusiveConfig),
    }

    #[derive(Clone)]
    pub(crate) struct ExclusiveConfig {
        pub(super) runtime: Arc<dyn quinn::Runtime>,
        pub(super) client: quinn::ClientConfig,
        pub(super) local: Option<IpAddr>,
        pub(super) socket_factory: Option<Arc<dyn H3UdpSocketFactory>>,
    }

    fn select_quinn_runtime<R: RuntimePoll>() -> Result<Arc<dyn quinn::Runtime>, AioductError> {
        let runtime_id = TypeId::of::<R>();
        #[cfg(feature = "tokio")]
        if runtime_id == TypeId::of::<crate::runtime::TokioRuntime>() {
            return Ok(Arc::new(quinn::TokioRuntime));
        }
        #[cfg(feature = "smol")]
        if runtime_id == TypeId::of::<crate::runtime::SmolRuntime>() {
            return Ok(Arc::new(quinn::SmolRuntime));
        }
        let _ = runtime_id;
        quinn::default_runtime()
            .ok_or_else(|| std::io::Error::other("no async runtime found for HTTP/3").into())
    }

    impl Endpoints {
        fn families(&self) -> (bool, bool) {
            match self {
                Self::Shared(shared) => (shared.ipv4.is_some(), shared.ipv6.is_some()),
                Self::Exclusive(config) => (
                    config.local.is_none_or(|ip| ip.is_ipv4()),
                    config.local.is_none_or(|ip| ip.is_ipv6()),
                ),
            }
        }

        // Discovery already applies strict DNS and bind filters. Shared UDP
        // sockets can impose an additional restriction specific to QUIC.
        pub(crate) fn admission_family(&self, preference: AddressFamily) -> AddressFamily {
            match self.families() {
                (true, false) => AddressFamily::Ipv4Only,
                (false, true) => AddressFamily::Ipv6Only,
                _ => preference,
            }
        }

        #[cfg(test)]
        pub(crate) fn new<R: RuntimePoll>(
            tls: Arc<rustls::ClientConfig>,
            local: Option<IpAddr>,
            finite: bool,
        ) -> Result<Self, AioductError> {
            Self::new_with::<R>(tls, local, finite, None, None)
        }

        pub(crate) fn new_with<R: RuntimePoll>(
            tls: Arc<rustls::ClientConfig>,
            local: Option<IpAddr>,
            finite: bool,
            h3_config: Option<&crate::http3::Http3Config>,
            socket_factory: Option<Arc<dyn H3UdpSocketFactory>>,
        ) -> Result<Self, AioductError> {
            let client = quinn_client_config_with(tls, h3_config)?;
            let local = local.map(|ip| ip.to_canonical());
            let runtime = select_quinn_runtime::<R>()?;
            if finite {
                Ok(Self::Exclusive(ExclusiveConfig {
                    runtime,
                    client,
                    local,
                    socket_factory,
                }))
            } else {
                #[cfg(feature = "tokio")]
                if TypeId::of::<R>() == TypeId::of::<crate::runtime::TokioRuntime>()
                    && tokio::runtime::Handle::try_current().is_err()
                {
                    return Err(std::io::Error::other(
                    "HTTP/3 shared endpoint on TokioRuntime must be built inside a Tokio runtime",
                )
                .into());
                }
                Ok(Self::Shared(Arc::new(SharedEndpoints::bind_with_factory(
                    runtime,
                    &client,
                    local,
                    socket_factory.as_ref(),
                )?)))
            }
        }
    }

    pub(crate) struct DialTarget<'a, F> {
        pub(crate) addrs: &'a [SocketAddr],
        pub(crate) server_name: &'a str,
        pub(crate) is_current: F,
        pub(crate) deadline: DispatchDeadline,
    }

    /// Only a fresh sender still needs publication and an exchange tracker.
    pub(crate) enum H3Acquisition {
        Fresh(PooledConnection<BoxBodySend>),
        Reuse(PooledConnection<BoxBodySend>),
    }

    /// A managed alternative can fall back to TCP on connectivity failure.
    /// The race attaches the failed peer to its final handshake error.
    pub(crate) fn permits_tcp_fallback(error: &AioductError) -> bool {
        let error = error.unwrap_context();
        matches!(
            error,
            AioductError::ConnectTimeout
                | AioductError::NoAvailableEndpoints {
                    reason: NoEndpointsReason::AllIsolated,
                }
        ) || handshake::retryable(error)
    }

    /// An ordinary Alt-Svc handshake can finish after the advertisement expires.
    /// Managed races stop on route loss and skip individual withdrawn generations.
    pub(crate) async fn connect_h3_addrs<R: RuntimePoll>(
        endpoints: &Endpoints,
        mut dials: DialCandidates<PooledConnection<BoxBodySend>>,
        active: &mut ActiveReservation<BoxBodySend>,
        target: DialTarget<'_, impl Fn() -> bool>,
        retain_peer_chain: bool,
        observation: Option<ConnectionObservationOwner>,
        on_quic_complete: impl FnOnce(),
    ) -> Result<Option<H3Acquisition>, AioductError> {
        let route_is_current = &target.is_current;
        // The initial reservation authorizes only the selected address. Each
        // additional member must obtain its own slot before touching a socket.
        let member = dials.member_address();
        if let Some(addr) = member
            && !target
                .addrs
                .iter()
                .any(|&peer| canonical_address(peer) == addr)
        {
            return Ok(None);
        }
        let addrs = match h3_candidate_addrs(endpoints, target.addrs) {
            Ok(addrs) => addrs,
            Err(_) if !route_is_current() => return Ok(None),
            Err(error) => {
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                return Err(error);
            }
        };

        if let Some(observation) = observation.as_ref()
            && observation
                .interest()
                .contains(crate::observer::Interest::CONNECTION_ESTABLISHMENT)
        {
            observation.emit(&crate::observer::ConnectionObservationEvent::PhaseStarted {
                phase: crate::observer::ConnectionEstablishmentPhase::QuicConnect,
                at: crate::observer::Instant::now(),
            });
        }
        let server_name = target.server_name;
        let connected = if member.is_some() {
            let connect = |ticket, addr| async move {
                // A failed attempt and its successor can share one outer poll.
                // Check after the observer callback, before touching the socket.
                target.deadline.check()?;
                match endpoints {
                    Endpoints::Shared(shared) => {
                        shared.connect::<R>(ticket, addr, server_name).await
                    }
                    Endpoints::Exclusive(config) => {
                        config.connect::<R>(ticket, addr, server_name).await
                    }
                }
            };
            let race = dials.race_quic::<R, _, _>(
                active,
                &addrs,
                route_is_current,
                observation.as_ref(),
                connect,
                target.deadline,
            );
            match pin!(race).await {
                Ok(BalancedDial::Connected(handshake, candidate, addr)) => {
                    Ok(Some(((handshake, candidate), addr)))
                }
                Ok(BalancedDial::Reuse(sender)) => {
                    // Dropping a late handoff returns its unsubmitted stream credit.
                    target.deadline.check()?;
                    return Ok(Some(H3Acquisition::Reuse(*sender)));
                }
                Ok(BalancedDial::Reroute) => return Ok(None),
                Err(error) => Err(error),
            }
        } else {
            let start = || async {
                let (candidate, ticket, observe) = dials.start::<R>().await?;
                R::spawn_send(observe.run());
                Ok::<_, io::Error>((candidate, ticket))
            };
            match endpoints {
                // An older dial can win before the race first polls the next address.
                // On a shared endpoint, start its record in the dial itself.
                Endpoints::Shared(shared) => {
                    crate::happy_eyeballs::race_while::<R, _, _, _, _>(
                        &addrs,
                        TransportKind::Quic,
                        observation.as_ref(),
                        || std::future::ready(Ok(())),
                        route_is_current,
                        |(), addr, started| async move {
                            let (candidate, ticket) = start().await?;
                            let connection = started
                                .observe(shared.connect::<R>(ticket, addr, server_name))
                                .await?;
                            Ok((connection, candidate))
                        },
                    )
                    .await
                }
                Endpoints::Exclusive(config) => {
                    crate::happy_eyeballs::race_while::<R, _, _, _, _>(
                        &addrs,
                        TransportKind::Quic,
                        observation.as_ref(),
                        start,
                        route_is_current,
                        |(candidate, ticket), addr, started| async move {
                            let connection = started
                                .observe(config.connect::<R>(ticket, addr, server_name))
                                .await?;
                            Ok((connection, candidate))
                        },
                    )
                    .await
                }
            }
        };
        let ((handshake, candidate), addr) = match connected {
            Ok(Some(connected)) => connected,
            Ok(None) => return Ok(None),
            Err(error) => {
                if let Some(observation) = observation.as_ref() {
                    observation.establishment_failed(&error);
                }
                return Err(error);
            }
        };
        on_quic_complete();
        if let Some(observation) = observation.as_ref()
            && observation
                .interest()
                .contains(crate::observer::Interest::CONNECTION_ESTABLISHMENT)
        {
            observation.emit(
                &crate::observer::ConnectionObservationEvent::PhaseCompleted {
                    phase: crate::observer::ConnectionEstablishmentPhase::QuicConnect,
                    at: crate::observer::Instant::now(),
                },
            );
        }
        let peer_chain = if retain_peer_chain {
            handshake
                .connection
                .peer_identity()
                .and_then(|peer| {
                    peer.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                        .ok()
                })
                .map(|chain| Arc::from(*chain))
        } else {
            None
        };
        // Ordinary Alt-Svc freshness only governs the start of a dial. A managed
        // route must also survive H3 setup and the final observer callback.
        let route_lost = || member.is_some() && !route_is_current();
        // As for TCP handshakes, let the membership race borrow the pinned
        // setup future instead of moving its full state through each wrapper.
        let id = candidate.physical_id();
        let result = {
            let setup = pin!(connect_h3_with_group::<R>(
                handshake,
                observation,
                candidate.group()
            ));
            let mut setup = pin!(dials.while_current::<R, _>(id, target.deadline, setup));
            poll_fn(|cx| {
                if route_lost() {
                    Poll::Ready(None)
                } else {
                    setup.as_mut().poll(cx)
                }
            })
            .await
        };
        if let Some(result) = result {
            let mut pooled = result
                .inspect_err(|error| dials.quic_setup_failed(id, error))
                .map_err(|error| error.with_remote_addr(addr))?;
            if route_lost() {
                return Ok(None);
            }
            // Setup and observation callbacks may complete in one long poll.
            // Check again before claiming the first exchange or publishing a sender.
            target
                .deadline
                .check()
                .map_err(|error| error.with_remote_addr(addr))?;
            pooled.peer_chain = peer_chain;
            pooled.remote_addr = Some(addr);
            // Attaching claims the first exchange under the publication lock.
            if candidate.attach(&mut pooled) {
                return Ok(Some(H3Acquisition::Fresh(pooled)));
            }
        } else {
            drop(candidate);
        }
        if member.is_some() && route_is_current() {
            dials.release_withdrawn(id).await;
        }
        Ok(None)
    }

    fn h3_candidate_addrs<'a>(
        endpoints: &Endpoints,
        addrs: &'a [SocketAddr],
    ) -> Result<Cow<'a, [SocketAddr]>, AioductError> {
        let (ipv4, ipv6) = endpoints.families();
        // Borrow the route when it needs neither filtering nor normalization.
        if !addrs.is_empty()
            && addrs.iter().all(|&addr| {
                (if addr.is_ipv4() { ipv4 } else { ipv6 }) && transport_addr(addr) == addr
            })
        {
            return Ok(Cow::Borrowed(addrs));
        }
        let filtered = filter_h3_addrs(addrs, ipv4, ipv6);
        if filtered.is_empty() {
            return Err(AioductError::InvalidUrl(
                "no compatible HTTP/3 addresses found".into(),
            ));
        }
        Ok(Cow::Owned(filtered))
    }

    pub(crate) fn transport_addr(addr: SocketAddr) -> SocketAddr {
        if let SocketAddr::V6(v6) = addr
            && let Some(v4) = v6.ip().to_ipv4_mapped()
        {
            return (v4, v6.port()).into();
        }
        // Keep the flow info and scope ID of native IPv6 addresses.
        addr
    }

    fn filter_h3_addrs(addrs: &[SocketAddr], ipv4: bool, ipv6: bool) -> Vec<SocketAddr> {
        addrs
            .iter()
            .copied()
            .map(transport_addr)
            .filter(|addr| if addr.is_ipv4() { ipv4 } else { ipv6 })
            .collect()
    }

    fn ensure_h3_alpn(config: Arc<rustls::ClientConfig>) -> Arc<rustls::ClientConfig> {
        //= references/rfc/rfc9001.txt#section-8.1
        //# Unless another mechanism is used for agreeing on an application
        //# protocol, endpoints MUST use ALPN for this purpose.
        if config.alpn_protocols.iter().any(|p| p == b"h3") {
            return config;
        }
        let mut config = (*config).clone();
        config.alpn_protocols.insert(0, b"h3".to_vec());
        Arc::new(config)
    }

    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn quinn_client_config(
        tls_config: Arc<rustls::ClientConfig>,
    ) -> Result<quinn::ClientConfig, AioductError> {
        quinn_client_config_with(tls_config, None)
    }

    fn quinn_client_config_with(
        tls_config: Arc<rustls::ClientConfig>,
        h3_config: Option<&crate::http3::Http3Config>,
    ) -> Result<quinn::ClientConfig, AioductError> {
        let mut transport_config = quinn::TransportConfig::default();
        match h3_config {
            Some(config) => config.apply(&mut transport_config)?,
            None => {
                transport_config
                    .keep_alive_interval(Some(crate::http3::DEFAULT_KEEP_ALIVE_INTERVAL));
            }
        }

        let tls_config = ensure_h3_alpn(tls_config);
        let quic_config =
            quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).map_err(|e| {
                AioductError::Tls(crate::tls::TlsError::InvalidConfig {
                    message: e.to_string(),
                })
            })?;

        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_config));
        client_config.transport_config(Arc::new(transport_config));

        Ok(client_config)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::Arc;

        fn make_rustls_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
            let mut config =
                rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                    .with_safe_default_protocol_versions()
                    .expect("configured rustls provider does not support the default TLS versions")
                    .with_root_certificates(rustls::RootCertStore::from_iter(
                        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                    ))
                    .with_no_client_auth();
            config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
            Arc::new(config)
        }

        #[test]
        fn ensure_h3_alpn_adds_h3_when_missing() {
            //= references/rfc/rfc9001.txt#section-8.1
            //= type=test
            //# Unless another mechanism is used for agreeing on an application
            //# protocol, endpoints MUST use ALPN for this purpose.
            let config = make_rustls_config(&[b"h2", b"http/1.1"]);
            let result = ensure_h3_alpn(config);
            assert_eq!(result.alpn_protocols[0], b"h3");
            assert_eq!(result.alpn_protocols[1], b"h2");
            assert_eq!(result.alpn_protocols[2], b"http/1.1");
        }

        #[test]
        fn ensure_h3_alpn_preserves_existing_h3() {
            let config = make_rustls_config(&[b"h3", b"h2"]);
            let original_ptr = Arc::as_ptr(&config);
            let result = ensure_h3_alpn(config);
            assert_eq!(Arc::as_ptr(&result), original_ptr);
        }

        #[test]
        fn ensure_h3_alpn_adds_h3_to_empty_list() {
            let config = make_rustls_config(&[]);
            let result = ensure_h3_alpn(config);
            assert_eq!(result.alpn_protocols, vec![b"h3".to_vec()]);
        }

        #[test]
        fn ensure_h3_alpn_does_not_duplicate() {
            let config = make_rustls_config(&[b"h2", b"h3", b"http/1.1"]);
            let result = ensure_h3_alpn(config);
            assert_eq!(result.alpn_protocols.len(), 3);
            assert!(result.alpn_protocols.contains(&b"h3".to_vec()));
        }

        #[test]
        fn h3_alpn_is_first_in_list() {
            let config = make_rustls_config(&[b"h2", b"http/1.1"]);
            let result = ensure_h3_alpn(config);
            assert_eq!(result.alpn_protocols[0], b"h3");
        }

        #[test]
        fn candidates_keep_resolver_order_and_ipv6_scope() {
            let v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
            let mapped: SocketAddr = "[::ffff:127.0.0.2]:8443".parse().unwrap();
            let v6 = std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 12, 7).into();
            let native: SocketAddr = "127.0.0.2:8443".parse().unwrap();
            let input = [v6, mapped, v4];
            assert_eq!(filter_h3_addrs(&input, true, true), [v6, native, v4]);
            assert_eq!(filter_h3_addrs(&input, true, false), [native, v4]);
            assert_eq!(filter_h3_addrs(&input, false, true), [v6]);
            assert!(filter_h3_addrs(&[v4], false, true).is_empty());
            assert!(filter_h3_addrs(&[], true, true).is_empty());
        }

        #[cfg(feature = "tokio")]
        #[tokio::test]
        async fn shared_endpoints_bind_at_build_and_clones_share_both_sockets() {
            let tls = make_rustls_config(&[b"h2"]);
            let endpoints =
                Endpoints::new::<crate::runtime::TokioRuntime>(tls, None, false).unwrap();
            let Endpoints::Shared(cloned) = endpoints.clone() else {
                unreachable!()
            };
            let Endpoints::Shared(endpoints) = endpoints else {
                unreachable!()
            };
            assert!(Arc::ptr_eq(&cloned, &endpoints));
            for ip in [
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            ] {
                // A single-stack host can only have an endpoint for its supported family.
                if std::net::UdpSocket::bind((ip, 0)).is_ok() {
                    let local = endpoints
                        .for_addr((ip, 443).into())
                        .unwrap()
                        .local_addr()
                        .unwrap();
                    assert_eq!(local.ip(), ip);
                    assert_ne!(local.port(), 0);
                }
            }
        }

        #[cfg(feature = "tokio")]
        #[test]
        fn tokio_runtime_selects_quinn_tokio_runtime_outside_tokio() {
            assert!(
                tokio::runtime::Handle::try_current().is_err(),
                "test must run outside any Tokio runtime context"
            );
            let runtime = select_quinn_runtime::<crate::runtime::TokioRuntime>().unwrap();
            assert_eq!(format!("{runtime:?}"), "TokioRuntime");

            let tls = make_rustls_config(&[b"h3"]);

            // Shared endpoints (`finite == false`) eagerly bind Tokio UDP sockets and
            // spawn Quinn's endpoint driver; outside Tokio this must return a clean
            // error rather than panicking inside `quinn::TokioRuntime`.
            let shared_err =
                match Endpoints::new::<crate::runtime::TokioRuntime>(Arc::clone(&tls), None, false)
                {
                    Ok(_) => {
                        panic!(
                            "shared TokioRuntime HTTP/3 endpoint must fail cleanly outside Tokio"
                        )
                    }
                    Err(err) => err,
                };
            assert!(
                matches!(shared_err, AioductError::Io(_)),
                "expected Io error outside Tokio runtime, got {shared_err:?}"
            );

            // Exclusive endpoints (`finite == true`) defer socket/driver creation to
            // `connect()` and succeed outside Tokio while retaining `quinn::TokioRuntime`.
            let endpoints =
                Endpoints::new::<crate::runtime::TokioRuntime>(tls, None, true).unwrap();
            let Endpoints::Exclusive(config) = endpoints else {
                unreachable!()
            };
            assert_eq!(format!("{:?}", config.runtime), "TokioRuntime");
        }

        #[cfg(feature = "smol")]
        #[tokio::test(start_paused = true)]
        async fn smol_runtime_selects_quinn_smol_runtime_inside_tokio() {
            assert!(
                tokio::runtime::Handle::try_current().is_ok(),
                "test must run inside an active Tokio runtime context"
            );
            // Advance paused Tokio clock ahead of wall clock so `quinn::TokioRuntime::now()`
            // diverges measurably from `quinn::SmolRuntime::now()`.
            tokio::time::advance(std::time::Duration::from_secs(30)).await;
            let tokio_now = tokio::time::Instant::now().into_std();

            let runtime = select_quinn_runtime::<crate::runtime::SmolRuntime>().unwrap();
            assert_eq!(format!("{runtime:?}"), "SmolRuntime");
            assert!(
                runtime.now() < tokio_now,
                "SmolRuntime's quinn::Runtime must not inherit ambient paused Tokio time"
            );

            let tls = make_rustls_config(&[b"h3"]);
            let exclusive =
                Endpoints::new::<crate::runtime::SmolRuntime>(Arc::clone(&tls), None, true)
                    .unwrap();
            let Endpoints::Exclusive(config) = exclusive else {
                unreachable!()
            };
            assert_eq!(format!("{:?}", config.runtime), "SmolRuntime");

            let shared = Endpoints::new::<crate::runtime::SmolRuntime>(tls, None, false).unwrap();
            let Endpoints::Shared(endpoints) = shared else {
                unreachable!()
            };
            assert!(
                endpoints.for_addr("127.0.0.1:443".parse().unwrap()).is_ok()
                    || endpoints.for_addr("[::1]:443".parse().unwrap()).is_ok(),
                "shared SmolRuntime HTTP/3 endpoint must bind cleanly inside a Tokio runtime"
            );
        }

        #[cfg(feature = "tokio")]
        #[tokio::test]
        async fn custom_poll_runtime_falls_back_to_ambient_quinn_runtime_inside_tokio() {
            let runtime = select_quinn_runtime::<crate::runtime::fake::FakeRuntime>().unwrap();
            assert_eq!(format!("{runtime:?}"), "TokioRuntime");
        }

        #[test]
        fn custom_poll_runtime_fallback_outside_tokio() {
            assert!(
                tokio::runtime::Handle::try_current().is_err(),
                "test must run outside any Tokio runtime context"
            );
            let result = select_quinn_runtime::<crate::runtime::fake::FakeRuntime>();
            match quinn::default_runtime() {
                Some(expected) => {
                    let actual = result.unwrap();
                    assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
                }
                None => {
                    assert!(
                        matches!(result, Err(AioductError::Io(_))),
                        "expected Io error when no ambient quinn runtime is available"
                    );
                }
            }
        }
    }
}
