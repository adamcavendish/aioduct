use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;

use crate::body::RequestBodySend;
use crate::endpoint_discovery::membership::canonical_address;
use crate::error::AioductError;
use crate::observer::{
    ConnectAttempt, ConnectAttemptObserver, ConnectionObservationOwner, TransportKind,
};
use crate::pool::{DialCandidates, PooledConnection};
use crate::runtime::RuntimePoll;
use crate::runtime::task_group::TaskGroup;

mod admission;
mod driver;
mod endpoint;
#[cfg(all(test, feature = "tokio"))]
pub(crate) use endpoint::ClientEndpoint;
pub use endpoint::H3UdpSocketFactory;
use endpoint::SharedEndpoints;

mod lifecycle;
mod ownership;
mod quinn_adapter;
mod request;
mod request_open;
mod response;
#[cfg(all(test, feature = "tokio"))]
pub(crate) mod test_peer;

#[cfg(all(test, feature = "tokio"))]
pub(crate) use request::send_on_h3;
pub(crate) use request::{
    H3ReplayEvidence, allows_returned_request, connection_is_unusable, is_endpoint_failure,
    replay_evidence, send_request,
};
pub(crate) use request_open::ReturnRequest;
pub(crate) type H3SendRequest = h3::client::SendRequest<quinn_adapter::OpenStreams, bytes::Bytes>;

pub(crate) struct H3Connection {
    send_request: ownership::Sender,
    request_streams: quinn_adapter::RequestStreamRegistry,
    lifecycle: Arc<lifecycle::Lifecycle>,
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
) -> impl std::future::Future<Output = Result<PooledConnection<RequestBodySend>, AioductError>> {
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
) -> Result<PooledConnection<RequestBodySend>, AioductError> {
    let lifecycle = Arc::new(lifecycle::Lifecycle::new(
        handshake.connection.driver.clone(),
        tasks,
    ));
    let driver_connection = handshake.connection.clone();
    let h3_conn = handshake.adapter();
    let request_streams = h3_conn.request_streams();
    let admission = request_streams.admission().clone();
    let result = lifecycle::until_quinn_ends(&lifecycle.quinn, h3::client::new(h3_conn)).await;
    let (mut driver, send_request) = result
        .unwrap_or_else(|outcome| Err(lifecycle::quinn_cause(outcome)))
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
    );
    pooled.observe_established();
    let metrics = std::sync::Arc::clone(&pooled.metrics);
    let outcome = lifecycle.driver(metrics, driver_connection);
    let quinn = lifecycle.quinn.clone();
    let driver = async move {
        let result = lifecycle::until_quinn_ends(
            &quinn,
            futures_util::future::poll_fn(|cx| {
                use h3::ConnectionState as _;
                admission.drive(|| (driver.poll_close(cx), driver.is_closing()))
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
    runtime: Arc<dyn quinn::Runtime>,
    client: quinn::ClientConfig,
    local: Option<IpAddr>,
    socket_factory: Option<Arc<dyn H3UdpSocketFactory>>,
}

impl Endpoints {
    #[cfg(test)]
    pub(crate) fn new(
        tls: Arc<rustls::ClientConfig>,
        local: Option<IpAddr>,
        finite: bool,
    ) -> Result<Self, AioductError> {
        Self::new_with(tls, local, finite, None, None)
    }

    pub(crate) fn new_with(
        tls: Arc<rustls::ClientConfig>,
        local: Option<IpAddr>,
        finite: bool,
        h3_config: Option<&crate::http3::Http3Config>,
        socket_factory: Option<Arc<dyn H3UdpSocketFactory>>,
    ) -> Result<Self, AioductError> {
        let client = quinn_client_config_with(tls, h3_config)?;
        let local = local.map(|ip| ip.to_canonical());
        let runtime = quinn::default_runtime()
            .ok_or_else(|| std::io::Error::other("no async runtime found for HTTP/3"))?;
        if finite {
            Ok(Self::Exclusive(ExclusiveConfig {
                runtime,
                client,
                local,
                socket_factory,
            }))
        } else {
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
}

/// A changed route returns `None` before a new address starts QUIC. A handshake
/// already in progress can still win, subject to the final membership check.
pub(crate) async fn connect_h3_addrs<R: RuntimePoll>(
    endpoints: &Endpoints,
    dials: DialCandidates<PooledConnection<RequestBodySend>>,
    target: DialTarget<'_, impl Fn() -> bool>,
    retain_peer_chain: bool,
    observation: Option<ConnectionObservationOwner>,
    on_quic_complete: impl FnOnce(),
) -> Result<Option<PooledConnection<RequestBodySend>>, AioductError> {
    let route_is_current = target.is_current;
    // A member reservation only authorizes its own address. Ordinary
    // dials still race the complete route.
    let member = dials.member_address();
    let candidates = match &member {
        Some(addr)
            if target
                .addrs
                .iter()
                .any(|&peer| canonical_address(peer) == *addr) =>
        {
            std::slice::from_ref(addr)
        }
        Some(_) => return Ok(None),
        None => target.addrs,
    };
    let addrs = match h3_candidate_addrs(endpoints, candidates) {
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
    let start = || async {
        let (candidate, ticket, observe) = dials.start::<R>().await?;
        R::spawn_send(observe.run());
        Ok::<_, io::Error>((candidate, ticket))
    };
    let connected = if let Some(addr) = member {
        // The pool has already reserved this address. A publication during
        // route validation can revoke it before the first transport poll.
        if !route_is_current() {
            return Ok(None);
        }
        let (candidate, ticket) = match start().await {
            Ok(parts) => parts,
            Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut scope = observation.as_ref().and_then(|owner| {
            owner.connect_attempt_scope(ConnectAttempt {
                sequence: 0,
                kind: TransportKind::Quic,
                remote_addr: addr,
            })
        });
        let connect = async {
            match endpoints {
                Endpoints::Shared(shared) => shared.connect::<R>(ticket, addr, server_name).await,
                Endpoints::Exclusive(config) => {
                    config.connect::<R>(ticket, addr, server_name).await
                }
            }
        };
        // Check after observer callbacks and leave the attempt cancelled on
        // withdrawal. A transport failure is still a real failure.
        let Some(result) = dials.while_current::<R, _>(pin!(connect)).await else {
            return Ok(None);
        };
        if let Some(scope) = &mut scope {
            match &result {
                Ok(_) => scope.succeeded(),
                Err(error) => scope.failed(error),
            }
        }
        result.map(|connection| Some(((connection, candidate), addr)))
    } else {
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
    let setup = connect_h3_with_group::<R>(handshake, observation, candidate.group());
    let Some(result) = dials.while_current::<R, _>(pin!(setup)).await else {
        return Ok(None);
    };
    let mut pooled = result?;
    pooled.peer_chain = peer_chain;
    // Attaching claims the first exchange under the publication lock.
    // An expired or replaced generation must never publish a sender.
    pooled.remote_addr = Some(addr);
    Ok(candidate.attach(&mut pooled).then_some(pooled))
}

fn h3_candidate_addrs<'a>(
    endpoints: &Endpoints,
    addrs: &'a [SocketAddr],
) -> Result<Cow<'a, [SocketAddr]>, AioductError> {
    let (ipv4, ipv6) = match endpoints {
        Endpoints::Shared(shared) => (shared.ipv4.is_some(), shared.ipv6.is_some()),
        Endpoints::Exclusive(config) => (
            config.local.is_none_or(|ip| ip.is_ipv4()),
            config.local.is_none_or(|ip| ip.is_ipv6()),
        ),
    };
    // The membership table stores canonical addresses. Keep single-address
    // dials borrowed unless we need to normalize a mapped AAAA record.
    if let [addr] = addrs
        && (if addr.is_ipv4() { ipv4 } else { ipv6 })
        && transport_addr(*addr) == *addr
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

async fn finish_connect(
    connecting: endpoint::Connecting,
) -> Result<endpoint::Connection, AioductError> {
    let driver = connecting.driver.clone();
    match lifecycle::until_quinn_ends(&driver, connecting).await {
        Ok(result) => result.map_err(|error| match driver.outcome() {
            Some(outcome) if !matches!(*outcome, driver::DriverExit::Finished(_)) => {
                AioductError::Other(Box::new(outcome))
            }
            _ => AioductError::Other(Box::new(error)),
        }),
        Err(outcome) => Err(AioductError::Other(Box::new(outcome))),
    }
}

fn ensure_h3_alpn(config: Arc<rustls::ClientConfig>) -> Arc<rustls::ClientConfig> {
    if config.alpn_protocols.iter().any(|p| p == b"h3") {
        return config;
    }
    let mut config = (*config).clone();
    config.alpn_protocols.insert(0, b"h3".to_vec());
    Arc::new(config)
}

#[cfg(test)]
fn quinn_client_config(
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
            transport_config.keep_alive_interval(Some(crate::http3::DEFAULT_KEEP_ALIVE_INTERVAL));
        }
    }

    let tls_config = ensure_h3_alpn(tls_config);
    let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| AioductError::Tls(Box::new(e)))?;

    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_config));
    client_config.transport_config(Arc::new(transport_config));

    Ok(client_config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn make_rustls_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
        let mut config = rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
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
        let endpoints = Endpoints::new(tls, None, false).unwrap();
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
}
