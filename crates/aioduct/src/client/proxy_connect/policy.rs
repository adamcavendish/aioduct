use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};

use crate::error::{AioductError, is_retryable_endpoint_io};
use crate::pool::ProtocolHint;
use crate::proxy::{
    ProxyAuth, ProxyConfig, ProxyEndpoint, ProxyError, ProxyEstablishmentPlan, ProxyHopPlan,
    ProxyProtocol, ProxyScheme,
};
use crate::socks5::Socks5Dns;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProxyTargetAttempt {
    pub(super) first_target_addr: Option<SocketAddr>,
    pub(super) second_target_addr: Option<SocketAddr>,
}

pub(super) struct ProxyTargetTraversal {
    first_target_addrs: Vec<Option<SocketAddr>>,
    second_target_addrs: Vec<Option<SocketAddr>>,
    first_target_index: usize,
    second_target_index: usize,
    last_error: Option<AioductError>,
}

impl ProxyTargetTraversal {
    pub(super) fn new(
        first_target_addrs: Vec<Option<SocketAddr>>,
        second_target_addrs: Vec<Option<SocketAddr>>,
    ) -> Self {
        Self {
            first_target_addrs,
            second_target_addrs,
            first_target_index: 0,
            second_target_index: 0,
            last_error: None,
        }
    }

    pub(super) fn record_failure(
        &mut self,
        disposition: ProxyAttemptDisposition,
    ) -> Result<(), AioductError> {
        match disposition {
            ProxyAttemptDisposition::Fatal(error)
            | ProxyAttemptDisposition::AdaptiveH2cRejected(error) => Err(error),
            ProxyAttemptDisposition::FirstProxyEndpoint { source, .. } => Err(source),
            ProxyAttemptDisposition::LocalTarget { hop, source } => {
                self.last_error = Some(source);
                if hop == 0 {
                    self.second_target_index = self.second_target_addrs.len();
                }
                Ok(())
            }
        }
    }

    pub(super) fn take_last_error(&mut self) -> Option<AioductError> {
        self.last_error.take()
    }

    pub(super) fn into_exhausted_error(self) -> AioductError {
        self.last_error.unwrap_or_else(|| {
            ProxyError::Internal {
                message: "proxy target fallback exhausted",
            }
            .into()
        })
    }
}

impl Iterator for ProxyTargetTraversal {
    type Item = ProxyTargetAttempt;

    fn next(&mut self) -> Option<Self::Item> {
        while self.first_target_index < self.first_target_addrs.len() {
            if self.second_target_index < self.second_target_addrs.len() {
                let attempt = ProxyTargetAttempt {
                    first_target_addr: self.first_target_addrs[self.first_target_index],
                    second_target_addr: self.second_target_addrs[self.second_target_index],
                };
                self.second_target_index += 1;
                return Some(attempt);
            }
            self.first_target_index += 1;
            self.second_target_index = 0;
        }
        None
    }
}

#[derive(Debug)]
pub(super) enum ProxyAttemptDisposition {
    Fatal(AioductError),
    AdaptiveH2cRejected(AioductError),
    FirstProxyEndpoint {
        remote_addr: SocketAddr,
        source: AioductError,
    },
    LocalTarget {
        hop: usize,
        source: AioductError,
    },
}

impl ProxyAttemptDisposition {
    pub(super) fn error(&self) -> &AioductError {
        match self {
            Self::Fatal(error)
            | Self::AdaptiveH2cRejected(error)
            | Self::FirstProxyEndpoint { source: error, .. }
            | Self::LocalTarget { source: error, .. } => error,
        }
    }

    pub(super) fn into_error(self) -> AioductError {
        match self {
            Self::Fatal(error)
            | Self::AdaptiveH2cRejected(error)
            | Self::FirstProxyEndpoint { source: error, .. }
            | Self::LocalTarget { source: error, .. } => error,
        }
    }

    pub(super) fn local_target_error(hop: usize, source: AioductError) -> Self {
        Self::LocalTarget { hop, source }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProxyEndpointFailureOwner {
    FirstProxy(SocketAddr),
    LocalTarget(usize),
}

impl ProxyEndpointFailureOwner {
    fn attempt_disposition(self, source: AioductError) -> ProxyAttemptDisposition {
        match self {
            Self::FirstProxy(remote_addr) => ProxyAttemptDisposition::FirstProxyEndpoint {
                remote_addr,
                source,
            },
            Self::LocalTarget(hop) => ProxyAttemptDisposition::local_target_error(hop, source),
        }
    }
}

impl From<AioductError> for ProxyAttemptDisposition {
    fn from(error: AioductError) -> Self {
        Self::Fatal(error)
    }
}

#[derive(Clone, Copy)]
pub(super) struct ProxyHopTransition<'a> {
    hop: &'a ProxyHopPlan,
    target: &'a ProxyEndpoint,
    hop_index: usize,
    resolved_addr: Option<SocketAddr>,
}

impl<'a> ProxyHopTransition<'a> {
    pub(super) fn transport(self) -> ProxyHopTransport<'a> {
        ProxyHopTransport::for_hop(self.hop)
    }

    pub(super) fn negotiation(self) -> Result<ProxyNegotiation<'a>, ProxyAttemptDisposition> {
        ProxyNegotiation::for_transition(self)
    }

    pub(super) fn local_target_hop(self) -> Option<usize> {
        self.resolved_addr.map(|_| self.hop_index)
    }

    pub(super) fn classify_target_setup_error(
        self,
        error: AioductError,
    ) -> ProxyAttemptDisposition {
        classify_pre_request_target_error(self.local_target_hop(), error)
    }
}

pub(super) struct ProxyConnectionTransitions<'a> {
    first: ProxyHopTransition<'a>,
    second: Option<ProxyHopTransition<'a>>,
}

impl<'a> ProxyConnectionTransitions<'a> {
    pub(super) fn new(
        plan: &'a ProxyEstablishmentPlan,
        first_target_addr: Option<SocketAddr>,
        second_target_addr: Option<SocketAddr>,
    ) -> Self {
        let first_target = plan
            .second()
            .map(ProxyHopPlan::endpoint)
            .unwrap_or_else(|| plan.origin());
        let first = ProxyHopTransition {
            hop: plan.first(),
            target: first_target,
            hop_index: 0,
            resolved_addr: first_target_addr,
        };
        let second = plan.second().map(|hop| ProxyHopTransition {
            hop,
            target: plan.origin(),
            hop_index: 1,
            resolved_addr: second_target_addr,
        });
        Self { first, second }
    }

    pub(super) fn first(&self) -> ProxyHopTransition<'a> {
        self.first
    }

    pub(super) fn second(&self) -> Option<ProxyHopTransition<'a>> {
        self.second
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProxyHopTransport<'a> {
    Plain,
    Tls { server_name: &'a str },
}

impl<'a> ProxyHopTransport<'a> {
    pub(super) fn for_hop(hop: &'a ProxyHopPlan) -> Self {
        if hop.scheme() == &ProxyScheme::Https {
            Self::Tls {
                server_name: hop.endpoint().host(),
            }
        } else {
            Self::Plain
        }
    }
}

pub(in crate::client) enum ProxyNegotiation<'a> {
    HttpConnect {
        proxy: &'a ProxyConfig,
        connect_target: Cow<'a, str>,
    },
    Socks4Local {
        address: SocketAddrV4,
        auth: Option<&'a ProxyAuth>,
        fallback_hop: usize,
    },
    Socks4aRemote {
        host: &'a str,
        port: u16,
        auth: Option<&'a ProxyAuth>,
    },
    Socks5 {
        host: &'a str,
        port: u16,
        auth: Option<&'a ProxyAuth>,
        dns: Socks5Dns,
        resolved_addr: Option<IpAddr>,
        fallback_hop: Option<usize>,
    },
}

impl<'a> ProxyNegotiation<'a> {
    fn for_transition(transition: ProxyHopTransition<'a>) -> Result<Self, ProxyAttemptDisposition> {
        let ProxyHopTransition {
            hop,
            target,
            hop_index,
            resolved_addr,
        } = transition;

        match hop.scheme() {
            ProxyScheme::Http | ProxyScheme::Https => Ok(Self::HttpConnect {
                proxy: hop.proxy(),
                connect_target: resolved_addr.map_or_else(
                    || Cow::Borrowed(target.connect_target()),
                    |addr| Cow::Owned(addr.to_string()),
                ),
            }),
            ProxyScheme::Socks4 => match resolved_addr {
                Some(SocketAddr::V4(address)) => Ok(Self::Socks4Local {
                    address,
                    auth: hop.proxy().auth.as_ref(),
                    fallback_hop: hop_index,
                }),
                Some(SocketAddr::V6(_)) => Err(ProxyAttemptDisposition::Fatal(
                    ProxyError::Socks4Ipv6TargetUnsupported { force_addr: true }.into(),
                )),
                None => Err(ProxyAttemptDisposition::Fatal(
                    ProxyError::NoUsableTargetAddress {
                        protocol: ProxyProtocol::Socks4,
                    }
                    .into(),
                )),
            },
            ProxyScheme::Socks4a => match resolved_addr {
                Some(SocketAddr::V4(address)) => Ok(Self::Socks4Local {
                    address,
                    auth: hop.proxy().auth.as_ref(),
                    fallback_hop: hop_index,
                }),
                Some(SocketAddr::V6(_)) => Err(ProxyAttemptDisposition::Fatal(
                    ProxyError::Socks4Ipv6TargetUnsupported { force_addr: true }.into(),
                )),
                None => Ok(Self::Socks4aRemote {
                    host: target.host(),
                    port: target.port(),
                    auth: hop.proxy().auth.as_ref(),
                }),
            },
            ProxyScheme::Socks5 | ProxyScheme::Socks5h => {
                if hop.scheme() == &ProxyScheme::Socks5 && resolved_addr.is_none() {
                    return Err(ProxyAttemptDisposition::Fatal(
                        ProxyError::NoUsableTargetAddress {
                            protocol: ProxyProtocol::Socks5,
                        }
                        .into(),
                    ));
                }
                let dns = if resolved_addr.is_some() {
                    Socks5Dns::Local
                } else {
                    Socks5Dns::Remote
                };
                Ok(Self::Socks5 {
                    host: target.host(),
                    port: resolved_addr.map_or(target.port(), |addr| addr.port()),
                    auth: hop.proxy().auth.as_ref(),
                    dns,
                    resolved_addr: resolved_addr.map(|addr| addr.ip()),
                    fallback_hop: (dns == Socks5Dns::Local).then_some(hop_index),
                })
            }
        }
    }
}

pub(super) fn classify_negotiation_error(
    target_fallback_hop: Option<usize>,
    endpoint_failure_owner: Option<ProxyEndpointFailureOwner>,
    error: AioductError,
) -> ProxyAttemptDisposition {
    if error
        .proxy()
        .is_some_and(ProxyError::is_target_connect_failure)
    {
        return match target_fallback_hop {
            Some(hop) => ProxyAttemptDisposition::local_target_error(hop, error),
            None => ProxyAttemptDisposition::Fatal(error),
        };
    }
    classify_pre_request_endpoint_error(endpoint_failure_owner, error)
}

fn classify_pre_request_target_error(
    fallback_hop: Option<usize>,
    error: AioductError,
) -> ProxyAttemptDisposition {
    classify_pre_request_endpoint_error(
        fallback_hop.map(ProxyEndpointFailureOwner::LocalTarget),
        error,
    )
}

pub(super) fn classify_first_proxy_endpoint_error(
    remote_addr: SocketAddr,
    error: AioductError,
) -> ProxyAttemptDisposition {
    classify_pre_request_endpoint_error(
        Some(ProxyEndpointFailureOwner::FirstProxy(remote_addr)),
        error,
    )
}

pub(super) fn classify_pre_request_endpoint_error(
    owner: Option<ProxyEndpointFailureOwner>,
    error: AioductError,
) -> ProxyAttemptDisposition {
    if error_chain_has_retryable_endpoint_io(&error)
        && let Some(owner) = owner
    {
        return owner.attempt_disposition(error);
    }
    ProxyAttemptDisposition::Fatal(error)
}

fn error_chain_has_retryable_endpoint_io(error: &AioductError) -> bool {
    if let Some(tls) = error.tls() {
        return tls.is_retryable_endpoint_io();
    }
    if let Some(proxy) = error.proxy() {
        return proxy.is_retryable_endpoint_io();
    }
    if let Some(protocol) = error.http_protocol() {
        return protocol.is_retryable_endpoint_io();
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if let Some(error) = current.downcast_ref::<io::Error>()
            && is_retryable_endpoint_io(error)
        {
            return true;
        }
        source = current.source();
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::client) enum ProxyOriginProtocol<'a> {
    Tls {
        server_name: &'a str,
        protocol_hint: ProtocolHint,
    },
    Http1,
    Http2,
}

impl<'a> ProxyOriginProtocol<'a> {
    pub(super) fn for_plan(plan: &'a ProxyEstablishmentPlan) -> Result<Self, AioductError> {
        if plan.origin_is_https() {
            return Ok(Self::Tls {
                server_name: plan.origin().host(),
                protocol_hint: plan.protocol_hint(),
            });
        }

        match plan.protocol_hint() {
            ProtocolHint::Auto | ProtocolHint::AutoHttp1 | ProtocolHint::Http1 => Ok(Self::Http1),
            ProtocolHint::Http2 | ProtocolHint::H2c => Ok(Self::Http2),
            ProtocolHint::AdaptiveH2c | ProtocolHint::Http3 => {
                Err(AioductError::Unsupported(format!(
                    "protocol {:?} cannot be established through a byte-stream proxy tunnel",
                    plan.protocol_hint()
                )))
            }
        }
    }
}

/// Proxy scheme whose target endpoint requires local DNS resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalTargetDnsScheme {
    Socks4,
    Socks5,
}

/// Pure target-address plan for one proxy hop before any DNS I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProxyTargetResolution {
    /// Target address decision is complete without local DNS (`force_addr` or remote DNS).
    Ready(Option<SocketAddr>),
    /// Resolve the target authority locally, then filter via [`filter_resolved_target_addrs`].
    ResolveLocally(LocalTargetDnsScheme),
}

/// Pure target-resolution pairing for one proxy hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct HopTargetResolutionPlan<'a> {
    pub(super) target: &'a ProxyEndpoint,
    pub(super) resolution: ProxyTargetResolution,
}

/// Pure target-resolution plan for a 1-hop or 2-hop proxy establishment plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProxyCandidateResolutionPlan<'a> {
    pub(super) first: HopTargetResolutionPlan<'a>,
    pub(super) second: Option<HopTargetResolutionPlan<'a>>,
}

/// Decide whether a proxy hop target requires local DNS resolution or is already
/// determined by `force_addr` or remote-DNS proxy semantics.
fn plan_target_resolution(
    scheme: &ProxyScheme,
    force_addr: Option<SocketAddr>,
) -> Result<ProxyTargetResolution, AioductError> {
    if let Some(addr) = force_addr {
        if matches!(scheme, ProxyScheme::Socks4 | ProxyScheme::Socks4a) && !addr.is_ipv4() {
            return Err(ProxyError::Socks4Ipv6TargetUnsupported { force_addr: true }.into());
        }
        return Ok(ProxyTargetResolution::Ready(Some(addr)));
    }

    match scheme {
        ProxyScheme::Socks4 => Ok(ProxyTargetResolution::ResolveLocally(
            LocalTargetDnsScheme::Socks4,
        )),
        ProxyScheme::Socks5 => Ok(ProxyTargetResolution::ResolveLocally(
            LocalTargetDnsScheme::Socks5,
        )),
        ProxyScheme::Http | ProxyScheme::Https | ProxyScheme::Socks4a | ProxyScheme::Socks5h => {
            Ok(ProxyTargetResolution::Ready(None))
        }
    }
}

/// Validate `force_addr` and plan target resolution for all hops in `plan`.
///
/// In a 2-hop chain, `force_addr` applies exclusively to the final (origin)
/// hop and never overrides the intermediate proxy endpoint dialed by hop 0.
pub(super) fn plan_candidate_resolution(
    plan: &ProxyEstablishmentPlan,
    force_addr: Option<SocketAddr>,
) -> Result<ProxyCandidateResolutionPlan<'_>, AioductError> {
    plan.validate_force_addr(force_addr)?;
    let (first_target, first_target_force_addr) = match plan.second() {
        Some(hop) => (hop.endpoint(), None),
        None => (plan.origin(), force_addr),
    };
    let first = HopTargetResolutionPlan {
        target: first_target,
        resolution: plan_target_resolution(plan.first().scheme(), first_target_force_addr)?,
    };
    let second = match plan.second() {
        Some(second) => Some(HopTargetResolutionPlan {
            target: plan.origin(),
            resolution: plan_target_resolution(second.scheme(), force_addr)?,
        }),
        None => None,
    };
    Ok(ProxyCandidateResolutionPlan { first, second })
}

/// Filter locally resolved addresses for a SOCKS4/SOCKS5 proxy hop target.
pub(super) fn filter_resolved_target_addrs(
    scheme: LocalTargetDnsScheme,
    addrs: &[SocketAddr],
) -> Result<Vec<Option<SocketAddr>>, AioductError> {
    let candidates = addrs
        .iter()
        .copied()
        .filter_map(|addr| match scheme {
            LocalTargetDnsScheme::Socks4 => addr.is_ipv4().then_some(Some(addr)),
            LocalTargetDnsScheme::Socks5 => Some(Some(addr)),
        })
        .collect::<Vec<_>>();

    if candidates.is_empty() {
        let protocol = match scheme {
            LocalTargetDnsScheme::Socks4 => ProxyProtocol::Socks4,
            LocalTargetDnsScheme::Socks5 => ProxyProtocol::Socks5,
        };
        return Err(ProxyError::NoUsableTargetAddress { protocol }.into());
    }

    Ok(candidates)
}

#[cfg(test)]
mod tests {
    use crate::proxy::{ProxyChain, ProxyDispatchRoute};

    use super::*;

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    fn plan(
        origin: &str,
        proxies: Vec<ProxyConfig>,
        protocol_hint: ProtocolHint,
    ) -> ProxyEstablishmentPlan {
        let origin = origin.parse().unwrap();
        let chain = ProxyChain::new(proxies);
        ProxyDispatchRoute::resolve(&origin, Some(&chain), None, protocol_hint, None)
            .unwrap()
            .establishment_plan()
            .unwrap()
            .unwrap()
    }

    #[test]
    fn target_traversal_applies_hop_scoped_fallback() {
        let first_target_addrs = vec![Some(addr("192.0.2.1:8080")), Some(addr("192.0.2.2:8080"))];
        let second_target_addrs = vec![
            Some(addr("198.51.100.1:443")),
            Some(addr("198.51.100.2:443")),
        ];
        let mut traversal = ProxyTargetTraversal::new(first_target_addrs, second_target_addrs);

        assert_eq!(
            traversal.next(),
            Some(ProxyTargetAttempt {
                first_target_addr: Some(addr("192.0.2.1:8080")),
                second_target_addr: Some(addr("198.51.100.1:443")),
            })
        );
        traversal
            .record_failure(ProxyAttemptDisposition::local_target_error(
                1,
                AioductError::Io(io::Error::other("second hop failed")),
            ))
            .unwrap();
        assert_eq!(
            traversal.next(),
            Some(ProxyTargetAttempt {
                first_target_addr: Some(addr("192.0.2.1:8080")),
                second_target_addr: Some(addr("198.51.100.2:443")),
            })
        );

        traversal
            .record_failure(ProxyAttemptDisposition::local_target_error(
                0,
                AioductError::Io(io::Error::other("first hop failed")),
            ))
            .unwrap();
        assert_eq!(
            traversal.next(),
            Some(ProxyTargetAttempt {
                first_target_addr: Some(addr("192.0.2.2:8080")),
                second_target_addr: Some(addr("198.51.100.1:443")),
            })
        );
    }

    #[test]
    fn target_traversal_preserves_fatal_and_last_fallback_errors() {
        let first_target_addrs = vec![None];
        let second_target_addrs = vec![None];
        let mut traversal =
            ProxyTargetTraversal::new(first_target_addrs.clone(), second_target_addrs.clone());
        assert!(traversal.next().is_some());
        traversal
            .record_failure(ProxyAttemptDisposition::local_target_error(
                1,
                AioductError::Io(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "target refused",
                )),
            ))
            .unwrap();
        assert!(traversal.next().is_none());
        let error = traversal.into_exhausted_error();
        assert!(
            matches!(error, AioductError::Io(error) if error.kind() == io::ErrorKind::ConnectionRefused)
        );

        let mut traversal = ProxyTargetTraversal::new(first_target_addrs, second_target_addrs);
        let error = traversal
            .record_failure(ProxyAttemptDisposition::Fatal(AioductError::Unsupported(
                "fatal".to_owned(),
            )))
            .unwrap_err();
        assert!(matches!(error, AioductError::Unsupported(message) if message == "fatal"));
    }

    #[test]
    fn connection_transitions_plan_each_hop_without_runtime_io() {
        let plan = plan(
            "https://origin.test/path",
            vec![
                ProxyConfig::http("http://first.test:8080").unwrap(),
                ProxyConfig::socks5h("socks5h://second.test:1080").unwrap(),
            ],
            ProtocolHint::Http2,
        );
        let forced_origin = addr("203.0.113.8:8443");
        let transitions = ProxyConnectionTransitions::new(&plan, None, Some(forced_origin));

        match transitions.first().negotiation().unwrap() {
            ProxyNegotiation::HttpConnect { connect_target, .. } => {
                assert_eq!(connect_target, "second.test:1080");
            }
            _ => panic!("expected first-hop HTTP CONNECT"),
        }
        let second = transitions.second().unwrap();
        assert_eq!(second.transport(), ProxyHopTransport::Plain);
        match second.negotiation().unwrap() {
            ProxyNegotiation::Socks5 {
                host,
                port,
                dns,
                resolved_addr,
                fallback_hop,
                ..
            } => {
                assert_eq!(host, "origin.test");
                assert_eq!(port, forced_origin.port());
                assert_eq!(dns, Socks5Dns::Local);
                assert_eq!(resolved_addr, Some(forced_origin.ip()));
                assert_eq!(fallback_hop, Some(1));
            }
            _ => panic!("expected second-hop SOCKS5 negotiation"),
        }
        assert_eq!(
            ProxyOriginProtocol::for_plan(&plan).unwrap(),
            ProxyOriginProtocol::Tls {
                server_name: "origin.test",
                protocol_hint: ProtocolHint::Http2,
            }
        );
    }

    #[test]
    fn negotiation_policy_keeps_remote_dns_failures_fatal() {
        let local = classify_negotiation_error(
            Some(0),
            None,
            ProxyError::Socks4Rejected {
                code: crate::proxy::Socks4ReplyCode::RequestRejectedOrFailed,
            }
            .into(),
        );
        assert!(matches!(
            local,
            ProxyAttemptDisposition::LocalTarget { hop: 0, .. }
        ));

        let remote = classify_negotiation_error(
            None,
            None,
            ProxyError::Socks5Rejected {
                code: crate::proxy::Socks5ReplyCode::HostUnreachable,
            }
            .into(),
        );
        assert!(matches!(
            remote,
            ProxyAttemptDisposition::Fatal(AioductError::Proxy(ProxyError::Socks5Rejected {
                code: crate::proxy::Socks5ReplyCode::HostUnreachable
            }))
        ));
    }

    #[test]
    fn pre_request_fallback_preserves_auth_policy_certificate_and_protocol_failures() {
        let endpoint_io = classify_pre_request_target_error(
            Some(0),
            AioductError::Tls(crate::tls::TlsError::UnexpectedEof),
        );
        assert!(matches!(
            endpoint_io,
            ProxyAttemptDisposition::LocalTarget {
                hop: 0,
                source: AioductError::Tls(crate::tls::TlsError::UnexpectedEof),
            }
        ));

        let certificate = classify_pre_request_target_error(
            Some(0),
            AioductError::Tls(crate::tls::TlsError::Certificate {
                message: "invalid peer certificate".to_owned(),
            }),
        );
        assert!(matches!(
            certificate,
            ProxyAttemptDisposition::Fatal(AioductError::Tls(
                crate::tls::TlsError::Certificate { .. }
            ))
        ));

        let policy = classify_pre_request_target_error(
            Some(0),
            ProxyError::ConnectRejected {
                status: http::StatusCode::FORBIDDEN,
                proxy_authenticate: Vec::new(),
            }
            .into(),
        );
        assert!(matches!(
            policy,
            ProxyAttemptDisposition::Fatal(AioductError::Proxy(ProxyError::ConnectRejected {
                status,
                ..
            })) if status == http::StatusCode::FORBIDDEN
        ));

        let authentication = classify_negotiation_error(
            None,
            Some(ProxyEndpointFailureOwner::LocalTarget(0)),
            ProxyError::Socks5Auth(crate::proxy::Socks5AuthFailure::CredentialsRejected {
                status: 0x01,
            })
            .into(),
        );
        assert!(matches!(
            authentication,
            ProxyAttemptDisposition::Fatal(AioductError::Proxy(ProxyError::Socks5Auth(_)))
        ));

        let protocol = classify_negotiation_error(
            None,
            Some(ProxyEndpointFailureOwner::LocalTarget(0)),
            ProxyError::SocksProtocol(
                crate::proxy::SocksProtocolKind::UnexpectedSocks5MethodVersion { version: 0x04 },
            )
            .into(),
        );
        assert!(matches!(
            protocol,
            ProxyAttemptDisposition::Fatal(AioductError::Proxy(ProxyError::SocksProtocol(_)))
        ));

        let proxy_policy = classify_negotiation_error(
            None,
            Some(ProxyEndpointFailureOwner::LocalTarget(0)),
            ProxyError::Socks5Rejected {
                code: crate::proxy::Socks5ReplyCode::ConnectionNotAllowed,
            }
            .into(),
        );
        assert!(matches!(
            proxy_policy,
            ProxyAttemptDisposition::Fatal(AioductError::Proxy(ProxyError::Socks5Rejected {
                code: crate::proxy::Socks5ReplyCode::ConnectionNotAllowed
            }))
        ));

        let negotiation_io = classify_negotiation_error(
            None,
            Some(ProxyEndpointFailureOwner::LocalTarget(0)),
            ProxyError::Io {
                protocol: ProxyProtocol::Socks5,
                kind: io::ErrorKind::ConnectionReset,
                os_code: None,
                message: "proxy endpoint reset".to_owned(),
            }
            .into(),
        );
        assert!(matches!(
            negotiation_io,
            ProxyAttemptDisposition::LocalTarget { hop: 0, .. }
        ));

        let first_proxy_io = classify_negotiation_error(
            None,
            Some(ProxyEndpointFailureOwner::FirstProxy(addr(
                "192.0.2.10:1080",
            ))),
            ProxyError::Io {
                protocol: ProxyProtocol::Socks5,
                kind: io::ErrorKind::UnexpectedEof,
                os_code: None,
                message: "first proxy endpoint closed".to_owned(),
            }
            .into(),
        );
        assert!(matches!(
            first_proxy_io,
            ProxyAttemptDisposition::FirstProxyEndpoint { remote_addr, .. }
                if remote_addr == addr("192.0.2.10:1080")
        ));
    }

    #[test]
    fn proxy_attempt_disposition_into_error_unwraps_all_variants() {
        assert!(matches!(
            ProxyAttemptDisposition::Fatal(AioductError::ConnectTimeout).into_error(),
            AioductError::ConnectTimeout
        ));
        assert!(matches!(
            ProxyAttemptDisposition::AdaptiveH2cRejected(AioductError::Timeout).into_error(),
            AioductError::Timeout
        ));
        assert!(matches!(
            ProxyAttemptDisposition::FirstProxyEndpoint {
                remote_addr: addr("192.0.2.1:8080"),
                source: ProxyError::Internal {
                    message: "proxy failed"
                }
                .into(),
            }
            .into_error(),
            AioductError::Proxy(ProxyError::Internal {
                message: "proxy failed"
            })
        ));
        assert!(matches!(
            ProxyAttemptDisposition::local_target_error(
                0,
                AioductError::Io(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "target refused",
                )),
            )
            .into_error(),
            AioductError::Io(err) if err.kind() == io::ErrorKind::ConnectionRefused
        ));
    }

    #[test]
    fn plan_and_filter_target_resolution_cover_all_proxy_schemes_and_force_addr() {
        let v4_a = addr("192.0.2.10:443");
        let v4_b = addr("192.0.2.11:443");
        let v6_a = addr("[2001:db8::1]:443");
        let v6_b = addr("[2001:db8::2]:443");

        // force_addr short-circuits DNS for every scheme except IPv6 on SOCKS4/SOCKS4a.
        for scheme in [
            ProxyScheme::Http,
            ProxyScheme::Https,
            ProxyScheme::Socks4,
            ProxyScheme::Socks4a,
            ProxyScheme::Socks5,
            ProxyScheme::Socks5h,
        ] {
            assert_eq!(
                plan_target_resolution(&scheme, Some(v4_a)).unwrap(),
                ProxyTargetResolution::Ready(Some(v4_a))
            );
        }
        for scheme in [ProxyScheme::Socks4, ProxyScheme::Socks4a] {
            let err = plan_target_resolution(&scheme, Some(v6_a)).unwrap_err();
            assert_eq!(
                err.proxy(),
                Some(&ProxyError::Socks4Ipv6TargetUnsupported { force_addr: true })
            );
        }
        for scheme in [
            ProxyScheme::Http,
            ProxyScheme::Https,
            ProxyScheme::Socks5,
            ProxyScheme::Socks5h,
        ] {
            assert_eq!(
                plan_target_resolution(&scheme, Some(v6_a)).unwrap(),
                ProxyTargetResolution::Ready(Some(v6_a))
            );
        }

        // Without force_addr, only SOCKS4 and SOCKS5 require local DNS resolution.
        for scheme in [
            ProxyScheme::Http,
            ProxyScheme::Https,
            ProxyScheme::Socks4a,
            ProxyScheme::Socks5h,
        ] {
            assert_eq!(
                plan_target_resolution(&scheme, None).unwrap(),
                ProxyTargetResolution::Ready(None)
            );
        }
        assert_eq!(
            plan_target_resolution(&ProxyScheme::Socks4, None).unwrap(),
            ProxyTargetResolution::ResolveLocally(LocalTargetDnsScheme::Socks4)
        );
        assert_eq!(
            plan_target_resolution(&ProxyScheme::Socks5, None).unwrap(),
            ProxyTargetResolution::ResolveLocally(LocalTargetDnsScheme::Socks5)
        );

        // Address filtering: SOCKS4 keeps IPv4 in order; SOCKS5 keeps all families;
        // empty candidate lists fail with NoUsableTargetAddress.
        assert_eq!(
            filter_resolved_target_addrs(LocalTargetDnsScheme::Socks4, &[v6_a, v4_a, v6_b, v4_b],)
                .unwrap(),
            vec![Some(v4_a), Some(v4_b)]
        );
        for empty_or_v6_only in [&[][..], &[v6_a][..]] {
            let err = filter_resolved_target_addrs(LocalTargetDnsScheme::Socks4, empty_or_v6_only)
                .unwrap_err();
            assert_eq!(
                err.proxy(),
                Some(&ProxyError::NoUsableTargetAddress {
                    protocol: ProxyProtocol::Socks4,
                })
            );
        }

        assert_eq!(
            filter_resolved_target_addrs(LocalTargetDnsScheme::Socks5, &[v6_a, v4_a]).unwrap(),
            vec![Some(v6_a), Some(v4_a)]
        );
        let err = filter_resolved_target_addrs(LocalTargetDnsScheme::Socks5, &[]).unwrap_err();
        assert_eq!(
            err.proxy(),
            Some(&ProxyError::NoUsableTargetAddress {
                protocol: ProxyProtocol::Socks5,
            })
        );
    }

    #[test]
    fn plan_candidate_resolution_scopes_force_addr_to_final_hop() {
        let v4 = addr("192.0.2.10:443");
        let v6 = addr("[2001:db8::1]:443");

        // 1-hop plan applies force_addr to hop 0 (targeting origin) and has no second hop.
        let single_hop = plan(
            "https://origin.example/",
            vec![ProxyConfig::socks5("socks5://proxy1.example:1080").unwrap()],
            ProtocolHint::Http1,
        );
        let single = plan_candidate_resolution(&single_hop, Some(v6)).unwrap();
        assert_eq!(
            single.first,
            HopTargetResolutionPlan {
                target: single_hop.origin(),
                resolution: ProxyTargetResolution::Ready(Some(v6)),
            }
        );
        assert_eq!(single.second, None);

        // 2-hop SOCKS4 -> SOCKS5 with IPv6 force_addr succeeds because force_addr
        // applies only to hop 1 (SOCKS5 -> origin), while hop 0 resolves hop 1 locally.
        let two_hop_s4_s5 = plan(
            "https://origin.example/",
            vec![
                ProxyConfig::socks4("socks4://proxy1.example:1080").unwrap(),
                ProxyConfig::socks5("socks5://proxy2.example:1081").unwrap(),
            ],
            ProtocolHint::Http1,
        );
        let chained = plan_candidate_resolution(&two_hop_s4_s5, Some(v6)).unwrap();
        assert_eq!(
            chained.first,
            HopTargetResolutionPlan {
                target: two_hop_s4_s5.second().unwrap().endpoint(),
                resolution: ProxyTargetResolution::ResolveLocally(LocalTargetDnsScheme::Socks4),
            }
        );
        assert_eq!(
            chained.second,
            Some(HopTargetResolutionPlan {
                target: two_hop_s4_s5.origin(),
                resolution: ProxyTargetResolution::Ready(Some(v6)),
            })
        );

        // 2-hop SOCKS5 -> SOCKS4 rejects IPv6 force_addr because hop 1 is SOCKS4,
        // while accepting IPv4 force_addr scoped exclusively to hop 1.
        let two_hop_s5_s4 = plan(
            "https://origin.example/",
            vec![
                ProxyConfig::socks5("socks5://proxy1.example:1080").unwrap(),
                ProxyConfig::socks4("socks4://proxy2.example:1081").unwrap(),
            ],
            ProtocolHint::Http1,
        );
        assert!(matches!(
            plan_candidate_resolution(&two_hop_s5_s4, Some(v6)),
            Err(AioductError::Proxy(
                ProxyError::Socks4Ipv6TargetUnsupported { force_addr: true }
            ))
        ));
        let chained_v4 = plan_candidate_resolution(&two_hop_s5_s4, Some(v4)).unwrap();
        assert_eq!(
            chained_v4.first,
            HopTargetResolutionPlan {
                target: two_hop_s5_s4.second().unwrap().endpoint(),
                resolution: ProxyTargetResolution::ResolveLocally(LocalTargetDnsScheme::Socks5),
            }
        );
        assert_eq!(
            chained_v4.second,
            Some(HopTargetResolutionPlan {
                target: two_hop_s5_s4.origin(),
                resolution: ProxyTargetResolution::Ready(Some(v4)),
            })
        );

        // force_addr = None: validate_force_addr rejects IPv6 literal origins on SOCKS4,
        // whereas an IPv4 force_addr overrides the literal origin and succeeds.
        let ipv6_origin_s4 = plan(
            "https://[2001:db8::1]/",
            vec![ProxyConfig::socks4("socks4://proxy1.example:1080").unwrap()],
            ProtocolHint::Http1,
        );
        assert!(matches!(
            plan_candidate_resolution(&ipv6_origin_s4, None),
            Err(AioductError::Proxy(
                ProxyError::Socks4Ipv6TargetUnsupported { force_addr: false }
            ))
        ));
        let ipv6_origin_overridden = plan_candidate_resolution(&ipv6_origin_s4, Some(v4)).unwrap();
        assert_eq!(
            ipv6_origin_overridden.first,
            HopTargetResolutionPlan {
                target: ipv6_origin_s4.origin(),
                resolution: ProxyTargetResolution::Ready(Some(v4)),
            }
        );

        // force_addr = None on 1-hop remote-DNS and 2-hop mixed remote/local-DNS chains.
        let single_http = plan(
            "https://origin.example/",
            vec![ProxyConfig::http("http://proxy1.example:8080").unwrap()],
            ProtocolHint::Http1,
        );
        let single_none = plan_candidate_resolution(&single_http, None).unwrap();
        assert_eq!(
            single_none.first,
            HopTargetResolutionPlan {
                target: single_http.origin(),
                resolution: ProxyTargetResolution::Ready(None),
            }
        );
        assert_eq!(single_none.second, None);

        let two_hop_http_s4 = plan(
            "https://origin.example/",
            vec![
                ProxyConfig::http("http://proxy1.example:8080").unwrap(),
                ProxyConfig::socks4("socks4://proxy2.example:1080").unwrap(),
            ],
            ProtocolHint::Http1,
        );
        let chained_none = plan_candidate_resolution(&two_hop_http_s4, None).unwrap();
        assert_eq!(
            chained_none.first,
            HopTargetResolutionPlan {
                target: two_hop_http_s4.second().unwrap().endpoint(),
                resolution: ProxyTargetResolution::Ready(None),
            }
        );
        assert_eq!(
            chained_none.second,
            Some(HopTargetResolutionPlan {
                target: two_hop_http_s4.origin(),
                resolution: ProxyTargetResolution::ResolveLocally(LocalTargetDnsScheme::Socks4),
            })
        );
    }
}
