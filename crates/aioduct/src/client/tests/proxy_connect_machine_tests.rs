use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use http::HeaderMap;
use http::uri::{Authority, Scheme};

use super::super::HttpEngineCore;
use super::super::h2_peer_settings::H2PeerSettingsRequirement;
use super::super::proxy_connect::{
    ProxyConnectAction, ProxyConnectCandidates, ProxyConnectComplete, ProxyConnectEvent,
    ProxyConnectMachine, ProxyConnectMode, ProxyDialTarget, ProxyNegotiation, ProxyOriginProtocol,
    TlsBackendAvailability,
};
use crate::address_family::AddressFamily;
use crate::body::BoxBodySend;
use crate::decompress::AcceptEncoding;
use crate::error::AioductError;
use crate::h2c_probe::{H2cProbeAction, H2cProbeCache, H2cProbeKey};
use crate::pool::{ConnectionPool, ProtocolHint, ProxyRoute};
use crate::proxy::{
    ProxyChain, ProxyConfig, ProxyDispatchRoute, ProxyError, ProxyEstablishmentPlan, ProxyProtocol,
    Socks4ReplyCode, Socks5ReplyCode, SocksProtocolKind,
};
use crate::redirect::RedirectPolicy;
use crate::socks5::Socks5Dns;

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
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

fn make_plan(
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

fn action_name(action: &ProxyConnectAction<'_>) -> &'static str {
    match action {
        ProxyConnectAction::ResolveCandidates { .. } => "ResolveCandidates",
        ProxyConnectAction::DialFirstProxy(_) => "DialFirstProxy",
        ProxyConnectAction::CommitH1 => "CommitH1",
        ProxyConnectAction::WrapProxyTls { .. } => "WrapProxyTls",
        ProxyConnectAction::NegotiateProxy(_) => "NegotiateProxy",
        ProxyConnectAction::EstablishOrigin { .. } => "EstablishOrigin",
        ProxyConnectAction::AbortAttempt { .. } => "AbortAttempt",
        ProxyConnectAction::Finish(Ok(_)) => "Finish(Ok)",
        ProxyConnectAction::Finish(Err(_)) => "Finish(Err)",
    }
}

#[test]
fn proxy_connect_machine_is_send_for_send_engine_core() {
    fn assert_send<T: Send>() {}
    assert_send::<ProxyConnectMachine<'_, BoxBodySend>>();
}

#[test]
fn proxy_connect_machine_tls_preflight_rejects_missing_feature_and_connector() {
    let core = empty_core();
    let https_plan = make_plan(
        "https://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::Auto,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &https_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Unavailable,
    );
    match machine.step(ProxyConnectEvent::Start) {
        ProxyConnectAction::Finish(Err(AioductError::Tls(
            crate::tls::TlsError::BackendUnavailable,
        ))) => {}
        other => panic!(
            "expected Finish(Err(Tls(BackendUnavailable))), got {}",
            action_name(&other)
        ),
    }

    let plain_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::Http1,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &plain_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Unavailable,
    );
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));

    #[cfg(feature = "rustls")]
    {
        let mut machine = ProxyConnectMachine::new(
            &core,
            ProxyConnectMode::Standard {
                plan: &https_plan,
                h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
            },
            TlsBackendAvailability::Available,
        );
        match machine.step(ProxyConnectEvent::Start) {
            ProxyConnectAction::Finish(Err(AioductError::Tls(
                crate::tls::TlsError::ConnectorNotConfigured,
            ))) => {}
            other => panic!(
                "expected Finish(Err(Tls(ConnectorNotConfigured))), got {}",
                action_name(&other)
            ),
        }
    }

    // AdaptiveH2c over an HTTPS proxy hop checks missing feature, missing connector, and preflight.
    let https_h2_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::https("https://proxy.test:8443").unwrap()],
        ProtocolHint::H2c,
    );
    let https_h1_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::https("https://proxy.test:8443").unwrap()],
        ProtocolHint::Http1,
    );
    let probe_key = H2cProbeKey::new(
        Scheme::HTTP,
        Authority::from_static("origin.test"),
        ProxyRoute::Direct,
        None,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &https_h2_plan,
            h1_plan: &https_h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Unavailable,
    );
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::Finish(Err(AioductError::Tls(
            crate::tls::TlsError::BackendUnavailable
        )))
    ));

    #[cfg(feature = "rustls")]
    {
        let mut machine = ProxyConnectMachine::new(
            &core,
            ProxyConnectMode::AdaptiveH2c {
                h2_plan: &https_h2_plan,
                h1_plan: &https_h1_plan,
                probe_key: &probe_key,
            },
            TlsBackendAvailability::Available,
        );
        assert!(matches!(
            machine.step(ProxyConnectEvent::Start),
            ProxyConnectAction::Finish(Err(AioductError::Tls(
                crate::tls::TlsError::ConnectorNotConfigured
            )))
        ));

        crate::tls::install_default_crypto_provider();
        let mut tls_core = empty_core();
        tls_core.tls = Some(Arc::new(
            crate::tls::RustlsConnector::danger_accept_invalid_certs(),
        ));
        let mut machine = ProxyConnectMachine::new(
            &tls_core,
            ProxyConnectMode::AdaptiveH2c {
                h2_plan: &https_h2_plan,
                h1_plan: &https_h1_plan,
                probe_key: &probe_key,
            },
            TlsBackendAvailability::Available,
        );
        assert!(matches!(
            machine.step(ProxyConnectEvent::Start),
            ProxyConnectAction::ResolveCandidates { .. }
        ));
    }
}

#[test]
fn proxy_connect_machine_single_hop_http_connect_happy_path() {
    let core = empty_core();
    let plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::Http1,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );

    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    let proxy_addr = addr("192.0.2.1:8080");
    match machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![proxy_addr],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    ))) {
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(addrs)) => {
            assert_eq!(addrs, &[proxy_addr]);
        }
        other => panic!("expected DialFirstProxy, got {}", action_name(&other)),
    }

    match machine.step(ProxyConnectEvent::Dialed(Ok(proxy_addr))) {
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::HttpConnect {
            connect_target,
            ..
        }) => {
            assert_eq!(connect_target, "origin.test:80");
        }
        other => panic!("expected NegotiateProxy, got {}", action_name(&other)),
    }

    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::EstablishOrigin {
            protocol: ProxyOriginProtocol::Http1,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        }
    ));

    match machine.step(ProxyConnectEvent::OriginEstablished(Ok(()))) {
        ProxyConnectAction::Finish(Ok(ProxyConnectComplete {
            remote_addr,
            probe_token,
        })) => {
            assert_eq!(remote_addr, proxy_addr);
            assert!(probe_token.is_none());
        }
        other => panic!("expected Finish(Ok), got {}", action_name(&other)),
    }
}

#[cfg(feature = "rustls")]
#[test]
fn proxy_connect_machine_two_hop_https_proxies_and_https_origin() {
    crate::tls::install_default_crypto_provider();
    let mut core = empty_core();
    core.tls = Some(Arc::new(
        crate::tls::RustlsConnector::danger_accept_invalid_certs(),
    ));

    let plan = make_plan(
        "https://origin.test/path",
        vec![
            ProxyConfig::https("https://first.test:8443").unwrap(),
            ProxyConfig::https("https://second.test:9443").unwrap(),
        ],
        ProtocolHint::Http2,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );

    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    let first_addr = addr("192.0.2.10:8443");
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![first_addr],
                first_target_addrs: vec![None],
                second_target_addrs: vec![None],
            }
        ))),
        ProxyConnectAction::DialFirstProxy(_)
    ));

    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(first_addr))),
        ProxyConnectAction::WrapProxyTls {
            server_name: "first.test"
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::ProxyTls(Ok(()))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::HttpConnect {
            ref connect_target,
            ..
        }) if connect_target == "second.test:9443"
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::WrapProxyTls {
            server_name: "second.test"
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::ProxyTls(Ok(()))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::HttpConnect {
            ref connect_target,
            ..
        }) if connect_target == "origin.test:443"
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::EstablishOrigin {
            protocol: ProxyOriginProtocol::Tls {
                server_name: "origin.test",
                protocol_hint: ProtocolHint::Http2,
            },
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Ok(()))),
        ProxyConnectAction::Finish(Ok(ProxyConnectComplete { remote_addr, .. }))
            if remote_addr == first_addr
    ));
}

#[test]
fn proxy_connect_machine_first_proxy_endpoint_fallback_retries_remaining_addrs() {
    let core = empty_core();
    let plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::Http1,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );

    let p1 = addr("192.0.2.1:8080");
    let p2 = addr("192.0.2.2:8080");
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![p1, p2],
                first_target_addrs: vec![None],
                second_target_addrs: vec![None],
            }
        ))),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(addrs))
            if addrs == [p1, p2]
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::NegotiateProxy(_)
    ));

    // Retryable endpoint I/O error on p1 -> AbortAttempt, then dial only [p2].
    let reset = ProxyError::Io {
        protocol: ProxyProtocol::Http,
        kind: io::ErrorKind::ConnectionReset,
        os_code: None,
        message: "proxy 1 reset".to_owned(),
    };
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(reset.into()))),
        ProxyConnectAction::AbortAttempt {
            error: AioductError::Proxy(ProxyError::Io {
                kind: io::ErrorKind::ConnectionReset,
                ..
            })
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(addrs)) if addrs == [p2]
    ));

    // Non-retryable proxy policy error on p2 finishes immediately.
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p2))),
        ProxyConnectAction::NegotiateProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(
            ProxyError::ConnectRejected {
                status: http::StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                proxy_authenticate: Vec::new(),
            }
            .into()
        ))),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(ProxyError::ConnectRejected {
            status,
            ..
        }))) if status == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
    ));
}

#[test]
fn proxy_connect_machine_local_target_traversal_honors_hop_scoped_fallback() {
    let core = empty_core();
    let plan = make_plan(
        "http://origin.test/path",
        vec![
            ProxyConfig::socks5("socks5://first.test:1080").unwrap(),
            ProxyConfig::socks5("socks5://second.test:1080").unwrap(),
        ],
        ProtocolHint::Http1,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );

    let proxy = addr("192.0.2.1:1080");
    let t1a = addr("198.51.100.1:1080");
    let t1b = addr("198.51.100.2:1080");
    let t2a = addr("203.0.113.1:80");
    let t2b = addr("203.0.113.2:80");

    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![proxy],
                first_target_addrs: vec![Some(t1a), Some(t1b)],
                second_target_addrs: vec![Some(t2a), Some(t2b)],
            }
        ))),
        ProxyConnectAction::DialFirstProxy(_)
    ));

    // Attempt 1: (t1a, t2a) — hop 0 succeeds, hop 1 fails with target connect failure.
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(proxy))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 {
            dns: Socks5Dns::Local,
            resolved_addr,
            ..
        }) if resolved_addr == Some(t1a.ip())
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 {
            dns: Socks5Dns::Local,
            resolved_addr,
            ..
        }) if resolved_addr == Some(t2a.ip())
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::ConnectionRefused,
            }
            .into()
        ))),
        ProxyConnectAction::AbortAttempt {
            error: AioductError::Proxy(ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::ConnectionRefused,
            })
        }
    ));

    // Attempt 2: (t1a, t2b) — now hop 0 itself fails, skipping any remaining t2s for t1a.
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(proxy))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 { resolved_addr, .. })
            if resolved_addr == Some(t1a.ip())
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::HostUnreachable,
            }
            .into()
        ))),
        ProxyConnectAction::AbortAttempt { .. }
    ));

    // Attempt 3: (t1b, t2a) succeeds.
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(proxy))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 { resolved_addr, .. })
            if resolved_addr == Some(t1b.ip())
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 { resolved_addr, .. })
            if resolved_addr == Some(t2a.ip())
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::EstablishOrigin {
            protocol: ProxyOriginProtocol::Http1,
            ..
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Ok(()))),
        ProxyConnectAction::Finish(Ok(ProxyConnectComplete { remote_addr, .. }))
            if remote_addr == proxy
    ));
}

#[test]
fn proxy_connect_machine_adaptive_h2c_confirm_rejection_fallback_and_cached_use_h1() {
    let core = empty_core();
    let h2_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::H2c,
    );
    let h1_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::Http1,
    );
    let probe_key = H2cProbeKey::new(
        Scheme::HTTP,
        Authority::from_static("origin.test"),
        ProxyRoute::Direct,
        None,
    );
    let p1 = addr("192.0.2.1:8080");
    let p2 = addr("192.0.2.2:8080");

    // 1. Successful H2c probe confirms SupportsH2c in H2cProbeCache.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![p1],
                first_target_addrs: vec![None],
                second_target_addrs: vec![None],
            }
        ))),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(_))
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::NegotiateProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::EstablishOrigin {
            protocol: ProxyOriginProtocol::Http2,
            h2_peer_settings: H2PeerSettingsRequirement::Required,
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Ok(()))),
        ProxyConnectAction::Finish(Ok(ProxyConnectComplete {
            remote_addr,
            probe_token: None,
        })) if remote_addr == p1
    ));
    assert_eq!(
        core.h2c_probe_cache
            .lookup_endpoint(&probe_key.proxy_endpoint(p1, None, None)),
        Some(true)
    );

    // 2. Rejected H2c on p2 -> AbortAttempt -> H1 redial on [p2] -> returns Some(probe_token).
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![p2],
                first_target_addrs: vec![None],
                second_target_addrs: vec![None],
            }
        ))),
        ProxyConnectAction::DialFirstProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p2))),
        ProxyConnectAction::NegotiateProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::EstablishOrigin {
            protocol: ProxyOriginProtocol::Http2,
            h2_peer_settings: H2PeerSettingsRequirement::Required,
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Err(
            AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
                version: None,
                message: "server closed before HTTP/2 SETTINGS".to_owned(),
            })
        ))),
        ProxyConnectAction::AbortAttempt { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::H1Redial(addr)) if addr == p2
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p2))),
        ProxyConnectAction::NegotiateProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::EstablishOrigin {
            protocol: ProxyOriginProtocol::Http1,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        }
    ));
    let token = match machine.step(ProxyConnectEvent::OriginEstablished(Ok(()))) {
        ProxyConnectAction::Finish(Ok(ProxyConnectComplete {
            remote_addr,
            probe_token: Some(token),
        })) => {
            assert_eq!(remote_addr, p2);
            token
        }
        other => panic!(
            "expected Finish(Ok) with probe_token, got {}",
            action_name(&other)
        ),
    };
    core.h2c_probe_cache.confirm_h1_endpoint(token);
    assert_eq!(
        core.h2c_probe_cache
            .lookup_endpoint(&probe_key.proxy_endpoint(p2, None, None)),
        Some(false)
    );

    // 3. Subsequent attempt on p2 hits H2cProbeAction::UseH1 -> emits CommitH1 then H1 plan.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![p2],
                first_target_addrs: vec![None],
                second_target_addrs: vec![None],
            }
        ))),
        ProxyConnectAction::DialFirstProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p2))),
        ProxyConnectAction::CommitH1
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::CommittedH1),
        ProxyConnectAction::NegotiateProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::EstablishOrigin {
            protocol: ProxyOriginProtocol::Http1,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Ok(()))),
        ProxyConnectAction::Finish(Ok(ProxyConnectComplete {
            remote_addr,
            probe_token: None,
        })) if remote_addr == p2
    ));
}

#[test]
fn proxy_connect_machine_h2c_fallback_dial_failure_retries_next_first_proxy() {
    let core = empty_core();
    let h2_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::H2c,
    );
    let h1_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::Http1,
    );
    let probe_key = H2cProbeKey::new(
        Scheme::HTTP,
        Authority::from_static("origin.test"),
        ProxyRoute::Direct,
        None,
    );
    let p1 = addr("192.0.2.1:8080");
    let p2 = addr("192.0.2.2:8080");

    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![p1, p2],
                first_target_addrs: vec![None],
                second_target_addrs: vec![None],
            }
        ))),
        ProxyConnectAction::DialFirstProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::NegotiateProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::EstablishOrigin { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Err(
            AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
                version: None,
                message: "h2c rejected".to_owned(),
            })
        ))),
        ProxyConnectAction::AbortAttempt { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::H1Redial(addr)) if addr == p1
    ));

    // Fallback redial on p1 fails with retryable ConnectionRefused -> removes p1 and dials [p2]
    // directly without emitting a redundant AbortAttempt.
    let refused = io::Error::new(io::ErrorKind::ConnectionRefused, "p1 went away");
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Err(AioductError::from(refused)))),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(addrs)) if addrs == [p2]
    ));
    let p1_endpoint = probe_key.proxy_endpoint(p1, None, None);
    assert_eq!(core.h2c_probe_cache.lookup_endpoint(&p1_endpoint), None);
    assert!(matches!(
        core.h2c_probe_cache.begin_endpoint_probe(p1_endpoint),
        H2cProbeAction::Probe(_)
    ));
}

#[test]
fn proxy_connect_machine_deadline_expiry_and_inner_timeout_normalization() {
    let core = empty_core();
    let plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::Http1,
    );
    let p1 = addr("192.0.2.1:8080");
    let p2 = addr("192.0.2.2:8080");

    // 1. StepDeadlineExpired preserves overall AioductError::Timeout verbatim and does not retry.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![p1, p2],
                first_target_addrs: vec![None],
                second_target_addrs: vec![None],
            }
        ))),
        ProxyConnectAction::DialFirstProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::NegotiateProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::StepDeadlineExpired(
            AioductError::Timeout
        )),
        ProxyConnectAction::Finish(Err(AioductError::Timeout))
    ));

    // 2. Inner AioductError::Timeout during origin setup normalizes to ConnectTimeout.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![p1],
                first_target_addrs: vec![None],
                second_target_addrs: vec![None],
            }
        ))),
        ProxyConnectAction::DialFirstProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::NegotiateProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::EstablishOrigin { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Err(
            AioductError::Timeout
        ))),
        ProxyConnectAction::Finish(Err(AioductError::ConnectTimeout))
    ));

    // 3. Stepping again after Finish yields an explicit invalid-transition error.
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(ProxyError::Internal { .. })))
    ));
}

#[test]
fn proxy_connect_machine_socks4_and_socks4a_error_and_address_handling() {
    let core = empty_core();
    let p1 = addr("192.0.2.1:1080");
    let p2 = addr("192.0.2.2:1080");
    let t1 = addr("198.51.100.1:80");
    let t2 = addr("198.51.100.2:80");

    // 1. SOCKS4: 0x5B -> LocalTarget fallback, retryable Io -> FirstProxyEndpoint, 0x5C/Protocol -> Fatal.
    let socks4_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::socks4("socks4://proxy.test:1080").unwrap()],
        ProtocolHint::Http1,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &socks4_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    assert!(matches!(
        machine.step(ProxyConnectEvent::Start),
        ProxyConnectAction::ResolveCandidates { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![p1, p2],
                first_target_addrs: vec![Some(t1), Some(t2)],
                second_target_addrs: vec![None],
            }
        ))),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(addrs))
            if addrs == [p1, p2]
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks4Local {
            address,
            fallback_hop: 0,
            ..
        }) if SocketAddr::V4(address) == t1
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(
            ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::RequestRejectedOrFailed,
            }
            .into()
        ))),
        ProxyConnectAction::AbortAttempt {
            error: AioductError::Proxy(ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::RequestRejectedOrFailed,
            })
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(addrs))
            if addrs == [p1, p2]
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks4Local {
            address,
            fallback_hop: 0,
            ..
        }) if SocketAddr::V4(address) == t2
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(ProxyError::Io {
            protocol: ProxyProtocol::Socks4,
            kind: io::ErrorKind::ConnectionReset,
            os_code: None,
            message: "first proxy reset".to_owned(),
        }
        .into()))),
        ProxyConnectAction::AbortAttempt {
            error: AioductError::Proxy(ProxyError::Io {
                kind: io::ErrorKind::ConnectionReset,
                ..
            })
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(addrs)) if addrs == [p2]
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p2))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks4Local {
            address,
            ..
        }) if SocketAddr::V4(address) == t2
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(
            ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::IdentdUnreachable,
            }
            .into()
        ))),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(ProxyError::Socks4Rejected {
            code: Socks4ReplyCode::IdentdUnreachable,
        })))
    ));

    // SOCKS4 protocol error is Fatal even with remaining targets.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &socks4_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1],
            first_target_addrs: vec![Some(t1), Some(t2)],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p1)));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks4ReplyVersion {
                version: 0x04,
            })
            .into()
        ))),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(ProxyError::SocksProtocol(_))))
    ));

    // 2. SOCKS4a: remote DNS emits Socks4aRemote and treats 0x5B as Fatal.
    let socks4a_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::socks4("socks4a://proxy.test:1080").unwrap()],
        ProtocolHint::Http1,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &socks4a_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks4aRemote {
            host: "origin.test",
            port: 80,
            ..
        })
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(
            ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::RequestRejectedOrFailed,
            }
            .into()
        ))),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(ProxyError::Socks4Rejected {
            code: Socks4ReplyCode::RequestRejectedOrFailed,
        })))
    ));

    // 3. SOCKS4a with forced IPv4 uses Socks4Local; forced IPv6 returns Fatal(Unsupported).
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &socks4a_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1],
            first_target_addrs: vec![Some(t1)],
            second_target_addrs: vec![None],
        },
    )));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks4Local {
            address,
            fallback_hop: 0,
            ..
        }) if SocketAddr::V4(address) == t1
    ));

    let v6_target = addr("[2001:db8::1]:80");
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &socks4a_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1],
            first_target_addrs: vec![Some(v6_target)],
            second_target_addrs: vec![None],
        },
    )));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(
            ProxyError::Socks4Ipv6TargetUnsupported { force_addr: true }
        )))
    ));
}

#[cfg(feature = "rustls")]
#[test]
fn proxy_connect_machine_hop_tls_failure_classification() {
    crate::tls::install_default_crypto_provider();
    let mut core = empty_core();
    core.tls = Some(Arc::new(
        crate::tls::RustlsConnector::danger_accept_invalid_certs(),
    ));

    let p1 = addr("192.0.2.1:8443");
    let p2 = addr("192.0.2.2:8443");
    let https_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::https("https://first.test:8443").unwrap()],
        ProtocolHint::Http1,
    );

    // 1. FirstProxyTls: retryable TLS I/O prunes p1 and retries [p2]; cert error is Fatal.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &https_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1, p2],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::WrapProxyTls {
            server_name: "first.test"
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::ProxyTls(Err(AioductError::Tls(
            crate::tls::TlsError::UnexpectedEof
        )))),
        ProxyConnectAction::AbortAttempt {
            error: AioductError::Tls(crate::tls::TlsError::UnexpectedEof)
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(addrs)) if addrs == [p2]
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p2))),
        ProxyConnectAction::WrapProxyTls {
            server_name: "first.test"
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::ProxyTls(Err(AioductError::Tls(
            crate::tls::TlsError::Certificate {
                message: "certificate rejected".to_owned(),
            }
        )))),
        ProxyConnectAction::Finish(Err(AioductError::Tls(
            crate::tls::TlsError::Certificate { .. }
        )))
    ));

    // 2. FirstProxyTls inner Timeout normalizes to ConnectTimeout.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &https_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1, p2],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p1)));
    assert!(matches!(
        machine.step(ProxyConnectEvent::ProxyTls(Err(AioductError::Timeout))),
        ProxyConnectAction::Finish(Err(AioductError::ConnectTimeout))
    ));

    // 3. SecondProxyTls over local-target hop 0 (socks5 -> https): retryable TLS I/O falls back to t1b;
    //    cert error is Fatal.
    let chained_plan = make_plan(
        "http://origin.test/path",
        vec![
            ProxyConfig::socks5("socks5://first.test:1080").unwrap(),
            ProxyConfig::https("https://second.test:9443").unwrap(),
        ],
        ProtocolHint::Http1,
    );
    let socks_proxy = addr("192.0.2.10:1080");
    let t1a = addr("198.51.100.1:9443");
    let t1b = addr("198.51.100.2:9443");
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &chained_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![socks_proxy],
            first_target_addrs: vec![Some(t1a), Some(t1b)],
            second_target_addrs: vec![None],
        },
    )));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(socks_proxy))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 { resolved_addr, .. })
            if resolved_addr == Some(t1a.ip())
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::WrapProxyTls {
            server_name: "second.test"
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::ProxyTls(Err(AioductError::Tls(
            crate::tls::TlsError::Io {
                kind: io::ErrorKind::ConnectionReset,
                os_code: None,
                message: "second hop tls reset".to_owned(),
            }
        )))),
        ProxyConnectAction::AbortAttempt {
            error: AioductError::Tls(crate::tls::TlsError::Io {
                kind: io::ErrorKind::ConnectionReset,
                ..
            })
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(socks_proxy))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 { resolved_addr, .. })
            if resolved_addr == Some(t1b.ip())
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::WrapProxyTls {
            server_name: "second.test"
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::ProxyTls(Err(AioductError::Tls(
            crate::tls::TlsError::Certificate {
                message: "second hop bad cert".to_owned(),
            }
        )))),
        ProxyConnectAction::Finish(Err(AioductError::Tls(
            crate::tls::TlsError::Certificate { .. }
        )))
    ));
}

#[test]
fn proxy_connect_machine_exhaustion_early_exits_and_second_hop_attribution() {
    let core = empty_core();
    let p1 = addr("192.0.2.1:8080");
    let t1a = addr("198.51.100.1:1080");
    let t1b = addr("198.51.100.2:1080");
    let t2a = addr("203.0.113.1:80");

    // 1. CandidatesResolved(Err) and non-fallback Dialed(Err) finish directly.
    let single_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::Http1,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &single_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    assert!(matches!(
        machine.step(ProxyConnectEvent::CandidatesResolved(Err(
            AioductError::EndpointDiscovery {
                kind: crate::EndpointDiscoveryErrorKind::Permanent,
                message: "dns failed".to_owned(),
            }
        ))),
        ProxyConnectAction::Finish(Err(AioductError::EndpointDiscovery { ref message, .. }))
            if message == "dns failed"
    ));

    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &single_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Err(AioductError::ConnectTimeout))),
        ProxyConnectAction::Finish(Err(AioductError::ConnectTimeout))
    ));

    // 2. First-proxy exhaustion returns the last FirstProxyEndpoint error.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &single_plan,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p1)));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(ProxyError::Io {
            protocol: ProxyProtocol::Http,
            kind: io::ErrorKind::BrokenPipe,
            os_code: None,
            message: "last proxy broken pipe".to_owned(),
        }
        .into()))),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(ProxyError::Io {
            kind: io::ErrorKind::BrokenPipe,
            ..
        })))
    ));

    // 3. 2-hop target exhaustion returns the last LocalTarget error.
    let socks_chain = make_plan(
        "http://origin.test/path",
        vec![
            ProxyConfig::socks5("socks5://first.test:1080").unwrap(),
            ProxyConfig::socks5("socks5://second.test:1080").unwrap(),
        ],
        ProtocolHint::Http1,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &socks_chain,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1],
            first_target_addrs: vec![Some(t1a), Some(t1b)],
            second_target_addrs: vec![Some(t2a)],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p1)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    // SecondProxyNegotiate retryable I/O retries t1b because hop 0 used a local target.
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(ProxyError::Io {
            protocol: ProxyProtocol::Socks5,
            kind: io::ErrorKind::ConnectionReset,
            os_code: None,
            message: "second hop reset on t1a".to_owned(),
        }
        .into()))),
        ProxyConnectAction::AbortAttempt {
            error: AioductError::Proxy(ProxyError::Io {
                kind: io::ErrorKind::ConnectionReset,
                ..
            })
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p1))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 { resolved_addr, .. })
            if resolved_addr == Some(t1b.ip())
    ));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::ConnectionRefused,
            }
            .into()
        ))),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(ProxyError::Socks5Rejected {
            code: Socks5ReplyCode::ConnectionRefused,
        })))
    ));

    // 4. SecondProxyNegotiate retryable I/O is Fatal when hop 0 did not use a local target (HTTP).
    let http_then_socks = make_plan(
        "http://origin.test/path",
        vec![
            ProxyConfig::http("http://first.test:8080").unwrap(),
            ProxyConfig::socks5("socks5://second.test:1080").unwrap(),
        ],
        ProtocolHint::Http1,
    );
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &http_then_socks,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1],
            first_target_addrs: vec![None],
            second_target_addrs: vec![Some(t2a), Some(addr("203.0.113.2:80"))],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p1)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(ProxyError::Io {
            protocol: ProxyProtocol::Socks5,
            kind: io::ErrorKind::ConnectionReset,
            os_code: None,
            message: "second hop reset over http hop 0".to_owned(),
        }
        .into()))),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(ProxyError::Io {
            kind: io::ErrorKind::ConnectionReset,
            ..
        })))
    ));
}

#[test]
fn proxy_connect_machine_adaptive_h2c_fallback_failures_and_token_raii() {
    let core = empty_core();
    let h2_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::H2c,
    );
    let h1_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::http("http://proxy.test:8080").unwrap()],
        ProtocolHint::Http1,
    );
    let probe_key = H2cProbeKey::new(
        Scheme::HTTP,
        Authority::from_static("origin.test"),
        ProxyRoute::Direct,
        None,
    );
    let p1 = addr("192.0.2.1:8080");
    let p2 = addr("192.0.2.2:8080");

    let assert_token_released = |endpoint_addr: SocketAddr| {
        let endpoint = probe_key.proxy_endpoint(endpoint_addr, None, None);
        assert_eq!(core.h2c_probe_cache.lookup_endpoint(&endpoint), None);
        let H2cProbeAction::Probe(mut token) =
            core.h2c_probe_cache.begin_endpoint_probe(endpoint.clone())
        else {
            panic!("expected fresh Probe action after token release");
        };
        // Confirming H1 then re-probing yields UseH1 only if active_probes dropped to 0.
        core.h2c_probe_cache.reject_h2c_endpoint(&mut token);
        core.h2c_probe_cache.confirm_h1_endpoint(*token);
        assert!(matches!(
            core.h2c_probe_cache.begin_endpoint_probe(endpoint),
            H2cProbeAction::UseH1
        ));
    };

    // 1. H1 fallback fails during OriginEstablished -> Finish(Err), no re-entry, token dropped.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p1],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p1)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Err(
            AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
                version: None,
                message: "h2c rejected".to_owned(),
            })
        ))),
        ProxyConnectAction::AbortAttempt { .. }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::H1Redial(_))
    ));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p1)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Err(
            AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
                version: None,
                message: "h1 fallback origin failed".to_owned(),
            })
        ))),
        ProxyConnectAction::Finish(Err(AioductError::HttpProtocol(
            crate::HttpProtocolError::Protocol { ref message, .. }
        ))) if message == "h1 fallback origin failed"
    ));
    assert_token_released(p1);

    // 2. H1 fallback fails during Negotiated -> Finish(Err), token dropped.
    let p3 = addr("192.0.2.3:8080");
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p3],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p3)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    let _ = machine.step(ProxyConnectEvent::OriginEstablished(Err(
        AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
            version: None,
            message: "h2c rejected".to_owned(),
        }),
    )));
    let _ = machine.step(ProxyConnectEvent::AttemptAborted);
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p3)));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(
            ProxyError::ConnectRejected {
                status: http::StatusCode::FORBIDDEN,
                proxy_authenticate: Vec::new(),
            }
            .into()
        ))),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(ProxyError::ConnectRejected {
            status,
            ..
        }))) if status == http::StatusCode::FORBIDDEN
    ));
    assert_token_released(p3);

    // 3. Dropping machine mid-probe, StepDeadlineExpired, FirstProxyEndpoint, and mismatched
    //    H2cFallbackDial address all release probe_token cleanly.
    let p4 = addr("192.0.2.4:8080");
    {
        let mut machine = ProxyConnectMachine::new(
            &core,
            ProxyConnectMode::AdaptiveH2c {
                h2_plan: &h2_plan,
                h1_plan: &h1_plan,
                probe_key: &probe_key,
            },
            TlsBackendAvailability::Available,
        );
        let _ = machine.step(ProxyConnectEvent::Start);
        let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
            ProxyConnectCandidates {
                first_proxy_addrs: vec![p4],
                first_target_addrs: vec![None],
                second_target_addrs: vec![None],
            },
        )));
        let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p4)));
    }
    assert_token_released(p4);

    let p5 = addr("192.0.2.5:8080");
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p5],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p5)));
    assert!(matches!(
        machine.step(ProxyConnectEvent::StepDeadlineExpired(
            AioductError::ConnectTimeout
        )),
        ProxyConnectAction::Finish(Err(AioductError::ConnectTimeout))
    ));
    assert_token_released(p5);

    let p6 = addr("192.0.2.6:8080");
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p6, p2],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p6)));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Err(ProxyError::Io {
            protocol: ProxyProtocol::Http,
            kind: io::ErrorKind::ConnectionReset,
            os_code: None,
            message: "p6 reset".to_owned(),
        }
        .into()))),
        ProxyConnectAction::AbortAttempt { .. }
    ));
    assert_token_released(p6);

    let p7 = addr("192.0.2.7:8080");
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p7],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p7)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    let _ = machine.step(ProxyConnectEvent::OriginEstablished(Err(
        AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
            version: None,
            message: "h2c rejected".to_owned(),
        }),
    )));
    let _ = machine.step(ProxyConnectEvent::AttemptAborted);
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p2))),
        ProxyConnectAction::Finish(Err(AioductError::Proxy(ProxyError::Internal { message })))
            if message.contains("unexpected proxy address")
    ));
    assert_token_released(p7);

    // 4. Adaptive H2c origin failure with retryable endpoint I/O on a local-target hop (for
    //    example an HTTP/1 origin closing or resetting the socket on the HTTP/2 preface) falls
    //    back to HTTP/1 for the same target first; if that H1 fallback itself fails with
    //    retryable endpoint I/O, the probe token is released without caching H1 and traversal
    //    advances to the next locally resolved target t2.
    let socks_h2_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::socks5("socks5://proxy.test:1080").unwrap()],
        ProtocolHint::H2c,
    );
    let socks_h1_plan = make_plan(
        "http://origin.test/path",
        vec![ProxyConfig::socks5("socks5://proxy.test:1080").unwrap()],
        ProtocolHint::Http1,
    );
    let t1 = addr("198.51.100.1:80");
    let t2 = addr("198.51.100.2:80");
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &socks_h2_plan,
            h1_plan: &socks_h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p2],
            first_target_addrs: vec![Some(t1), Some(t2)],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p2)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Err(
            AioductError::from(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "target closed on h2 preface",
            )),
        ))),
        ProxyConnectAction::AbortAttempt {
            error: AioductError::Io(_)
        }
    ));
    // Must fall back to H1 on the same proxy and local target t1 first.
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::H1Redial(remote)) if remote == p2
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p2))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 { resolved_addr, .. })
            if resolved_addr == Some(t1.ip())
    ));
    // If the H1 fallback attempt to t1 then fails during origin establishment with retryable
    // endpoint I/O, release the probe token without caching H1 and fall over to t2.
    assert!(matches!(
        machine.step(ProxyConnectEvent::Negotiated(Ok(()))),
        ProxyConnectAction::EstablishOrigin {
            protocol: ProxyOriginProtocol::Http1,
            h2_peer_settings: H2PeerSettingsRequirement::NotRequired,
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Err(
            AioductError::from(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "t1 reset during h1 fallback",
            )),
        ))),
        ProxyConnectAction::AbortAttempt {
            error: AioductError::Io(_)
        }
    ));
    let endpoint_t1 = probe_key.proxy_endpoint(p2, Some(t1), None);
    assert_eq!(core.h2c_probe_cache.lookup_endpoint(&endpoint_t1), None);
    assert!(matches!(
        core.h2c_probe_cache.begin_endpoint_probe(endpoint_t1),
        H2cProbeAction::Probe(_)
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(_))
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p2))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 { resolved_addr, .. })
            if resolved_addr == Some(t2.ip())
    ));

    // 4b. Standard mode with H2PeerSettingsRequirement::Required (no adaptive H1 fallback) still
    //     falls over via LocalTarget on retryable endpoint I/O.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &socks_h2_plan,
            h2_peer_settings: H2PeerSettingsRequirement::Required,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p2],
            first_target_addrs: vec![Some(t1), Some(t2)],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p2)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Err(
            AioductError::from(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "target reset",
            )),
        ))),
        ProxyConnectAction::AbortAttempt {
            error: AioductError::Io(_)
        }
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::AttemptAborted),
        ProxyConnectAction::DialFirstProxy(ProxyDialTarget::FirstProxy(_))
    ));
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Ok(p2))),
        ProxyConnectAction::NegotiateProxy(ProxyNegotiation::Socks5 { resolved_addr, .. })
            if resolved_addr == Some(t2.ip())
    ));

    // 5. H2cFallbackDial failing with retryable error when no proxy addresses remain finishes
    //    with that error; non-retryable dial error finishes immediately without trying p2.
    let p8 = addr("192.0.2.8:8080");
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p8],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p8)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    let _ = machine.step(ProxyConnectEvent::OriginEstablished(Err(
        AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
            version: None,
            message: "h2c rejected".to_owned(),
        }),
    )));
    let _ = machine.step(ProxyConnectEvent::AttemptAborted);
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Err(AioductError::from(
            io::Error::new(io::ErrorKind::ConnectionRefused, "last proxy refused"),
        )))),
        ProxyConnectAction::Finish(Err(AioductError::Io(ref err)))
            if err.kind() == io::ErrorKind::ConnectionRefused
    ));
    assert_token_released(p8);

    let p9 = addr("192.0.2.9:8080");
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::AdaptiveH2c {
            h2_plan: &h2_plan,
            h1_plan: &h1_plan,
            probe_key: &probe_key,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p9, p2],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p9)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    let _ = machine.step(ProxyConnectEvent::OriginEstablished(Err(
        AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
            version: None,
            message: "h2c rejected".to_owned(),
        }),
    )));
    let _ = machine.step(ProxyConnectEvent::AttemptAborted);
    assert!(matches!(
        machine.step(ProxyConnectEvent::Dialed(Err(AioductError::ConnectTimeout))),
        ProxyConnectAction::Finish(Err(AioductError::ConnectTimeout))
    ));
    assert_token_released(p9);

    // 6. Standard mode with H2PeerSettingsRequirement::Required finishing fatally on rejection
    //    because there is no probe_token for H1 fallback.
    let mut machine = ProxyConnectMachine::new(
        &core,
        ProxyConnectMode::Standard {
            plan: &h2_plan,
            h2_peer_settings: H2PeerSettingsRequirement::Required,
        },
        TlsBackendAvailability::Available,
    );
    let _ = machine.step(ProxyConnectEvent::Start);
    let _ = machine.step(ProxyConnectEvent::CandidatesResolved(Ok(
        ProxyConnectCandidates {
            first_proxy_addrs: vec![p2],
            first_target_addrs: vec![None],
            second_target_addrs: vec![None],
        },
    )));
    let _ = machine.step(ProxyConnectEvent::Dialed(Ok(p2)));
    let _ = machine.step(ProxyConnectEvent::Negotiated(Ok(())));
    assert!(matches!(
        machine.step(ProxyConnectEvent::OriginEstablished(Err(
            AioductError::HttpProtocol(crate::HttpProtocolError::Protocol {
                version: None,
                message: "missing peer settings".to_owned(),
            })
        ))),
        ProxyConnectAction::Finish(Err(AioductError::HttpProtocol(
            crate::HttpProtocolError::Protocol { ref message, .. }
        ))) if message == "missing peer settings"
    ));
}
