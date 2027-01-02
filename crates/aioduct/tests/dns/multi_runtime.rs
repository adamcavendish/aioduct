use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};
use std::time::Duration;

use aioduct::dns::{DnsConfig, LookupSource, NameServer};
use aioduct::{
    AddressFamily, EndpointPlanStream, EndpointQuery, EndpointSelection, ResolvePlanFuture,
    ServiceBindingPlanFuture,
};

use super::mock_server::{
    MockDnsServer, MockRecord, MockReply, ParsedQuery, RCODE_BADVERS, RCODE_FORMERR,
    RCODE_SERVFAIL, ReplyGate, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_HTTPS, TYPE_SVCB, TransportKind,
    encode_alpn_param_value, encode_svc_param_wire,
};

fn assert_spoof_oracle(addrs: &[SocketAddr], queries: &[ParsedQuery]) {
    //= references/rfc/rfc5452.txt#section-9.1
    //= type=test
    //# A resolver implementation MUST match responses to all of the
    //# following attributes of the query:
    //#
    //# o  Source address against query destination address
    //#
    //# o  Destination address against query source address
    //#
    //# o  Destination port against query source port
    //#
    //# o  Query ID
    //#
    //# o  Query name
    //#
    //# o  Query class and type
    //#
    //# before applying DNS trustworthiness rules (see Section 5.4.1 of
    //# [RFC2181]).
    //#
    //# A mismatch and the response MUST be considered invalid.
    assert_eq!(
        addrs,
        &["192.0.2.77:443".parse::<SocketAddr>().unwrap()],
        "spoofed UDP packets with wrong source port, wrong TXID, or wrong 0x20 case must be ignored"
    );
    assert_eq!(
        queries.len(),
        1,
        "genuine response must complete on the same live UDP socket without retransmission"
    );
    assert_eq!(queries[0].transport, TransportKind::Udp);
}

fn endpoint_query(host: &str) -> EndpointQuery {
    EndpointQuery {
        host: host.to_owned(),
        port: 8443,
        address_family: AddressFamily::Any,
        selection: EndpointSelection::Initial,
        timeout: Some(Duration::from_secs(5)),
    }
}

fn dns_config(server: SocketAddr) -> DnsConfig {
    DnsConfig::from_name_servers([NameServer::udp(server).unwrap()])
        .with_lookup_order([LookupSource::Dns])
        .with_timeout(Duration::from_secs(2))
        .with_attempts(1)
}

fn dual_stack_tcp_listeners() -> (StdTcpListener, StdTcpListener) {
    let mut busy = Vec::new();
    for _ in 0..64 {
        let v4 = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = v4.local_addr().unwrap().port();
        match StdTcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
            Ok(v6) => return (v4, v6),
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => busy.push(v4),
            Err(err) => panic!("failed to bind IPv6 TCP listener on port {port}: {err}"),
        }
    }
    panic!("failed to reserve a dual-stack TCP port after 64 attempts");
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! dns_contract_suite {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod dns {
                use std::fmt::Debug;
                use std::io;
                use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
                use std::sync::Arc;
                use std::sync::atomic::{AtomicUsize, Ordering};
                use std::time::{Duration, Instant};

                use aioduct::dns::{
                    AddressSelectionPolicy, DnsConfig, DnsResolver, DomainRoute, LookupSource,
                    MdnsPolicy, NameServer,
                };
                use aioduct::runtime::$runtime;
                use aioduct::{
                    $client as Client, AddressFamily, AioductError, ClientSideLoadBalancingConfig,
                    EndpointFamilies, EndpointOutcome, EndpointPlanStream, EndpointSelection,
                    EndpointView, FallbackResolver, NoEndpointsReason, Resolve, ResolvePlanFuture,
                    ResolveRequest, RuntimeCompletion, ServiceBindingPlanFuture,
                    ServiceBindingQuery, ServiceEndpoint, StaticResolver, SystemResolver,
                };
                use aioduct_test_server::h1::{H1Server, hello};
                use aioduct_test_server::h2::h2_server_on_listener;
                use aioduct_test_server::peer_runtime as peers;
                use futures_util::StreamExt;
                use futures_util::future::join_all;
                use http::StatusCode;

                use super::super::super::{
                    MockDnsServer, MockRecord, MockReply, RCODE_BADVERS, RCODE_FORMERR,
                    RCODE_SERVFAIL, ReplyGate, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_HTTPS,
                    TYPE_SVCB, TransportKind, assert_spoof_oracle, dns_config,
                    dual_stack_tcp_listeners, encode_alpn_param_value, encode_svc_param_wire,
                    endpoint_query,
                };

                #[test]
                fn ordinary_resolve_udp_families_hosts_split_dns_and_cache_hit() {
                    let global = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                        ("dual.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "dual.example.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 10),
                        }]),
                        ("dual.example.", TYPE_AAAA) => {
                            MockReply::noerror(vec![MockRecord::Aaaa {
                                name: "dual.example.".to_owned(),
                                ttl: 60,
                                ip: "2001:db8::10".parse::<Ipv6Addr>().unwrap(),
                            }])
                        }
                        _ => MockReply::nxdomain_with_soa("example.", 30),
                    });

                    let corp = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                        ("api.corp.internal.", TYPE_A) => {
                            MockReply::noerror(vec![MockRecord::A {
                                name: "api.corp.internal.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(10, 42, 0, 7),
                            }])
                        }
                        ("api.corp.internal.", TYPE_AAAA) => {
                            MockReply::nodata_with_soa("corp.internal.", 30)
                        }
                        _ => MockReply::nxdomain_with_soa("corp.internal.", 30),
                    });

                    let route =
                        DomainRoute::new("corp.internal", [NameServer::udp(corp.addr()).unwrap()])
                            .unwrap()
                            .with_search_order(10)
                            .with_timeout(Duration::from_secs(2));
                    let config =
                        DnsConfig::from_name_servers([NameServer::udp(global.addr()).unwrap()])
                        .with_domain_route(route)
                        .with_hosts_text("127.0.0.1 local-override.test\n")
                        .with_timeout(Duration::from_secs(2))
                        .with_attempts(1);

                    let resolver = DnsResolver::from_config(config.clone());
                    let uncached =
                        DnsResolver::from_config(config.with_cache_max_entries(0));

                    $runtime::block_on(async {
                        // 1. Static hosts entry resolves with 0 wire packets.
                        let hosts_addrs = resolver
                            .resolve(ResolveRequest::new("local-override.test", 8080))
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            hosts_addrs,
                            vec!["127.0.0.1:8080".parse::<SocketAddr>().unwrap()]
                        );
                        assert_eq!(global.query_count(), 0);
                        assert_eq!(corp.query_count(), 0);

                        // 2. Dual-stack UDP resolve with AddressFamily preferences.
                        let v4_preferred = resolver
                            .resolve(
                                ResolveRequest::new("dual.example.", 443)
                                    .with_address_family(AddressFamily::PreferIpv4),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            v4_preferred,
                            vec![
                                "192.0.2.10:443".parse::<SocketAddr>().unwrap(),
                                "[2001:db8::10]:443".parse::<SocketAddr>().unwrap(),
                            ]
                        );
                        let after_first = global.query_count();
                        assert_eq!(after_first, 2);

                        // 3. Repeat queries hit cache (0 additional wire packets) and honor family filters.
                        let v6_only = resolver
                            .resolve(
                                ResolveRequest::new("dual.example.", 443)
                                    .with_address_family(AddressFamily::Ipv6Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            v6_only,
                            vec!["[2001:db8::10]:443".parse::<SocketAddr>().unwrap()]
                        );
                        let v4_only = resolver
                            .resolve(
                                ResolveRequest::new("dual.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            v4_only,
                            vec!["192.0.2.10:443".parse::<SocketAddr>().unwrap()]
                        );
                        assert_eq!(
                            global.query_count(),
                            after_first,
                            "cached lookups must send 0 wire packets"
                        );

                        // 4. Split-DNS DomainRoute hits `corp` server, not `global`.
                        let corp_addrs = resolver
                            .resolve(
                                ResolveRequest::new("api.corp.internal.", 8443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            corp_addrs,
                            vec!["10.42.0.7:8443".parse::<SocketAddr>().unwrap()]
                        );
                        assert_eq!(global.query_count(), after_first);
                        assert_eq!(corp.query_count(), 1);

                        // 5. `with_cache_max_entries(0)` queries upstream every time.
                        let before_uncached = global.query_count();
                        for _ in 0..2 {
                            let addrs = uncached
                                .resolve(
                                    ResolveRequest::new("dual.example.", 80)
                                        .with_address_family(AddressFamily::Ipv4Only),
                                )
                                .drive::<$runtime>()
                                .await
                                .unwrap();
                            assert_eq!(
                                addrs,
                                vec!["192.0.2.10:80".parse::<SocketAddr>().unwrap()]
                            );
                        }
                        assert_eq!(global.query_count(), before_uncached + 2);
                    })
                    .unwrap();
                }

                #[test]
                fn udp_truncation_falls_back_to_tcp_and_use_vc_uses_tcp_directly() {
                    let server = MockDnsServer::spawn(|q| {
                        if q.qname_lower == "big.example." && q.qtype == TYPE_A {
                            if q.transport == TransportKind::Udp {
                                MockReply::truncated()
                            } else {
                                MockReply::noerror(vec![
                                    MockRecord::A {
                                        name: "big.example.".to_owned(),
                                        ttl: 30,
                                        ip: Ipv4Addr::new(198, 51, 100, 1),
                                    },
                                    MockRecord::A {
                                        name: "big.example.".to_owned(),
                                        ttl: 30,
                                        ip: Ipv4Addr::new(198, 51, 100, 2),
                                    },
                                ])
                            }
                        } else {
                            MockReply::nodata_with_soa("example.", 30)
                        }
                    });

                    let udp_resolver = DnsResolver::from_config(
                        dns_config(server.addr()).with_cache_max_entries(0),
                    );
                    let vc_resolver = DnsResolver::from_config(
                        dns_config(server.addr())
                            .with_use_vc(true)
                            .with_cache_max_entries(0),
                    );
                    let tcp_ns_resolver = DnsResolver::from_config(
                        DnsConfig::from_name_servers([NameServer::tcp(server.addr()).unwrap()])
                            .with_lookup_order([LookupSource::Dns])
                            .with_timeout(Duration::from_secs(2))
                            .with_attempts(1)
                            .with_cache_max_entries(0),
                    );

                    $runtime::block_on(async {
                        // 1. UDP TC=1 automatically falls back to 2-byte length-framed TCP.
                        let addrs = udp_resolver
                            .resolve(
                                ResolveRequest::new("big.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            addrs,
                            vec![
                                "198.51.100.1:443".parse::<SocketAddr>().unwrap(),
                                "198.51.100.2:443".parse::<SocketAddr>().unwrap(),
                            ]
                        );
                        let qs = server.queries();
                        assert_eq!(qs.len(), 2);
                        assert_eq!(qs[0].transport, TransportKind::Udp);
                        assert_eq!(qs[1].transport, TransportKind::Tcp);

                        // 2. `use_vc(true)` uses TCP directly (0 UDP queries).
                        let before_vc = server.query_count();
                        let addrs = vc_resolver
                            .resolve(
                                ResolveRequest::new("big.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(addrs.len(), 2);
                        let after_vc = server.queries();
                        assert_eq!(after_vc.len(), before_vc + 1);
                        assert_eq!(after_vc[before_vc].transport, TransportKind::Tcp);

                        // 3. `NameServer::tcp` uses TCP directly (0 UDP queries).
                        let before_tcp = server.query_count();
                        let addrs = tcp_ns_resolver
                            .resolve(
                                ResolveRequest::new("big.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(addrs.len(), 2);
                        let after_tcp = server.queries();
                        assert_eq!(after_tcp.len(), before_tcp + 1);
                        assert_eq!(after_tcp[before_tcp].transport, TransportKind::Tcp);
                    })
                    .unwrap();
                }

                #[test]
                fn spoofed_udp_datagrams_are_ignored_while_genuine_reply_succeeds() {
                    let server = MockDnsServer::spawn(|q| {
                        if q.qname_lower == "spoof.example." && q.qtype == TYPE_A {
                            MockReply::noerror(vec![MockRecord::A {
                                name: "spoof.example.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 77),
                            }])
                            .with_spoof_before_reply(Ipv4Addr::new(203, 0, 113, 66))
                        } else {
                            MockReply::nodata_with_soa("example.", 30)
                        }
                    });

                    let resolver = DnsResolver::from_config(
                        dns_config(server.addr()).with_cache_max_entries(0),
                    );

                    let addrs = $runtime::block_on(async {
                        resolver
                            .resolve(
                                ResolveRequest::new("spoof.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap()
                    })
                    .unwrap();

                    assert_spoof_oracle(&addrs, &server.queries());
                }

                #[test]
                fn edns0_formerr_and_badvers_retry_without_edns0_and_cache_downgrade() {
                    for reject_rcode in [RCODE_FORMERR, RCODE_BADVERS] {
                        let server = MockDnsServer::spawn(move |q| {
                            if q.has_edns0 {
                                return MockReply::error(reject_rcode);
                            }
                            if q.qtype == TYPE_A {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: q.qname_lower.clone(),
                                    ttl: 30,
                                    ip: Ipv4Addr::new(192, 0, 2, 55),
                                }])
                            } else {
                                MockReply::nodata_with_soa("example.", 30)
                            }
                        });

                        let resolver = DnsResolver::from_config(
                            dns_config(server.addr()).with_cache_max_entries(0),
                        );

                        $runtime::block_on(async {
                            // First query probes EDNS0, gets FORMERR/BADVERS, retries without OPT.
                            let first = resolver
                                .resolve(
                                    ResolveRequest::new("legacy1.example.", 80)
                                        .with_address_family(AddressFamily::Ipv4Only),
                                )
                                .drive::<$runtime>()
                                .await
                                .unwrap();
                            assert_eq!(
                                first,
                                vec!["192.0.2.55:80".parse::<SocketAddr>().unwrap()]
                            );

                            let qs = server.queries();
                            assert_eq!(qs.len(), 2);
                            assert!(qs[0].has_edns0);
                            assert!(!qs[1].has_edns0);

                            // Second query skips EDNS0 immediately due to cached server downgrade.
                            let second = resolver
                                .resolve(
                                    ResolveRequest::new("legacy2.example.", 80)
                                        .with_address_family(AddressFamily::Ipv4Only),
                                )
                                .drive::<$runtime>()
                                .await
                                .unwrap();
                            assert_eq!(
                                second,
                                vec!["192.0.2.55:80".parse::<SocketAddr>().unwrap()]
                            );
                            let qs = server.queries();
                            assert_eq!(qs.len(), 3);
                            assert!(!qs[2].has_edns0);
                        })
                        .unwrap();
                    }
                }

                #[test]
                fn endpoint_discovery_streams_first_family_pins_search_name_and_refreshes() {
                    let aaaa_gate = ReplyGate::new();
                    let gate_for_server = aaaa_gate.clone();
                    let refresh_phase = Arc::new(AtomicUsize::new(0));
                    let phase_for_server = Arc::clone(&refresh_phase);

                    let server = MockDnsServer::spawn(move |q| {
                        let phase = phase_for_server.load(Ordering::SeqCst);
                        match (q.qname_lower.as_str(), q.qtype, phase) {
                            ("infer.first.test.", TYPE_A, 0) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "infer.first.test.".to_owned(),
                                    ttl: 30,
                                    ip: Ipv4Addr::new(192, 0, 2, 80),
                                }])
                            }
                            ("infer.first.test.", TYPE_AAAA, 0) => {
                                MockReply::nodata_with_soa("first.test.", 30)
                                    .with_gate(gate_for_server.clone())
                            }
                            ("infer.first.test.", TYPE_A, 1) => {
                                MockReply::nxdomain_with_soa("first.test.", 30)
                            }
                            ("infer.first.test.", TYPE_A, 2) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "infer.first.test.".to_owned(),
                                    ttl: 30,
                                    ip: Ipv4Addr::new(192, 0, 2, 81),
                                }])
                            }
                            _ => MockReply::nxdomain_with_soa("test.", 30),
                        }
                    });

                    let resolver = DnsResolver::from_config(
                        dns_config(server.addr())
                            .with_search(["first.test.", "second.test."])
                            .with_cache_max_entries(0),
                    );

                    $runtime::block_on(async {
                        let mut answers = resolver
                            .resolve_endpoints(endpoint_query("infer"))
                            .drive::<$runtime>();

                        // A settles immediately while AAAA is still blocked on `aaaa_gate`.
                        let ipv4 = answers.next().await.unwrap().unwrap();
                        assert_eq!(ipv4.families, EndpointFamilies::Ipv4);
                        assert_eq!(ipv4.scope.families, EndpointFamilies::Both);
                        assert_eq!(ipv4.scope.fqdn.as_deref(), Some("infer.first.test."));
                        assert!(ipv4.ttl.unwrap() > Duration::ZERO);
                        assert!(
                            matches!(ipv4.outcome, EndpointOutcome::Addresses(ref a) if a == &["192.0.2.80:8443".parse::<SocketAddr>().unwrap()])
                        );

                        // Release AAAA and observe matching-scope NoData.
                        aaaa_gate.open();
                        let ipv6 = answers.next().await.unwrap().unwrap();
                        assert_eq!(ipv6.scope, ipv4.scope);
                        assert_eq!(ipv6.families, EndpointFamilies::Ipv6);
                        assert!(matches!(ipv6.outcome, EndpointOutcome::NoData));
                        assert!(answers.next().await.is_none());

                        // Refresh selected scope for Ipv4Only -> NxDomain keeps exact scope.
                        refresh_phase.store(1, Ordering::SeqCst);
                        let mut refresh_q = endpoint_query("infer");
                        refresh_q.selection = EndpointSelection::Refresh(ipv4.scope.clone());
                        refresh_q.address_family = AddressFamily::Ipv4Only;
                        let mut refresh = resolver.resolve_endpoints(refresh_q).drive::<$runtime>();
                        let gone = refresh.next().await.unwrap().unwrap();
                        assert_eq!(gone.scope, ipv4.scope);
                        assert_eq!(gone.families, EndpointFamilies::Ipv4);
                        assert!(matches!(gone.outcome, EndpointOutcome::NxDomain));
                        assert!(refresh.next().await.is_none());

                        // Pinned selection queries the pinned FQDN directly.
                        refresh_phase.store(2, Ordering::SeqCst);
                        let mut pinned_q = endpoint_query("infer");
                        pinned_q.selection = EndpointSelection::Pinned(ipv4.scope.clone());
                        pinned_q.address_family = AddressFamily::Ipv4Only;
                        let mut pinned = resolver.resolve_endpoints(pinned_q).drive::<$runtime>();
                        let recovered = pinned.next().await.unwrap().unwrap();
                        assert_eq!(recovered.scope, ipv4.scope);
                        assert!(
                            matches!(recovered.outcome, EndpointOutcome::Addresses(ref a) if a == &["192.0.2.81:8443".parse::<SocketAddr>().unwrap()])
                        );
                        assert!(pinned.next().await.is_none());

                        // Pinned foreign EndpointView fails immediately with 0 wire queries.
                        let before_foreign = server.query_count();
                        let mut foreign_scope = ipv4.scope.clone();
                        foreign_scope.view = EndpointView::new();
                        let mut foreign_q = endpoint_query("infer");
                        foreign_q.selection = EndpointSelection::Pinned(foreign_scope);
                        let err = resolver
                            .resolve_endpoints(foreign_q)
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap_err();
                        assert!(
                            matches!(err, AioductError::Io(ref e) if e.kind() == io::ErrorKind::AddrNotAvailable),
                            "expected AddrNotAvailable for foreign pinned view, got {err:?}"
                        );
                        assert_eq!(server.query_count(), before_foreign);
                    })
                    .unwrap();
                }

                #[test]
                fn endpoint_discovery_untrusted_and_soa_negative_verification() {
                    let server = MockDnsServer::spawn(|q| match q.qname_lower.as_str() {
                        "missing-soa.test." => MockReply::nxdomain_without_soa(),
                        "wrong-soa.test." => MockReply::nxdomain_with_soa("other.invalid.", 30),
                        "valid-neg.test." => MockReply::nxdomain_with_soa("test.", 30),
                        _ => MockReply::nxdomain_with_soa("test.", 30),
                    });

                    let untrusted = DnsResolver::from_config(
                        DnsConfig::from_name_servers([
                            NameServer::udp(server.addr())
                                .unwrap()
                                .with_trust_negative_responses(false),
                        ])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(2))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    );
                    let trusted = DnsResolver::from_config(
                        dns_config(server.addr()).with_cache_max_entries(0),
                    );

                    $runtime::block_on(async {
                        // Untrusted server negative cannot withdraw endpoints.
                        let mut q = endpoint_query("valid-neg.test.");
                        q.address_family = AddressFamily::Ipv4Only;
                        let ans = untrusted
                            .resolve_endpoints(q.clone())
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap();
                        assert!(matches!(ans.outcome, EndpointOutcome::Failed(_)));

                        // Trusted server with missing SOA or non-enclosing SOA -> Failed.
                        for host in ["missing-soa.test.", "wrong-soa.test."] {
                            let mut q = endpoint_query(host);
                            q.address_family = AddressFamily::Ipv4Only;
                            let ans = trusted
                                .resolve_endpoints(q)
                                .drive::<$runtime>()
                                .next()
                                .await
                                .unwrap()
                                .unwrap();
                            assert!(
                                matches!(ans.outcome, EndpointOutcome::Failed(_)),
                                "{host} must yield Failed without enclosing SOA, got {ans:?}"
                            );
                        }

                        // Trusted server with enclosing IN SOA -> verified NxDomain.
                        let ans = trusted
                            .resolve_endpoints(q)
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap();
                        assert!(matches!(ans.outcome, EndpointOutcome::NxDomain));
                    })
                    .unwrap();
                }

                #[test]
                fn endpoint_discovery_cname_chain_split_and_alias_ttl_clamping() {
                    let server = MockDnsServer::spawn(|q| {
                        // 1. Multi-hop CNAME with 5s alias TTL and 30s target A TTL.
                        if q.qname_lower == "alias.test." && q.qtype == TYPE_A {
                            return MockReply::noerror(vec![MockRecord::Cname {
                                name: "alias.test.".to_owned(),
                                ttl: 5,
                                target: "mid.test.".to_owned(),
                            }]);
                        }
                        if q.qname_lower == "mid.test." && q.qtype == TYPE_A {
                            return MockReply::noerror(vec![
                                MockRecord::Cname {
                                    name: "mid.test.".to_owned(),
                                    ttl: 15,
                                    target: "target.other.".to_owned(),
                                },
                                MockRecord::A {
                                    name: "target.other.".to_owned(),
                                    ttl: 30,
                                    ip: Ipv4Addr::new(192, 0, 2, 99),
                                },
                            ]);
                        }

                        // 2. 8-hop split CNAME chain -> NxDomain with enclosing SOA (allowed).
                        if let Some(rest) = q.qname_lower.strip_prefix("okhop")
                            && let Some(idx_str) = rest.strip_suffix(".test.")
                            && let Ok(idx) = idx_str.parse::<usize>()
                        {
                            if idx < 8 {
                                let target = if idx == 7 {
                                    "terminal.other.".to_owned()
                                } else {
                                    format!("okhop{}.test.", idx + 1)
                                };
                                return MockReply::noerror(vec![MockRecord::Cname {
                                    name: q.qname_lower.clone(),
                                    ttl: 5,
                                    target,
                                }]);
                            }
                        }
                        if q.qname_lower == "terminal.other." {
                            return MockReply::nxdomain_with_soa("other.", 30);
                        }

                        // 3. 9-hop split CNAME chain -> rejected as depth overflow.
                        if let Some(rest) = q.qname_lower.strip_prefix("badhop")
                            && let Some(idx_str) = rest.strip_suffix(".test.")
                            && let Ok(idx) = idx_str.parse::<usize>()
                        {
                            if idx < 9 {
                                let target = if idx == 8 {
                                    "terminal.other.".to_owned()
                                } else {
                                    format!("badhop{}.test.", idx + 1)
                                };
                                return MockReply::noerror(vec![MockRecord::Cname {
                                    name: q.qname_lower.clone(),
                                    ttl: 5,
                                    target,
                                }]);
                            }
                        }

                        let _ = TYPE_CNAME;
                        MockReply::nxdomain_with_soa("test.", 30)
                    });

                    let resolver = DnsResolver::from_config(
                        dns_config(server.addr()).with_cache_max_entries(64),
                    );

                    $runtime::block_on(async {
                        // Positive multi-hop CNAME keeps original scope name & clamps TTL to 5s.
                        let mut q = endpoint_query("alias.test.");
                        q.address_family = AddressFamily::Ipv4Only;
                        let ans = resolver
                            .resolve_endpoints(q)
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(ans.scope.fqdn.as_deref(), Some("alias.test."));
                        assert_eq!(ans.families, EndpointFamilies::Ipv4);
                        assert!(
                            matches!(ans.outcome, EndpointOutcome::Addresses(ref a) if a == &["192.0.2.99:8443".parse::<SocketAddr>().unwrap()])
                        );
                        assert!(ans.ttl.unwrap() <= Duration::from_secs(5));

                        // 8-hop split CNAME chain succeeds with verified NxDomain.
                        let mut q8 = endpoint_query("okhop0.test.");
                        q8.address_family = AddressFamily::Ipv4Only;
                        let ans8 = resolver
                            .resolve_endpoints(q8)
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(ans8.scope.fqdn.as_deref(), Some("okhop0.test."));
                        assert!(matches!(ans8.outcome, EndpointOutcome::NxDomain));

                        // 9-hop split CNAME chain fails rather than accepting NxDomain.
                        let mut q9 = endpoint_query("badhop0.test.");
                        q9.address_family = AddressFamily::Ipv4Only;
                        let ans9 = resolver
                            .resolve_endpoints(q9)
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(ans9.scope.fqdn.as_deref(), Some("badhop0.test."));
                        assert!(matches!(ans9.outcome, EndpointOutcome::Failed(_)));
                    })
                    .unwrap();
                }

                #[test]
                fn endpoint_discovery_no_aaaa_parallel_errors_and_search_error_isolation() {
                    let server = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                        ("v4only.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "v4only.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 11),
                        }]),
                        ("parallel.test.", TYPE_AAAA) => MockReply::error(RCODE_SERVFAIL),
                        ("parallel.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "parallel.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 12),
                        }]),
                        ("svc.first.test.", _) => MockReply::error(RCODE_SERVFAIL),
                        ("svc.second.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "svc.second.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 13),
                        }]),
                        ("svc.second.test.", TYPE_AAAA) => {
                            MockReply::nodata_with_soa("second.test.", 30)
                        }
                        _ => MockReply::nxdomain_with_soa("test.", 30),
                    });

                    let no_aaaa_resolver = DnsResolver::from_config(
                        dns_config(server.addr())
                            .with_no_aaaa(true)
                            .with_cache_max_entries(0),
                    );
                    let dual_resolver = DnsResolver::from_config(
                        dns_config(server.addr())
                            .with_search(["first.test.", "second.test."])
                            .with_cache_max_entries(0),
                    );

                    $runtime::block_on(async {
                        // 1. `no_aaaa(true)` sends only A and sets single-stack Ipv4 scope.
                        let ans = no_aaaa_resolver
                            .resolve_endpoints(endpoint_query("v4only.test."))
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(ans.scope.families, EndpointFamilies::Ipv4);
                        assert_eq!(ans.families, EndpointFamilies::Ipv4);
                        assert!(
                            server
                                .queries()
                                .iter()
                                .all(|q| !(q.qname_lower == "v4only.test." && q.qtype == TYPE_AAAA))
                        );

                        // Incompatible Ipv6Only query under `no_aaaa(true)` fails immediately.
                        let mut v6_q = endpoint_query("v4only.test.");
                        v6_q.address_family = AddressFamily::Ipv6Only;
                        let err = no_aaaa_resolver
                            .resolve_endpoints(v6_q)
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap_err();
                        assert!(
                            matches!(err, AioductError::Io(ref e) if e.kind() == io::ErrorKind::AddrNotAvailable)
                        );

                        // 2. Parallel AAAA SERVFAIL emits Failed(Ipv6) alongside Addresses(Ipv4).
                        let items: Vec<_> = dual_resolver
                            .resolve_endpoints(endpoint_query("parallel.test."))
                            .drive::<$runtime>()
                            .collect::<Vec<_>>()
                            .await
                            .into_iter()
                            .map(Result::unwrap)
                            .collect();
                        assert_eq!(items.len(), 2);
                        assert_eq!(items[0].scope, items[1].scope);
                        assert!(items.iter().any(|a| {
                            a.families == EndpointFamilies::Ipv6
                                && matches!(a.outcome, EndpointOutcome::Failed(_))
                        }));
                        assert!(items.iter().any(|a| {
                            a.families == EndpointFamilies::Ipv4
                                && matches!(a.outcome, EndpointOutcome::Addresses(ref addrs) if addrs == &["192.0.2.12:8443".parse::<SocketAddr>().unwrap()])
                        }));

                        // 3. Search candidate 1 SERVFAIL does not leak into candidate 2's scope.
                        let mut search_q = endpoint_query("svc");
                        search_q.address_family = AddressFamily::Ipv4Only;
                        let search_items: Vec<_> = dual_resolver
                            .resolve_endpoints(search_q)
                            .drive::<$runtime>()
                            .collect::<Vec<_>>()
                            .await
                            .into_iter()
                            .map(Result::unwrap)
                            .collect();
                        assert_eq!(search_items.len(), 1);
                        assert_eq!(
                            search_items[0].scope.fqdn.as_deref(),
                            Some("svc.second.test.")
                        );
                        assert!(matches!(
                            search_items[0].outcome,
                            EndpointOutcome::Addresses(_)
                        ));
                    })
                    .unwrap();
                }

                #[test]
                fn endpoint_discovery_deadline_before_and_after_first_answer() {
                    let server = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                        ("stall.test.", _) => MockReply::drop_silently(),
                        ("partial.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "partial.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 21),
                        }]),
                        ("partial.test.", TYPE_AAAA) => MockReply::drop_silently(),
                        _ => MockReply::nxdomain_with_soa("test.", 30),
                    });

                    let resolver = DnsResolver::from_config(
                        dns_config(server.addr())
                            .with_timeout(Duration::from_secs(5))
                            .with_cache_max_entries(0),
                    );

                    $runtime::block_on(async {
                        // 1. Timeout expires before any answer -> Err(Timeout) then None.
                        let mut q = endpoint_query("stall.test.");
                        q.timeout = Some(Duration::from_millis(80));
                        let mut stream = resolver.resolve_endpoints(q).drive::<$runtime>();
                        let err = stream.next().await.unwrap().unwrap_err();
                        assert!(matches!(err, AioductError::Timeout), "got {err:?}");
                        assert!(stream.next().await.is_none());

                        // 2. Timeout expires after A arrives -> clean EOF with no error.
                        let mut q = endpoint_query("partial.test.");
                        q.timeout = Some(Duration::from_millis(120));
                        let mut stream = resolver.resolve_endpoints(q).drive::<$runtime>();
                        let first = stream.next().await.unwrap().unwrap();
                        assert_eq!(first.families, EndpointFamilies::Ipv4);
                        assert!(matches!(first.outcome, EndpointOutcome::Addresses(_)));
                        assert!(
                            stream.next().await.is_none(),
                            "expiry after delivering an answer must end cleanly without error"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn http_client_dns_and_client_side_load_balancing_end_to_end() {
                    let origin = H1Server::spawn(hello);
                    let origin_port = origin.addr.port();
                    let lb_phase = Arc::new(AtomicUsize::new(0));
                    let phase_for_dns = Arc::clone(&lb_phase);

                    let dns = MockDnsServer::spawn(move |q| {
                        let phase = phase_for_dns.load(Ordering::SeqCst);
                        match (q.qname_lower.as_str(), q.qtype, phase) {
                            ("app.dns.test.", TYPE_A, _) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "app.dns.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            ("lb.dns.test.", TYPE_A, 0) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "lb.dns.test.".to_owned(),
                                    ttl: 0,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            ("lb.dns.test.", TYPE_AAAA, 0) => {
                                MockReply::nodata_with_soa("dns.test.", 0)
                            }
                            ("lb.dns.test.", _, _) => MockReply::nxdomain_with_soa("dns.test.", 60),
                            (_, TYPE_AAAA, _) => MockReply::nodata_with_soa("dns.test.", 60),
                            _ => MockReply::nxdomain_with_soa("dns.test.", 60),
                        }
                    });

                    let cfg = dns_config(dns.addr()).with_cache_max_entries(0);

                    $runtime::block_on(async {
                        // 1. Ordinary client via `builder().dns(cfg)`.
                        let client = Client::builder()
                            .dns(cfg.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();
                        let resp = client
                            .get(&format!("http://app.dns.test:{origin_port}/hello"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "hello aioduct");

                        // 2. Client with `client_side_load_balancing` backed by `DnsResolver`:
                        //    verify initial discovery, live refresh past `min_refresh_interval`,
                        //    and corroborated `NXDOMAIN` withdrawal (`ConfirmedEmpty`).
                        //    `max_stale` is set above the 2s conflicting-NXDOMAIN retry ceiling
                        //    so stale expiry cannot mask corroborated withdrawal if a background
                        //    refresh round happens to span the `lb_phase` transition.
                        let lb_client = Client::builder()
                            .dns(cfg)
                            .client_side_load_balancing(
                                ClientSideLoadBalancingConfig::default()
                                    .min_refresh_interval(Duration::from_millis(25))
                                    .refresh_interval(Duration::from_millis(25))
                                    .max_stale(Duration::from_secs(5)),
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = lb_client
                            .get(&format!("http://lb.dns.test:{origin_port}/lb/1"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "hello aioduct");

                        let lb_queries_initial = dns
                            .queries()
                            .into_iter()
                            .filter(|q| q.qname_lower == "lb.dns.test.")
                            .count();
                        assert!(
                            lb_queries_initial >= 1,
                            "expected live DNS queries for `lb.dns.test.`"
                        );

                        // Wait past `min_refresh_interval` so the TTL=0 entry triggers at least
                        // one full live refresh round (A + AAAA) before flipping `lb_phase`.
                        let mut lb_queries_after_refresh = lb_queries_initial;
                        for attempt in 0..80 {
                            $runtime::sleep(Duration::from_millis(10)).await;
                            let resp = lb_client
                                .get(&format!("http://lb.dns.test:{origin_port}/lb/refresh/{attempt}"))
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                            let lb_queries: Vec<_> = dns
                                .queries()
                                .into_iter()
                                .filter(|q| q.qname_lower == "lb.dns.test.")
                                .collect();
                            lb_queries_after_refresh = lb_queries.len();
                            let a_count = lb_queries.iter().filter(|q| q.qtype == TYPE_A).count();
                            let aaaa_count =
                                lb_queries.iter().filter(|q| q.qtype == TYPE_AAAA).count();
                            if lb_queries_after_refresh >= lb_queries_initial + 2
                                && a_count == aaaa_count
                            {
                                break;
                            }
                        }
                        assert!(
                            lb_queries_after_refresh >= lb_queries_initial + 2,
                            "expected live LB refresh round for `lb.dns.test.` ({lb_queries_after_refresh} < {})",
                            lb_queries_initial + 2
                        );

                        // Flip DNS to corroborated NXDOMAIN on both families. If a background
                        // 25ms refresh round is mid-flight across the flip, Membership treats
                        // the split A/AAAA evidence as conflicting NXDOMAIN and schedules one
                        // whole-scope retry in 1000..2000ms before the next unsplit round
                        // confirms `ConfirmedEmpty`. Bound by a 4s monotonic deadline (< 5s
                        // `max_stale`) and assert `NoEndpointsReason::ConfirmedEmpty`.
                        lb_phase.store(1, Ordering::SeqCst);
                        let withdraw_deadline = Instant::now() + Duration::from_secs(4);
                        let mut attempt = 0usize;
                        let mut withdrawn = false;
                        while Instant::now() < withdraw_deadline {
                            $runtime::sleep(Duration::from_millis(10)).await;
                            let outcome = lb_client
                                .get(&format!("http://lb.dns.test:{origin_port}/lb/withdraw/{attempt}"))
                                .unwrap()
                                .send()
                                .await;
                            attempt += 1;
                            if let Err(err) = outcome {
                                let root = err.inner().unwrap_or(&err);
                                assert!(
                                    matches!(
                                        root,
                                        AioductError::NoAvailableEndpoints {
                                            reason: NoEndpointsReason::ConfirmedEmpty
                                        }
                                    ),
                                    "expected ConfirmedEmpty withdrawal after corroborated NXDOMAIN, got {err:?}"
                                );
                                withdrawn = true;
                                break;
                            }
                        }
                        assert!(
                            withdrawn,
                            "corroborated NXDOMAIN refresh must withdraw LB endpoints within 4s"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn http_client_real_dns_rolling_dual_stack_endpoints_under_concurrency() {
                    let (std_v4, std_v6) = dual_stack_tcp_listeners();
                    std_v4.set_nonblocking(true).unwrap();
                    std_v6.set_nonblocking(true).unwrap();
                    let (v4_addr, v4_counter, v6_addr, v6_counter) = peers().block_on(async {
                        let v4_listener = tokio::net::TcpListener::from_std(std_v4).unwrap();
                        let v6_listener = tokio::net::TcpListener::from_std(std_v6).unwrap();
                        let (v4_addr, v4_counter) =
                            h2_server_on_listener(v4_listener, hello).await;
                        let (v6_addr, v6_counter) =
                            h2_server_on_listener(v6_listener, hello).await;
                        (v4_addr, v4_counter, v6_addr, v6_counter)
                    });
                    assert_eq!(v4_addr.port(), v6_addr.port());
                    let port = v4_addr.port();

                    let phase = Arc::new(AtomicUsize::new(0));
                    let phase_for_dns = Arc::clone(&phase);
                    let dns = MockDnsServer::spawn(move |q| {
                        let current = phase_for_dns.load(Ordering::SeqCst);
                        match (q.qname_lower.as_str(), q.qtype, current) {
                            ("rolling.dns.test.", TYPE_A, 0 | 1) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "rolling.dns.test.".to_owned(),
                                    ttl: 0,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            ("rolling.dns.test.", TYPE_A, _) => {
                                MockReply::nodata_with_soa("dns.test.", 0)
                            }
                            ("rolling.dns.test.", TYPE_AAAA, 1 | 2) => {
                                MockReply::noerror(vec![MockRecord::Aaaa {
                                    name: "rolling.dns.test.".to_owned(),
                                    ttl: 0,
                                    ip: Ipv6Addr::LOCALHOST,
                                }])
                            }
                            ("rolling.dns.test.", TYPE_AAAA, _) => {
                                MockReply::nodata_with_soa("dns.test.", 0)
                            }
                            _ => MockReply::nxdomain_with_soa("dns.test.", 60),
                        }
                    });

                    let cfg = dns_config(dns.addr()).with_cache_max_entries(0);

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .dns(cfg)
                            .client_side_load_balancing(
                                ClientSideLoadBalancingConfig::default()
                                    .min_refresh_interval(Duration::from_millis(25))
                                    .refresh_interval(Duration::from_millis(25))
                                    .max_stale(Duration::from_secs(5)),
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let send_wave = |tag: &'static str, round: usize| {
                            let client = &client;
                            async move {
                                join_all((0..8).map(|idx| async move {
                                    let resp = client
                                        .get(&format!(
                                            "http://rolling.dns.test:{port}/{tag}/{round}/{idx}"
                                        ))
                                        .unwrap()
                                        .h2c_prior_knowledge()
                                        .send()
                                        .await
                                        .unwrap();
                                    assert_eq!(resp.status(), StatusCode::OK);
                                    let remote = resp.remote_addr().unwrap();
                                    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                                    remote
                                }))
                                .await
                            }
                        };

                        // Phase 0: A-only view serves all concurrent requests on IPv4.
                        let wave0 = send_wave("p0", 0).await;
                        assert!(wave0.iter().all(|&addr| addr == v4_addr));
                        assert_eq!(v6_counter.requests(), 0);

                        // Phase 1: Expand to A + AAAA; wait for live DNS refresh so both
                        // backends serve concurrent traffic.
                        phase.store(1, Ordering::SeqCst);
                        let mut saw_both = false;
                        let expand_deadline = Instant::now() + Duration::from_secs(3);
                        let mut round = 0usize;
                        while Instant::now() < expand_deadline {
                            $runtime::sleep(Duration::from_millis(15)).await;
                            let remotes = send_wave("p1", round).await;
                            round += 1;
                            if remotes.contains(&v4_addr) && remotes.contains(&v6_addr) {
                                saw_both = true;
                                break;
                            }
                        }
                        assert!(
                            saw_both,
                            "expected live DNS expansion to distribute traffic across IPv4 and IPv6"
                        );

                        // Phase 2: Withdraw A (NODATA) and keep AAAA; wait for traffic to
                        // drain completely onto IPv6.
                        phase.store(2, Ordering::SeqCst);
                        let mut migrated_to_v6 = false;
                        let drain_deadline = Instant::now() + Duration::from_secs(3);
                        let mut round = 0usize;
                        while Instant::now() < drain_deadline {
                            $runtime::sleep(Duration::from_millis(15)).await;
                            let remotes = send_wave("p2", round).await;
                            round += 1;
                            if remotes.iter().all(|&addr| addr == v6_addr) {
                                migrated_to_v6 = true;
                                break;
                            }
                        }
                        assert!(
                            migrated_to_v6,
                            "expected live DNS A withdrawal to drain traffic 100% onto IPv6"
                        );
                        assert!(v4_counter.requests() >= 8);
                        assert!(v6_counter.requests() >= 8);
                        assert_eq!(client.pool_stats().waiters, 0);
                    })
                    .unwrap();
                }

                #[test]
                fn tcp_framing_split_chunks_zero_length_and_mid_frame_eof_failover() {
                    let split_server =
                        MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype, q.transport) {
                            ("split-tc.test.", TYPE_A, TransportKind::Udp) => MockReply::truncated(),
                            ("split-tc.test.", TYPE_A, TransportKind::Tcp) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "split-tc.test.".to_owned(),
                                    ttl: 30,
                                    ip: Ipv4Addr::new(192, 0, 2, 161),
                                }])
                                .with_tcp_split_chunks()
                            }
                            ("split-direct.test.", TYPE_A, TransportKind::Tcp) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "split-direct.test.".to_owned(),
                                    ttl: 30,
                                    ip: Ipv4Addr::new(192, 0, 2, 162),
                                }])
                                .with_tcp_split_chunks()
                            }
                            _ => MockReply::nxdomain_with_soa("test.", 30),
                        });

                    let faulty_primary =
                        MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                            ("zero-frame.test.", TYPE_A) => {
                                MockReply::noerror(vec![]).with_tcp_zero_length_frame()
                            }
                            ("mid-eof.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                                name: "mid-eof.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(198, 51, 100, 99),
                            }])
                            .with_tcp_mid_frame_eof(),
                            _ => MockReply::nxdomain_with_soa("test.", 30),
                        });

                    let healthy_secondary =
                        MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                            ("zero-frame.test.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "zero-frame.test.".to_owned(),
                                    ttl: 30,
                                    ip: Ipv4Addr::new(192, 0, 2, 163),
                                }])
                                .with_tcp_split_chunks()
                            }
                            ("mid-eof.test.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "mid-eof.test.".to_owned(),
                                    ttl: 30,
                                    ip: Ipv4Addr::new(192, 0, 2, 164),
                                }])
                                .with_tcp_split_chunks()
                            }
                            _ => MockReply::nxdomain_with_soa("test.", 30),
                        });

                    let split_udp_resolver = DnsResolver::from_config(
                        dns_config(split_server.addr()).with_cache_max_entries(0),
                    );
                    let split_tcp_resolver = DnsResolver::from_config(
                        DnsConfig::from_name_servers([NameServer::tcp(split_server.addr()).unwrap()])
                            .with_lookup_order([LookupSource::Dns])
                            .with_timeout(Duration::from_secs(2))
                            .with_attempts(1)
                            .with_cache_max_entries(0),
                    );
                    let failover_cfg = DnsConfig::from_name_servers([
                        NameServer::tcp(faulty_primary.addr()).unwrap(),
                        NameServer::tcp(healthy_secondary.addr()).unwrap(),
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(2))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    // Separate resolvers so `ServerTracker` backoff from `zero-frame.test.` does
                    // not skip `faulty_primary` when exercising `mid-eof.test.`.
                    let zero_failover_resolver = DnsResolver::from_config(failover_cfg.clone());
                    let eof_failover_resolver = DnsResolver::from_config(failover_cfg);

                    $runtime::block_on(async {
                        // 1. Split 2-byte length prefix + chunked payload after TC=1 fallback.
                        let via_tc = split_udp_resolver
                            .resolve(
                                ResolveRequest::new("split-tc.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(via_tc, vec!["192.0.2.161:443".parse::<SocketAddr>().unwrap()]);

                        // 2. Direct TCP split header + chunked payload.
                        let direct = split_tcp_resolver
                            .resolve(
                                ResolveRequest::new("split-direct.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(direct, vec!["192.0.2.162:443".parse::<SocketAddr>().unwrap()]);

                        // 3. Zero-length TCP frame `[0, 0]` fails over to healthy secondary.
                        let zero_failover = zero_failover_resolver
                            .resolve(
                                ResolveRequest::new("zero-frame.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            zero_failover,
                            vec!["192.0.2.163:443".parse::<SocketAddr>().unwrap()]
                        );

                        // 4. Mid-frame premature TCP EOF fails over to healthy secondary.
                        let eof_failover = eof_failover_resolver
                            .resolve(
                                ResolveRequest::new("mid-eof.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            eof_failover,
                            vec!["192.0.2.164:443".parse::<SocketAddr>().unwrap()]
                        );
                    })
                    .unwrap();

                    assert!(
                        faulty_primary
                            .queries()
                            .iter()
                            .any(|q| q.qname_lower == "zero-frame.test." && q.transport == TransportKind::Tcp)
                    );
                    assert!(
                        faulty_primary
                            .queries()
                            .iter()
                            .any(|q| q.qname_lower == "mid-eof.test." && q.transport == TransportKind::Tcp)
                    );
                }

                #[test]
                fn from_system_resolver_and_builder_resolve_localhost_end_to_end() {
                    let origin = H1Server::spawn(hello);
                    let origin_port = origin.addr.port();

                    #[cfg(any(
                        target_os = "macos",
                        target_os = "linux",
                        target_os = "windows",
                        target_os = "freebsd",
                        target_os = "openbsd",
                        target_os = "netbsd",
                        target_os = "dragonfly"
                    ))]
                    {
                        let resolver = DnsResolver::from_system()
                            .expect("DnsResolver::from_system should load on desktop/server OS");

                        $runtime::block_on(async {
                            // 1. Live `resolve` for `.localhost.` (RFC 6761 §6.3, offline).
                            let addrs = resolver
                                .resolve(
                                    ResolveRequest::new("localhost", origin_port)
                                        .with_address_family(AddressFamily::Ipv4Only),
                                )
                                .drive::<$runtime>()
                                .await
                                .unwrap();
                            assert!(
                                !addrs.is_empty()
                                    && addrs
                                        .iter()
                                        .all(|a| a.ip().is_loopback() && a.port() == origin_port)
                            );

                            // 2. Live `resolve_endpoints` for `.localhost.`.
                            let mut q = endpoint_query("localhost");
                            q.port = origin_port;
                            q.address_family = AddressFamily::Ipv4Only;
                            let mut stream = resolver.resolve_endpoints(q).drive::<$runtime>();
                            let first = stream.next().await.unwrap().unwrap();
                            assert!(matches!(
                                first.outcome,
                                EndpointOutcome::Addresses(ref a)
                                    if !a.is_empty() && a.iter().all(|addr| addr.ip().is_loopback())
                            ));
                            assert!(stream.next().await.is_none());

                            // 3. End-to-end HTTP GET via `Client::builder().dns_from_system()?`.
                            let client = Client::builder()
                                .dns_from_system()
                                .unwrap()
                                .address_family(AddressFamily::Ipv4Only)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap();
                            let resp = client
                                .get(&format!("http://localhost:{origin_port}/hello"))
                                .unwrap()
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                        })
                        .unwrap();
                    }

                    #[cfg(not(any(
                        target_os = "macos",
                        target_os = "linux",
                        target_os = "windows",
                        target_os = "freebsd",
                        target_os = "openbsd",
                        target_os = "netbsd",
                        target_os = "dragonfly"
                    )))]
                    {
                        assert!(matches!(
                            DnsResolver::from_system(),
                            Err(AioductError::Unsupported(_))
                        ));
                        let _ = origin_port;
                    }
                }

                #[test]
                fn fallback_resolver_pairs_dns_resolver_with_system_resolver() {
                    let dns = MockDnsServer::spawn(|q| {
                        if q.qname_lower == "primary.dns.test." && q.qtype == TYPE_A {
                            MockReply::noerror(vec![MockRecord::A {
                                name: "primary.dns.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 44),
                            }])
                        } else {
                            MockReply::nxdomain_with_soa("dns.test.", 30)
                        }
                    });
                    let stall_dns = MockDnsServer::spawn(|_| MockReply::drop_silently());

                    let primary = DnsResolver::from_config(dns_config(dns.addr()));
                    let mut static_backup = StaticResolver::new(None);
                    static_backup.add(
                        "backup.dns.test.".to_owned(),
                        vec!["198.51.100.44:80".parse::<SocketAddr>().unwrap()],
                    );
                    let with_static = FallbackResolver::new(primary.clone(), static_backup);

                    // Primary with empty nameservers fails on non-localhost names,
                    // triggering fallback to a counting wrapper backed by `SystemResolver`.
                    struct CountingLocalhostSystemResolver {
                        calls: Arc<AtomicUsize>,
                    }
                    impl Resolve for CountingLocalhostSystemResolver {
                        fn resolve(&self, request: ResolveRequest) -> aioduct::ResolvePlan {
                            self.calls.fetch_add(1, Ordering::SeqCst);
                            let redirected = ResolveRequest::new("localhost", request.port)
                                .with_address_family(request.address_family)
                                .with_timeout(request.timeout);
                            SystemResolver.resolve(redirected)
                        }
                    }

                    let failing_primary = DnsResolver::from_config(
                        DnsConfig::from_name_servers([])
                            .with_lookup_order([LookupSource::Dns]),
                    );
                    let system_calls = Arc::new(AtomicUsize::new(0));
                    let with_system = FallbackResolver::new(
                        failing_primary.clone(),
                        CountingLocalhostSystemResolver {
                            calls: Arc::clone(&system_calls),
                        },
                    );

                    $runtime::block_on(async {
                        // Primary succeeds on `primary.dns.test.`.
                        let p = with_static
                            .resolve(
                                ResolveRequest::new("primary.dns.test.", 80)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(p, vec!["192.0.2.44:80".parse::<SocketAddr>().unwrap()]);

                        // Primary misses -> fallback serves `backup.dns.test.`.
                        let b = with_static
                            .resolve(
                                ResolveRequest::new("backup.dns.test.", 80)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(b, vec!["198.51.100.44:80".parse::<SocketAddr>().unwrap()]);

                        // Verify `failing_primary` genuinely fails on non-localhost names.
                        let primary_err = failing_primary
                            .resolve(
                                ResolveRequest::new("fallback-to-system.invalid.", 80)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await;
                        assert!(primary_err.is_err());

                        // Failing primary falls back to `SystemResolver` (verified by call count).
                        let sys = with_system
                            .resolve(
                                ResolveRequest::new("fallback-to-system.invalid.", 80)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(system_calls.load(Ordering::SeqCst), 1);
                        assert!(!sys.is_empty());
                        assert!(sys.iter().all(|a| a.ip().is_loopback() && a.port() == 80));

                        // Single-stack (`no_aaaa(true)`) primary parity in `FallbackResolver`:
                        // scope advertises `Ipv4`, primary supplies IPv4 cleanly on `Any` queries,
                        // and NXDOMAIN from the single-stack primary adopts fallback cleanly.
                        let single_stack_primary = DnsResolver::from_config(
                            dns_config(dns.addr())
                                .with_no_aaaa(true)
                                .with_cache_max_entries(0),
                        );
                        let mut single_stack_backup = StaticResolver::new(None);
                        single_stack_backup.add(
                            "primary.dns.test.".to_owned(),
                            vec!["198.51.100.88:8443".parse::<SocketAddr>().unwrap()],
                        );
                        single_stack_backup.add(
                            "missing.dns.test.".to_owned(),
                            vec!["198.51.100.89:8443".parse::<SocketAddr>().unwrap()],
                        );
                        let single_stack_fb =
                            FallbackResolver::new(single_stack_primary, single_stack_backup);

                        let mut ss_stream = single_stack_fb
                            .resolve_endpoints(endpoint_query("primary.dns.test."))
                            .drive::<$runtime>();
                        let ss_primary = ss_stream.next().await.unwrap().unwrap();
                        assert_eq!(ss_primary.scope.families, EndpointFamilies::Ipv4);
                        assert_eq!(ss_primary.families, EndpointFamilies::Ipv4);
                        assert!(matches!(
                            ss_primary.outcome,
                            EndpointOutcome::Addresses(ref a)
                                if a == &["192.0.2.44:8443".parse::<SocketAddr>().unwrap()]
                        ));
                        assert!(ss_stream.next().await.is_none());

                        let mut ss_fb_stream = single_stack_fb
                            .resolve_endpoints(endpoint_query("missing.dns.test."))
                            .drive::<$runtime>();
                        let ss_adopted = ss_fb_stream.next().await.unwrap().unwrap();
                        assert!(matches!(
                            ss_adopted.outcome,
                            EndpointOutcome::Addresses(ref a)
                                if a == &["198.51.100.89:8443".parse::<SocketAddr>().unwrap()]
                        ));

                        // Outer `.with_timeout(...)` propagates into `SansIo`, `StaticResolver`
                        // (`Delegate`), and `FallbackResolver` (`Fallback`) even when
                        // `query.timeout` is `None`.
                        let stalling = DnsResolver::from_config(
                            dns_config(stall_dns.addr())
                                .with_timeout(Duration::from_secs(5))
                                .with_cache_max_entries(0),
                        );
                        let mut unbounded_q = endpoint_query("outer-deadline.test.");
                        unbounded_q.timeout = None;

                        let direct_err = stalling
                            .resolve_endpoints(unbounded_q.clone())
                            .with_timeout(Some(Duration::from_millis(60)))
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap_err();
                        assert!(matches!(direct_err, AioductError::Timeout));

                        let delegated = StaticResolver::new(Some(Arc::new(stalling.clone())));
                        let delegate_err = delegated
                            .resolve_endpoints(unbounded_q.clone())
                            .with_timeout(Some(Duration::from_millis(60)))
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap_err();
                        assert!(matches!(delegate_err, AioductError::Timeout));

                        let mut fallback_target = StaticResolver::new(None);
                        fallback_target.add(
                            "outer-deadline.test.".to_owned(),
                            vec!["198.51.100.77:8443".parse::<SocketAddr>().unwrap()],
                        );
                        let fallback_plan = FallbackResolver::new(stalling, fallback_target);
                        let started = Instant::now();
                        let fb_ans = fallback_plan
                            .resolve_endpoints(unbounded_q)
                            .with_timeout(Some(Duration::from_millis(160)))
                            .drive::<$runtime>()
                            .next()
                            .await
                            .unwrap()
                            .unwrap();
                        assert!(
                            matches!(fb_ans.outcome, EndpointOutcome::Addresses(ref a) if a == &["198.51.100.77:8443".parse::<SocketAddr>().unwrap()]),
                            "outer `.with_timeout` must propagate half-budget into FallbackResolver"
                        );
                        assert!(
                            started.elapsed() < Duration::from_secs(2),
                            "FallbackResolver with outer deadline should switch at midpoint"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn concurrent_cancellation_drops_in_flight_sockets_cleanly() {
                    let server = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                        ("stall-cancel.test.", _) => MockReply::drop_silently(),
                        ("healthy.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "healthy.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 123),
                        }]),
                        _ => MockReply::nodata_with_soa("test.", 30),
                    });

                    let resolver = DnsResolver::from_config(
                        dns_config(server.addr())
                            .with_timeout(Duration::from_secs(10))
                            .with_cache_max_entries(0),
                    );

                    $runtime::block_on(async {
                        // Start both a ResolvePlanFuture and an EndpointPlanStream, poll until
                        // their UDP queries reach the server, then drop both immediately.
                        let mut resolve_fut = Box::pin(
                            resolver
                                .resolve(
                                    ResolveRequest::new("stall-cancel.test.", 443)
                                        .with_address_family(AddressFamily::Ipv4Only),
                                )
                                .drive::<$runtime>(),
                        );
                        let mut endpoint_stream = resolver
                            .resolve_endpoints(endpoint_query("stall-cancel.test."))
                            .drive::<$runtime>();

                        // Drive a few short polls with the real runtime waker until sockets send.
                        let wait_until = Instant::now() + Duration::from_secs(2);
                        while server.query_count() < 2 && Instant::now() < wait_until {
                            futures_util::future::poll_fn(|cx| {
                                let _ = std::future::Future::poll(resolve_fut.as_mut(), cx);
                                let _ = futures_util::Stream::poll_next(
                                    std::pin::Pin::new(&mut endpoint_stream),
                                    cx,
                                );
                                std::task::Poll::Ready(())
                            })
                            .await;
                            $runtime::sleep(Duration::from_millis(5)).await;
                        }
                        assert!(
                            server.query_count() >= 2,
                            "expected in-flight UDP queries before cancellation"
                        );

                        drop(resolve_fut);
                        drop(endpoint_stream);

                        // A subsequent lookup on the same resolver must complete immediately.
                        let healthy = resolver
                            .resolve(
                                ResolveRequest::new("healthy.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            healthy,
                            vec!["192.0.2.123:443".parse::<SocketAddr>().unwrap()]
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn compile_time_send_sync_and_unpin_bounds() {
                    fn assert_send<T: Send>() {}
                    fn assert_sync<T: Sync>() {}
                    fn assert_unpin<T: Unpin>() {}
                    fn assert_future<T: std::future::Future>() {}
                    fn assert_clone_debug<T: Clone + Debug>() {}

                    assert_send::<DnsResolver>();
                    assert_sync::<DnsResolver>();
                    assert_unpin::<DnsResolver>();
                    assert_clone_debug::<DnsResolver>();
                    assert_clone_debug::<DnsConfig>();
                    assert_clone_debug::<NameServer>();
                    assert_clone_debug::<DomainRoute>();
                    assert_clone_debug::<LookupSource>();

                    assert_future::<ResolvePlanFuture<$runtime>>();
                    assert_unpin::<EndpointPlanStream<$runtime>>();
                }

                #[test]
                fn tcp_persistent_pipelining_out_of_order_reuse_and_close_after_one_recovery() {
                    let aaaa_gate = ReplyGate::new();
                    let aaaa_gate_bg = aaaa_gate.clone();
                    let server = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                        ("ooo.tcp.test.", TYPE_AAAA) => {
                            MockReply::noerror(vec![MockRecord::Aaaa {
                                name: "ooo.tcp.test.".to_owned(),
                                ttl: 60,
                                ip: "2001:db8::71".parse::<Ipv6Addr>().unwrap(),
                            }])
                            .with_gate(aaaa_gate_bg.clone())
                        }
                        ("ooo.tcp.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "ooo.tcp.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 71),
                        }]),
                        ("hop1.tcp.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::Cname {
                            name: "hop1.tcp.test.".to_owned(),
                            ttl: 60,
                            target: "hop2.tcp.test.".to_owned(),
                        }]),
                        ("hop2.tcp.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "hop2.tcp.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 72),
                        }]),
                        ("followup.tcp.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "followup.tcp.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 73),
                        }]),
                        _ => MockReply::nxdomain_with_soa("tcp.test.", 30),
                    });

                    let resolver = DnsResolver::from_config(
                        DnsConfig::from_name_servers([NameServer::tcp(server.addr()).unwrap()])
                            .with_lookup_order([LookupSource::Dns])
                            .with_timeout(Duration::from_secs(3))
                            .with_attempts(1)
                            .with_cache_max_entries(0),
                    );

                    $runtime::block_on(async {
                        // 1. Out-of-order pipelined dual-stack discovery over 1 TCP connection.
                        let mut stream = resolver
                            .resolve_endpoints(endpoint_query("ooo.tcp.test."))
                            .drive::<$runtime>();
                        let first = stream.next().await.unwrap().unwrap();
                        assert!(matches!(
                            first.outcome,
                            EndpointOutcome::Addresses(ref addrs)
                                if addrs == &["192.0.2.71:8443".parse::<SocketAddr>().unwrap()]
                        ));
                        let wait_deadline = Instant::now() + Duration::from_secs(3);
                        while server.query_count() < 2 && Instant::now() < wait_deadline {
                            $runtime::sleep(Duration::from_millis(5)).await;
                        }
                        assert!(server.query_count() >= 2);
                        aaaa_gate.open();
                        let second = stream.next().await.unwrap().unwrap();
                        assert!(matches!(
                            second.outcome,
                            EndpointOutcome::Addresses(ref addrs)
                                if addrs == &["[2001:db8::71]:8443".parse::<SocketAddr>().unwrap()]
                        ));
                        assert!(stream.next().await.is_none());

                        // 2. Two-hop split CNAME chain + follow-up reuse the exact same TCP conn.
                        let hop = resolver
                            .resolve(
                                ResolveRequest::new("hop1.tcp.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(hop, vec!["192.0.2.72:443".parse::<SocketAddr>().unwrap()]);

                        let followup = resolver
                            .resolve(
                                ResolveRequest::new("followup.tcp.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            followup,
                            vec!["192.0.2.73:443".parse::<SocketAddr>().unwrap()]
                        );
                        assert_eq!(
                            server.accepted_tcp_connections(),
                            1,
                            "dual-stack pipelining, split CNAME hops, and follow-up TCP queries must reuse 1 connection"
                        );

                        // 3. Legacy close-after-one-query TCP server (RFC 7766 §6.2.4) recovers
                        //    transparently for concurrent dual-stack + follow-up lookups.
                        //= references/rfc/rfc7766.txt#section-6.2.4
                        //= type=test
                        //# DNS clients SHOULD retry unanswered queries if the connection closes
                        //# before receiving all outstanding responses.
                        let one_shot = MockDnsServer::spawn_close_after_one(|q| {
                            match (q.qname_lower.as_str(), q.qtype) {
                                ("dual.oneshot.tcp.", TYPE_A) => {
                                    MockReply::noerror(vec![MockRecord::A {
                                        name: "dual.oneshot.tcp.".to_owned(),
                                        ttl: 60,
                                        ip: Ipv4Addr::new(192, 0, 2, 74),
                                    }])
                                }
                                ("dual.oneshot.tcp.", TYPE_AAAA) => {
                                    MockReply::noerror(vec![MockRecord::Aaaa {
                                        name: "dual.oneshot.tcp.".to_owned(),
                                        ttl: 60,
                                        ip: "2001:db8::74".parse::<Ipv6Addr>().unwrap(),
                                    }])
                                }
                                ("next.oneshot.tcp.", TYPE_A) => {
                                    MockReply::noerror(vec![MockRecord::A {
                                        name: "next.oneshot.tcp.".to_owned(),
                                        ttl: 60,
                                        ip: Ipv4Addr::new(192, 0, 2, 75),
                                    }])
                                }
                                _ => MockReply::nxdomain_with_soa("oneshot.tcp.", 30),
                            }
                        });
                        let one_shot_resolver = DnsResolver::from_config(
                            DnsConfig::from_name_servers([NameServer::tcp(one_shot.addr()).unwrap()])
                                .with_lookup_order([LookupSource::Dns])
                                .with_timeout(Duration::from_secs(3))
                                .with_attempts(1)
                                .with_cache_max_entries(0),
                        );
                        let dual = one_shot_resolver
                            .resolve(
                                ResolveRequest::new("dual.oneshot.tcp.", 443)
                                    .with_address_family(AddressFamily::PreferIpv4),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            dual,
                            vec![
                                "192.0.2.74:443".parse::<SocketAddr>().unwrap(),
                                "[2001:db8::74]:443".parse::<SocketAddr>().unwrap(),
                            ]
                        );
                        let next = one_shot_resolver
                            .resolve(
                                ResolveRequest::new("next.oneshot.tcp.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(next, vec!["192.0.2.75:443".parse::<SocketAddr>().unwrap()]);
                    })
                    .unwrap();
                }

                #[test]
                fn rfc6724_address_selection_policy_and_toggle() {
                    let server = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                        ("ranked.example.", TYPE_A) => MockReply::noerror(vec![
                            MockRecord::A {
                                name: "ranked.example.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(192, 0, 2, 10),
                            },
                            MockRecord::A {
                                name: "ranked.example.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(198, 51, 100, 20),
                            },
                        ]),
                        ("ranked.example.", TYPE_AAAA) => MockReply::noerror(vec![]),
                        ("dual-policy.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "dual-policy.example.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(127, 0, 0, 1),
                        }]),
                        ("dual-policy.example.", TYPE_AAAA) => {
                            MockReply::noerror(vec![MockRecord::Aaaa {
                                name: "dual-policy.example.".to_owned(),
                                ttl: 60,
                                ip: "fd11:1111:1111::1".parse::<Ipv6Addr>().unwrap(),
                            }])
                        }
                        _ => MockReply::nxdomain_without_soa(),
                    });

                    let gai_policy = AddressSelectionPolicy::parse_gai_conf(
                        "precedence ::ffff:198.51.100.0/120 200\n\
                         precedence ::ffff:192.0.2.0/120 10\n\
                         precedence ::/0 40\n",
                    );

                    // 1. Enabled RFC 6724 + custom gai.conf policy reorders multi-address A answers
                    //    and streams sorted per-family EndpointAnswers across tokio/smol/compio.
                    let ranked_resolver = DnsResolver::from_config(
                        dns_config(server.addr())
                            .with_address_selection(true)
                            .with_address_selection_policy(gai_policy),
                    );
                    let raw_resolver = DnsResolver::from_config(
                        dns_config(server.addr()).with_address_selection(false),
                    );

                    $runtime::block_on(async {
                        let ranked = ranked_resolver
                            .resolve(
                                ResolveRequest::new("ranked.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            ranked,
                            vec![
                                "198.51.100.20:443".parse::<SocketAddr>().unwrap(),
                                "192.0.2.10:443".parse::<SocketAddr>().unwrap(),
                            ]
                        );

                        // Streaming endpoint discovery emits the same RFC 6724-sorted IPv4 set.
                        let mut ep_query = endpoint_query("ranked.example.");
                        ep_query.port = 443;
                        ep_query.address_family = AddressFamily::Ipv4Only;
                        let mut stream = ranked_resolver
                            .resolve_endpoints(ep_query)
                            .drive::<$runtime>();
                        let mut discovered = None;
                        while let Some(item) = stream.next().await {
                            let ans = item.unwrap();
                            if let EndpointOutcome::Addresses(addrs) = ans.outcome {
                                discovered = Some(addrs);
                            }
                        }
                        assert_eq!(
                            discovered,
                            Some(vec![
                                "198.51.100.20:443".parse::<SocketAddr>().unwrap(),
                                "192.0.2.10:443".parse::<SocketAddr>().unwrap(),
                            ])
                        );

                        // 2. Disabling address_selection preserves DNS wire order verbatim.
                        let raw = raw_resolver
                            .resolve(
                                ResolveRequest::new("ranked.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            raw,
                            vec![
                                "192.0.2.10:443".parse::<SocketAddr>().unwrap(),
                                "198.51.100.20:443".parse::<SocketAddr>().unwrap(),
                            ]
                        );

                        // 3. Default RFC 6724 prefers reachable loopback IPv4 (prec 35) over
                        //    unreachable/lower-precedence ULA IPv6 (prec 3), while explicit
                        //    AddressFamily::PreferIpv6 overrides cross-family preference (RFC 6724 §1).
                        let default_resolver = DnsResolver::from_config(dns_config(server.addr()));
                        let default_order = default_resolver
                            .resolve(ResolveRequest::new("dual-policy.example.", 443))
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            default_order,
                            vec![
                                "127.0.0.1:443".parse::<SocketAddr>().unwrap(),
                                "[fd11:1111:1111::1]:443".parse::<SocketAddr>().unwrap(),
                            ]
                        );

                        let explicit_v6 = default_resolver
                            .resolve(
                                ResolveRequest::new("dual-policy.example.", 443)
                                    .with_address_family(AddressFamily::PreferIpv6),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            explicit_v6,
                            vec![
                                "[fd11:1111:1111::1]:443".parse::<SocketAddr>().unwrap(),
                                "127.0.0.1:443".parse::<SocketAddr>().unwrap(),
                            ]
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn service_binding_https_svcb_alias_chain_additional_cache_and_combinators() {
                    let mut h3_params = Vec::new();
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_ALPN,
                        &encode_alpn_param_value(&[b"h3", b"h2"]),
                        &mut h3_params,
                    );
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_PORT,
                        &8443u16.to_be_bytes(),
                        &mut h3_params,
                    );
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_IPV4HINT,
                        &Ipv4Addr::new(192, 0, 2, 44).octets(),
                        &mut h3_params,
                    );

                    let mut doh_params = Vec::new();
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_ALPN,
                        &encode_alpn_param_value(&[b"h2"]),
                        &mut doh_params,
                    );
                    encode_svc_param_wire(
                        ServiceEndpoint::KEY_DOHPATH,
                        b"/dns-query{?dns}",
                        &mut doh_params,
                    );

                    let server = MockDnsServer::spawn(move |q| match (q.qname_lower.as_str(), q.qtype) {
                        ("apex.example.", TYPE_HTTPS) => MockReply::noerror(vec![
                            MockRecord::https_alias("apex.example.", 60, "svc.example."),
                        ])
                        .with_additionals(vec![
                            MockRecord::https_service(
                                "svc.example.",
                                60,
                                1,
                                ".",
                                h3_params.clone(),
                            ),
                            MockRecord::A {
                                name: "svc.example.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(192, 0, 2, 45),
                            },
                        ]),
                        ("svc.example.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "svc.example.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(198, 51, 100, 45),
                        }]),
                        ("svc.example.", TYPE_AAAA) => MockReply::nodata_with_soa("example.", 60),
                        ("_8443._https.alt.example.", TYPE_HTTPS) => {
                            if q.transport == TransportKind::Udp {
                                MockReply::truncated()
                            } else {
                                MockReply::noerror(vec![MockRecord::https_service(
                                    "_8443._https.alt.example.",
                                    60,
                                    2,
                                    "alt-edge.example.",
                                    h3_params.clone(),
                                )])
                            }
                        }
                        ("_dns.resolver.example.", TYPE_SVCB) => {
                            MockReply::noerror(vec![MockRecord::svcb_service(
                                "_dns.resolver.example.",
                                60,
                                1,
                                "resolver.example.",
                                doh_params.clone(),
                            )])
                        }
                        ("alias-only.example.", TYPE_HTTPS) => MockReply::noerror(vec![
                            MockRecord::https_alias("alias-only.example.", 60, "plain-target.example."),
                        ]),
                        ("plain-target.example.", TYPE_HTTPS) => {
                            MockReply::nodata_with_soa("example.", 60)
                        }
                        ("servfail.example.", TYPE_HTTPS) => MockReply::error(RCODE_SERVFAIL),
                        _ => MockReply::nxdomain_with_soa("example.", 60),
                    });

                    let resolver = DnsResolver::from_config(dns_config(server.addr()));

                    $runtime::block_on(async {
                        // 1. 1-RTT AliasMode + Additional-section ServiceMode & A glue.
                        let apex = resolver
                            .resolve_service_binding(ServiceBindingQuery::https("apex.example.", 443))
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(apex.endpoints.len(), 1);
                        assert_eq!(apex.endpoints[0].target, "svc.example.");
                        assert_eq!(apex.endpoints[0].port, Some(8443));
                        assert_eq!(apex.endpoints[0].alpn, vec![b"h3".to_vec(), b"h2".to_vec()]);
                        assert_eq!(apex.endpoints[0].ipv4_hints, vec![Ipv4Addr::new(192, 0, 2, 44)]);
                        assert_eq!(apex.alias_target.as_deref(), Some("svc.example."));
                        assert_eq!(
                            apex.additional_addresses_for("svc.example."),
                            &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 45))]
                        );
                        let after_apex = server.query_count();
                        assert_eq!(after_apex, 1, "Additional-section chaining should take 1 RTT");

                        // 2. Second lookup hits cache (0 additional wire queries).
                        let cached = resolver
                            .resolve_service_binding(ServiceBindingQuery::https("apex.example.", 443))
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(cached.endpoints, apex.endpoints);
                        assert_eq!(cached.alias_target, apex.alias_target);
                        assert_eq!(server.query_count(), after_apex);

                        // 3. RFC 2181 §5.4.1 isolation: ordinary `resolve("svc.example.")`
                        //    does NOT trust unauthenticated Additional A (192.0.2.45) and
                        //    fetches authoritative Answer A (198.51.100.45) from server.
                        let resolved_svc = resolver
                            .resolve(
                                ResolveRequest::new("svc.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            resolved_svc,
                            vec!["198.51.100.45:443".parse::<SocketAddr>().unwrap()]
                        );

                        // 4. Non-443 HTTPS uses `_8443._https.` prefix and handles UDP TC=1 -> TCP fallback.
                        let alt = resolver
                            .resolve_service_binding(ServiceBindingQuery::https("alt.example.", 8443))
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(alt.endpoints.len(), 1);
                        assert_eq!(alt.endpoints[0].target, "alt-edge.example.");

                        // 5. Generic SVCB (`_dns.resolver.example.`, RFC 9461 §3) parses `dohpath`.
                        let dns_svcb = resolver
                            .resolve_service_binding(
                                ServiceBindingQuery::svcb("dns", "resolver.example.")
                                    .with_default_port(53)
                                    .with_port(53),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(dns_svcb.endpoints.len(), 1);
                        assert_eq!(dns_svcb.endpoints[0].target, "resolver.example.");
                        assert_eq!(
                            dns_svcb.endpoints[0].dohpath.as_deref(),
                            Some("/dns-query{?dns}")
                        );

                        // 6. AliasMode -> NODATA preserves `alias_target` (RFC 9460 §3).
                        let alias_only = resolver
                            .resolve_service_binding(ServiceBindingQuery::https("alias-only.example.", 443))
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert!(alias_only.endpoints.is_empty());
                        assert_eq!(alias_only.alias_target.as_deref(), Some("plain-target.example."));

                        // 7. SystemResolver yields Unsupported; FallbackResolver & StaticResolver compose cleanly.
                        assert!(matches!(
                            SystemResolver
                                .resolve_service_binding(ServiceBindingQuery::https("apex.example.", 443))
                                .drive::<$runtime>()
                                .await,
                            Err(AioductError::Unsupported(_))
                        ));
                        let fb = FallbackResolver::new(SystemResolver, resolver.clone());
                        let via_fb = fb
                            .resolve_service_binding(ServiceBindingQuery::https("apex.example.", 443))
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(via_fb.endpoints, apex.endpoints);

                        let mut static_res = StaticResolver::with_fallback(resolver.clone());
                        static_res.add(
                            "apex.example.".into(),
                            vec!["127.0.0.1:443".parse().unwrap()],
                        );
                        let pinned = static_res
                            .resolve_service_binding(ServiceBindingQuery::https("apex.example.", 443))
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert!(pinned.is_empty());

                        // 8. Zero timeout and upstream SERVFAIL on
                        //    DnsResolver::resolve_service_binding fail cleanly.
                        let timed_out = resolver
                            .resolve_service_binding(
                                ServiceBindingQuery::https("apex.example.", 443)
                                    .with_timeout(Some(Duration::ZERO)),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap_err();
                        assert!(matches!(timed_out, AioductError::Timeout));

                        let servfail = resolver
                            .resolve_service_binding(ServiceBindingQuery::https(
                                "servfail.example.",
                                443,
                            ))
                            .drive::<$runtime>()
                            .await
                            .unwrap_err();
                        assert!(matches!(servfail, AioductError::Dns(_)));

                        // Ensure ServiceBindingPlanFuture type alias is cleanly named in contract suite.
                        let _check: fn(ServiceBindingPlanFuture<$runtime>) = |_| {};
                    })
                    .unwrap();
                }

                #[test]
                fn mdns_policy_default_disabled_and_rfc6762_routing_with_domain_route_override() {
                    let unicast = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                        ("api.svc.cluster.local.", TYPE_A) => {
                            MockReply::noerror(vec![MockRecord::A {
                                name: "api.svc.cluster.local.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(198, 51, 100, 10),
                            }])
                        }
                        ("www.example.com.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "www.example.com.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(198, 51, 100, 20),
                        }]),
                        _ => MockReply::nxdomain_with_soa("example.test.", 30),
                    });

                    let cluster = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                        ("api.svc.cluster.local.", TYPE_A) => {
                            MockReply::noerror(vec![MockRecord::A {
                                name: "api.svc.cluster.local.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(198, 51, 100, 99),
                            }])
                        }
                        _ => MockReply::nxdomain_with_soa("cluster.local.", 30),
                    });

                    // 1. Default `MdnsPolicy::Disabled` keeps `.local.` on unicast DNS
                    //    (no hijacking of Kubernetes `*.svc.cluster.local.`).
                    let default_cfg =
                        DnsConfig::from_name_servers([NameServer::udp(unicast.addr()).unwrap()])
                            .with_lookup_order([LookupSource::Dns]);
                    assert_eq!(default_cfg.mdns_policy(), MdnsPolicy::Disabled);

                    // 2. `MdnsPolicy::Rfc6762` with explicit `DomainRoute("cluster.local")`
                    //    and `search = ["local"]`.
                    let mdns_cfg =
                        DnsConfig::from_name_servers([NameServer::udp(unicast.addr()).unwrap()])
                            .with_domain_route(
                                DomainRoute::new(
                                    "cluster.local",
                                    [NameServer::udp(cluster.addr()).unwrap()],
                                )
                                .unwrap(),
                            )
                            .with_search(["corp.example.test", "local"])
                            .with_ndots(5)
                            .with_lookup_order([LookupSource::Files, LookupSource::Dns])
                            .with_hosts_text("127.0.0.42 hosts-override.local\n")
                            .with_timeout(Duration::from_millis(80))
                            .with_attempts(1)
                            .with_mdns(MdnsPolicy::Rfc6762);

                    let default_resolver = DnsResolver::from_config(default_cfg);
                    let mdns_resolver = DnsResolver::from_config(mdns_cfg);

                    $runtime::block_on(async {
                        // 1. Disabled -> unicast server resolves `api.svc.cluster.local.`.
                        let default_addrs = default_resolver
                            .resolve(
                                ResolveRequest::new("api.svc.cluster.local.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            default_addrs,
                            vec!["198.51.100.10:443".parse::<SocketAddr>().unwrap()]
                        );

                        // 2. Explicit `DomainRoute("cluster.local")` overrides `MdnsPolicy::Rfc6762`.
                        let cluster_addrs = mdns_resolver
                            .resolve(
                                ResolveRequest::new("api.svc.cluster.local.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            cluster_addrs,
                            vec!["198.51.100.99:443".parse::<SocketAddr>().unwrap()]
                        );

                        // 3. `/etc/hosts` (`Files`) still takes precedence for `.local.`.
                        let hosts_addrs = mdns_resolver
                            .resolve(
                                ResolveRequest::new("hosts-override.local.", 80)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            hosts_addrs,
                            vec!["127.0.0.42:80".parse::<SocketAddr>().unwrap()]
                        );

                        // 4. Non-overridden `.local.` (including unqualified `printer.local`
                        //    under `ndots = 5` + `search = ["corp.example.test", "local"]`)
                        //    and link-local reverse domains NEVER leak to configured unicast
                        //    servers across `resolve`, `resolve_endpoints`, and
                        //    `resolve_service_binding`.
                        for name in [
                            "no-such-device-aioduct.local",
                            "254.255.254.169.in-addr.arpa",
                            "1.0.0.0.8.e.f.ip6.arpa",
                        ] {
                            let res = mdns_resolver
                                .resolve(
                                    ResolveRequest::new(name, 80)
                                        .with_address_family(AddressFamily::Ipv4Only)
                                        .with_timeout(Some(Duration::from_millis(25))),
                                )
                                .drive::<$runtime>()
                                .await;
                            assert!(res.is_err());
                        }

                        // Endpoint discovery and ServiceBinding obey the same routing precedence:
                        // `DomainRoute("cluster.local")` overrides mDNS while `.local` never leaks
                        // to unicast.
                        let mut ep_q = endpoint_query("api.svc.cluster.local.");
                        ep_q.address_family = AddressFamily::Ipv4Only;
                        ep_q.timeout = Some(Duration::from_secs(2));
                        let ep_items: Vec<_> = mdns_resolver
                            .resolve_endpoints(ep_q)
                            .drive::<$runtime>()
                            .collect()
                            .await;
                        assert!(ep_items.iter().any(|item| matches!(
                            item,
                            Ok(ans) if matches!(&ans.outcome, EndpointOutcome::Addresses(addrs) if addrs == &["198.51.100.99:8443".parse::<SocketAddr>().unwrap()])
                        )));

                        let sb_res = mdns_resolver
                            .resolve_service_binding(
                                ServiceBindingQuery::https("no-such-sb-aioduct.local", 443)
                                    .with_timeout(Some(Duration::from_millis(25))),
                            )
                            .drive::<$runtime>()
                            .await;
                        assert!(sb_res.is_err());

                        // 5. Multi-label relative name (`missing.example.test`) under
                        //    `search = ["corp.example.test", "local"]` MUST NOT append `.local.`
                        //    (RFC 6762 §21).
                        let _ = mdns_resolver
                            .resolve(
                                ResolveRequest::new("missing.example.test", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await;
                    })
                    .unwrap();

                    let unicast_qnames: Vec<String> = unicast
                        .queries()
                        .into_iter()
                        .map(|q| q.qname_lower)
                        .collect();
                    assert!(
                        !unicast_qnames
                            .iter()
                            .any(|q| q.starts_with("no-such-device-aioduct.local")
                                || q.starts_with("no-such-sb-aioduct.local")
                                || q.contains("254.169.in-addr.arpa")
                                || q.contains("8.e.f.ip6.arpa")
                                || q == "missing.example.test.local."),
                        "RFC 6762 link-local queries must never leak to unicast DNS: {unicast_qnames:?}"
                    );
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    dns_contract_suite!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    dns_contract_suite!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    dns_contract_suite!(compio, CompioRuntime, CompioClient);
}

#[test]
fn send_runtimes_preserve_send_on_resolve_and_endpoint_carriers() {
    fn assert_send<T: Send>() {}
    fn assert_unpin<T: Unpin>() {}
    fn assert_future<T: std::future::Future>() {}

    assert_send::<aioduct::dns::DnsResolver>();
    assert_unpin::<aioduct::dns::DnsResolver>();

    #[cfg(feature = "tokio")]
    {
        assert_send::<ResolvePlanFuture<aioduct::runtime::TokioRuntime>>();
        assert_future::<ResolvePlanFuture<aioduct::runtime::TokioRuntime>>();
        assert_send::<EndpointPlanStream<aioduct::runtime::TokioRuntime>>();
        assert_unpin::<EndpointPlanStream<aioduct::runtime::TokioRuntime>>();
        assert_send::<ServiceBindingPlanFuture<aioduct::runtime::TokioRuntime>>();
        assert_future::<ServiceBindingPlanFuture<aioduct::runtime::TokioRuntime>>();
    }
    #[cfg(feature = "smol")]
    {
        assert_send::<ResolvePlanFuture<aioduct::runtime::SmolRuntime>>();
        assert_future::<ResolvePlanFuture<aioduct::runtime::SmolRuntime>>();
        assert_send::<EndpointPlanStream<aioduct::runtime::SmolRuntime>>();
        assert_unpin::<EndpointPlanStream<aioduct::runtime::SmolRuntime>>();
        assert_send::<ServiceBindingPlanFuture<aioduct::runtime::SmolRuntime>>();
        assert_future::<ServiceBindingPlanFuture<aioduct::runtime::SmolRuntime>>();
    }
    #[cfg(feature = "compio")]
    {
        assert_future::<ResolvePlanFuture<aioduct::runtime::CompioRuntime>>();
        assert_unpin::<EndpointPlanStream<aioduct::runtime::CompioRuntime>>();
        assert_future::<ServiceBindingPlanFuture<aioduct::runtime::CompioRuntime>>();
        assert_unpin::<ServiceBindingPlanFuture<aioduct::runtime::CompioRuntime>>();
    }
}

#[cfg(feature = "blocking")]
mod blocking_dns {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use aioduct::ClientSideLoadBalancingConfig;
    use aioduct_test_server::h1::{H1Server, hello};
    use http::StatusCode;

    use super::{MockDnsServer, MockRecord, MockReply, TYPE_A, TYPE_AAAA, dns_config};

    macro_rules! blocking_dns_test {
        ($fn_name:ident, $client:ident, $blocking:ident) => {
            #[test]
            fn $fn_name() {
                let origin = H1Server::spawn(hello);
                let origin_port = origin.addr.port();

                let dns = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
                    ("timeout.blocking.test.", _) => MockReply::drop_silently(),
                    ("ranked.blocking.test.", TYPE_A) => MockReply::noerror(vec![
                        MockRecord::A {
                            name: q.qname_lower.clone(),
                            ttl: 60,
                            ip: Ipv4Addr::new(198, 51, 100, 254),
                        },
                        MockRecord::A {
                            name: q.qname_lower.clone(),
                            ttl: 60,
                            ip: Ipv4Addr::LOCALHOST,
                        },
                    ]),
                    (_, TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                        name: q.qname_lower.clone(),
                        ttl: 60,
                        ip: Ipv4Addr::LOCALHOST,
                    }]),
                    (_, TYPE_AAAA) => MockReply::nodata_with_soa("blocking.test.", 60),
                    _ => MockReply::nxdomain_with_soa("blocking.test.", 60),
                });

                // Share ONE `DnsResolver` across two separate blocking sessions (dropping
                // session 1 before session 2 starts) to verify zero cross-session executor
                // coupling, and keep DNS attempt timeout (5s) far above HTTP request timeout
                // (200ms) so cancellation cleanly interrupts the in-flight lookup.
                let blocking_policy = aioduct::dns::AddressSelectionPolicy::parse_gai_conf(
                    "precedence ::ffff:127.0.0.1/128 200\n\
                     precedence ::ffff:198.51.100.0/120 10\n",
                );
                let shared_resolver = aioduct::dns::DnsResolver::from_config(
                    dns_config(dns.addr())
                        .with_timeout(Duration::from_secs(5))
                        .with_address_selection_policy(blocking_policy),
                );

                // 1. Session 1: sequential cached + uncached + mid-flight request-timeout
                //    cancellation + recovery, then drop session 1 completely.
                let inner = aioduct::$client::builder()
                    .resolver(shared_resolver.clone())
                    .timeout(Duration::from_secs(3))
                    .build()
                    .unwrap();
                let client = aioduct::$blocking::new(inner).unwrap();

                for i in 0..3 {
                    let resp = client
                        .get(&format!("http://seq.blocking.test:{origin_port}/{i}"))
                        .unwrap()
                        .send()
                        .unwrap();
                    assert_eq!(resp.status(), StatusCode::OK);
                    assert_eq!(resp.text().unwrap(), "hello aioduct");
                }

                let err = client
                    .get(&format!("http://timeout.blocking.test:{origin_port}/fail"))
                    .unwrap()
                    .timeout(Duration::from_millis(80))
                    .send()
                    .unwrap_err();
                assert!(
                    err.is_timeout(),
                    "request timeout must cancel in-flight DNS cleanly, got {err:?}"
                );

                let recovered = client
                    .get(&format!("http://fresh.blocking.test:{origin_port}/ok"))
                    .unwrap()
                    .send()
                    .unwrap();
                assert_eq!(recovered.status(), StatusCode::OK);
                assert_eq!(recovered.text().unwrap(), "hello aioduct");

                // RFC 6724 policy ranks `127.0.0.1` ahead of `198.51.100.254` so
                // blocking HTTP connects directly to the local test origin.
                let ranked = client
                    .get(&format!("http://ranked.blocking.test:{origin_port}/ranked"))
                    .unwrap()
                    .timeout(Duration::from_secs(1))
                    .send()
                    .unwrap();
                assert_eq!(ranked.status(), StatusCode::OK);
                assert_eq!(ranked.text().unwrap(), "hello aioduct");

                drop(client);

                // 2. Session 2: reuse the SAME `DnsResolver` after session 1 has been
                //    dropped, resolving both cached (`seq.blocking.test`) and fresh
                //    (`lb.blocking.test`) hosts with `client_side_load_balancing`.
                let lb_inner = aioduct::$client::builder()
                    .resolver(shared_resolver)
                    .client_side_load_balancing(
                        ClientSideLoadBalancingConfig::default()
                            .min_refresh_interval(Duration::from_secs(1))
                            .refresh_interval(Duration::from_secs(30)),
                    )
                    .timeout(Duration::from_secs(3))
                    .build()
                    .unwrap();
                let lb_client = aioduct::$blocking::new(lb_inner).unwrap();

                let cached_resp = lb_client
                    .get(&format!("http://seq.blocking.test:{origin_port}/reused"))
                    .unwrap()
                    .send()
                    .unwrap();
                assert_eq!(cached_resp.status(), StatusCode::OK);
                assert_eq!(cached_resp.text().unwrap(), "hello aioduct");

                for i in 0..2 {
                    let resp = lb_client
                        .get(&format!("http://lb.blocking.test:{origin_port}/{i}"))
                        .unwrap()
                        .send()
                        .unwrap();
                    assert_eq!(resp.status(), StatusCode::OK);
                    assert_eq!(resp.text().unwrap(), "hello aioduct");
                }

                // 3. Blocking client honors `MdnsPolicy::Rfc6762` with `/etc/hosts`
                //    precedence and explicit `DomainRoute` override cleanly.
                let mdns_blocking_resolver = aioduct::dns::DnsResolver::from_config(
                    dns_config(dns.addr())
                        .with_mdns(aioduct::dns::MdnsPolicy::Rfc6762)
                        .with_domain_route(
                            aioduct::dns::DomainRoute::new(
                                "cluster.local",
                                [aioduct::dns::NameServer::udp(dns.addr()).unwrap()],
                            )
                            .unwrap(),
                        )
                        .with_lookup_order([
                            aioduct::dns::LookupSource::Files,
                            aioduct::dns::LookupSource::Dns,
                        ])
                        .with_hosts_text("127.0.0.1 blocking-device.local\n"),
                );
                let mdns_inner = aioduct::$client::builder()
                    .resolver(mdns_blocking_resolver)
                    .timeout(Duration::from_secs(3))
                    .build()
                    .unwrap();
                let mdns_client = aioduct::$blocking::new(mdns_inner).unwrap();
                for url in [
                    format!("http://blocking-device.local:{origin_port}/mdns-hosts"),
                    format!("http://api.svc.cluster.local:{origin_port}/mdns-route"),
                ] {
                    let mdns_resp = mdns_client.get(&url).unwrap().send().unwrap();
                    assert_eq!(mdns_resp.status(), StatusCode::OK);
                    assert_eq!(mdns_resp.text().unwrap(), "hello aioduct");
                }
            }
        };
    }

    mod contract {
        #[cfg(feature = "tokio")]
        mod tokio {
            mod blocking {
                use super::super::super::*;
                blocking_dns_test!(
                    sequential_and_discovery_sessions,
                    TokioClient,
                    BlockingTokioClient
                );
            }
        }

        #[cfg(feature = "smol")]
        mod smol {
            mod blocking {
                use super::super::super::*;
                blocking_dns_test!(
                    sequential_and_discovery_sessions,
                    SmolClient,
                    BlockingSmolClient
                );
            }
        }

        #[cfg(feature = "compio")]
        mod compio {
            mod blocking {
                use super::super::super::*;
                blocking_dns_test!(
                    sequential_and_discovery_sessions,
                    CompioClient,
                    BlockingCompioClient
                );
            }
        }
    }
}

mod custom_runtime_async_io {
    use std::future::Future;
    use std::marker::PhantomData;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::rc::Rc;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use aioduct::dns::DnsResolver;
    use aioduct::{
        AddressFamily, AioductError, EndpointOutcome, LocalMode, Resolve, ResolveRequest,
        RuntimeCompletion, SendMode, ServiceBindingQuery, ServiceEndpoint,
    };
    use futures_util::StreamExt;

    use super::{
        MockDnsServer, MockRecord, MockReply, TYPE_A, TYPE_AAAA, TYPE_HTTPS, TransportKind,
        dns_config, encode_alpn_param_value, encode_svc_param_wire, endpoint_query,
    };

    struct BoxSleep(Pin<Box<dyn Future<Output = ()> + Send>>);

    impl Future for BoxSleep {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.0.as_mut().poll(cx)
        }
    }

    fn custom_mono_now() -> aioduct::MonoTime {
        static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let origin = *ORIGIN.get_or_init(Instant::now);
        aioduct::MonoTime::ZERO.saturating_add(Instant::now().saturating_duration_since(origin))
    }

    struct CustomSendRuntime;

    impl RuntimeCompletion for CustomSendRuntime {
        type Mode = SendMode;
        type Sleep = BoxSleep;

        fn now() -> aioduct::MonoTime {
            custom_mono_now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::now()
        }

        fn sleep(duration: Duration) -> Self::Sleep {
            BoxSleep(Box::pin(async move {
                let _ = smol::Timer::after(duration).await;
            }))
        }

        fn sleep_until(deadline: aioduct::MonoTime) -> Self::Sleep {
            Self::sleep(deadline.saturating_duration_since(Self::now()))
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            Ok(smol::block_on(future))
        }
    }

    struct LocalBoxSleep {
        inner: Pin<Box<dyn Future<Output = ()>>>,
        _not_send: PhantomData<Rc<()>>,
    }

    impl Future for LocalBoxSleep {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.inner.as_mut().poll(cx)
        }
    }

    struct CustomLocalRuntime;

    impl RuntimeCompletion for CustomLocalRuntime {
        type Mode = LocalMode;
        type Sleep = LocalBoxSleep;

        fn now() -> aioduct::MonoTime {
            custom_mono_now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::now()
        }

        fn sleep(duration: Duration) -> Self::Sleep {
            LocalBoxSleep {
                inner: Box::pin(async move {
                    let _ = smol::Timer::after(duration).await;
                }),
                _not_send: PhantomData,
            }
        }

        fn sleep_until(deadline: aioduct::MonoTime) -> Self::Sleep {
            Self::sleep(deadline.saturating_duration_since(Self::now()))
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            Ok(smol::block_on(future))
        }
    }

    #[test]
    fn custom_send_and_local_runtimes_drive_async_io_udp_tcp_and_endpoints() {
        let mut custom_h3 = Vec::new();
        encode_svc_param_wire(
            ServiceEndpoint::KEY_ALPN,
            &encode_alpn_param_value(&[b"h3", b"h2"]),
            &mut custom_h3,
        );
        let server =
            MockDnsServer::spawn(
                move |q| match (q.qname_lower.as_str(), q.qtype, q.transport) {
                    ("udp.custom.test.", TYPE_HTTPS, TransportKind::Udp) => {
                        MockReply::noerror(vec![MockRecord::https_service(
                            "udp.custom.test.",
                            30,
                            1,
                            ".",
                            custom_h3.clone(),
                        )])
                        .with_additionals(vec![MockRecord::A {
                            name: "udp.custom.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 150),
                        }])
                    }
                    ("udp.custom.test.", TYPE_A, TransportKind::Udp) => {
                        MockReply::noerror(vec![MockRecord::A {
                            name: "udp.custom.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 150),
                        }])
                    }
                    ("udp.custom.test.", TYPE_AAAA, _) => {
                        MockReply::nodata_with_soa("custom.test.", 30)
                    }
                    ("ranked.custom.test.", TYPE_A, TransportKind::Udp) => {
                        MockReply::noerror(vec![
                            MockRecord::A {
                                name: "ranked.custom.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 10),
                            },
                            MockRecord::A {
                                name: "ranked.custom.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(198, 51, 100, 20),
                            },
                        ])
                    }
                    ("ranked.custom.test.", TYPE_AAAA, _) => {
                        MockReply::nodata_with_soa("custom.test.", 30)
                    }
                    ("tcp.custom.test.", TYPE_A, TransportKind::Udp) => MockReply::truncated(),
                    ("tcp.custom.test.", TYPE_A, TransportKind::Tcp) => {
                        MockReply::noerror(vec![MockRecord::A {
                            name: "tcp.custom.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 151),
                        }])
                        .with_tcp_split_chunks()
                    }
                    _ => MockReply::nxdomain_with_soa("custom.test.", 30),
                },
            );

        let faulty_tcp = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
            ("zero.custom.test.", TYPE_A) => {
                MockReply::noerror(vec![]).with_tcp_zero_length_frame()
            }
            ("eof.custom.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                name: "eof.custom.test.".to_owned(),
                ttl: 30,
                ip: Ipv4Addr::new(198, 51, 100, 99),
            }])
            .with_tcp_mid_frame_eof(),
            _ => MockReply::nxdomain_with_soa("custom.test.", 30),
        });

        let healthy_tcp = MockDnsServer::spawn(|q| match (q.qname_lower.as_str(), q.qtype) {
            ("zero.custom.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                name: "zero.custom.test.".to_owned(),
                ttl: 30,
                ip: Ipv4Addr::new(192, 0, 2, 152),
            }])
            .with_tcp_split_chunks(),
            ("eof.custom.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                name: "eof.custom.test.".to_owned(),
                ttl: 30,
                ip: Ipv4Addr::new(192, 0, 2, 153),
            }])
            .with_tcp_split_chunks(),
            _ => MockReply::nxdomain_with_soa("custom.test.", 30),
        });

        let resolver =
            DnsResolver::from_config(dns_config(server.addr()).with_cache_max_entries(0));
        let custom_gai_policy = aioduct::dns::AddressSelectionPolicy::parse_gai_conf(
            "precedence ::ffff:198.51.100.0/120 200\n\
             precedence ::ffff:192.0.2.0/120 10\n",
        );
        let ranked_resolver = DnsResolver::from_config(
            dns_config(server.addr())
                .with_cache_max_entries(0)
                .with_address_selection(true)
                .with_address_selection_policy(custom_gai_policy),
        );
        let raw_resolver = DnsResolver::from_config(
            dns_config(server.addr())
                .with_cache_max_entries(0)
                .with_address_selection(false),
        );
        let tcp_failover_cfg = aioduct::dns::DnsConfig::from_name_servers([
            aioduct::dns::NameServer::tcp(faulty_tcp.addr()).unwrap(),
            aioduct::dns::NameServer::tcp(healthy_tcp.addr()).unwrap(),
        ])
        .with_lookup_order([aioduct::dns::LookupSource::Dns])
        .with_timeout(Duration::from_secs(2))
        .with_attempts(1)
        .with_cache_max_entries(0);

        // SendMode custom runtime uses AsyncIoTransport (Send carrier) and reuses
        // sequential idle TCP connections without background tasks.
        CustomSendRuntime::block_on(async {
            for _ in 0..2 {
                let addrs = resolver
                    .resolve(
                        ResolveRequest::new("tcp.custom.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    )
                    .drive::<CustomSendRuntime>()
                    .await
                    .unwrap();
                assert_eq!(
                    addrs,
                    vec!["192.0.2.151:443".parse::<SocketAddr>().unwrap()]
                );
            }
            assert_eq!(
                server.accepted_tcp_connections(),
                1,
                "sequential AsyncIoTransport TCP lookups on one custom runtime must reuse 1 TCP connection"
            );

            let oneshot_tcp = MockDnsServer::spawn_close_after_one(|q| {
                match (q.qname_lower.as_str(), q.qtype) {
                    ("retry.custom.tcp.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                        name: "retry.custom.tcp.".to_owned(),
                        ttl: 30,
                        ip: Ipv4Addr::new(192, 0, 2, 154),
                    }]),
                    _ => MockReply::nxdomain_with_soa("custom.tcp.", 30),
                }
            });
            let oneshot_resolver = DnsResolver::from_config(
                aioduct::dns::DnsConfig::from_name_servers([aioduct::dns::NameServer::tcp(
                    oneshot_tcp.addr(),
                )
                .unwrap()])
                .with_lookup_order([aioduct::dns::LookupSource::Dns])
                .with_timeout(Duration::from_secs(2))
                .with_attempts(1)
                .with_cache_max_entries(0),
            );
            for _ in 0..2 {
                let addrs = oneshot_resolver
                    .resolve(
                        ResolveRequest::new("retry.custom.tcp.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    )
                    .drive::<CustomSendRuntime>()
                    .await
                    .unwrap();
                assert_eq!(addrs, vec!["192.0.2.154:443".parse::<SocketAddr>().unwrap()]);
            }
            assert_eq!(oneshot_tcp.accepted_tcp_connections(), 2);

            let zero = DnsResolver::from_config(tcp_failover_cfg.clone())
                .resolve(
                    ResolveRequest::new("zero.custom.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                )
                .drive::<CustomSendRuntime>()
                .await
                .unwrap();
            assert_eq!(zero, vec!["192.0.2.152:443".parse::<SocketAddr>().unwrap()]);

            let eof = DnsResolver::from_config(tcp_failover_cfg.clone())
                .resolve(
                    ResolveRequest::new("eof.custom.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                )
                .drive::<CustomSendRuntime>()
                .await
                .unwrap();
            assert_eq!(eof, vec!["192.0.2.153:443".parse::<SocketAddr>().unwrap()]);

            let mut answers = resolver
                .resolve_endpoints(endpoint_query("udp.custom.test."))
                .drive::<CustomSendRuntime>();
            let mut saw_addr = false;
            while let Some(item) = answers.next().await {
                if let EndpointOutcome::Addresses(addrs) = item.unwrap().outcome {
                    assert_eq!(
                        addrs,
                        vec!["192.0.2.150:8443".parse::<SocketAddr>().unwrap()]
                    );
                    saw_addr = true;
                }
            }
            assert!(saw_addr);

            let ranked = ranked_resolver
                .resolve(
                    ResolveRequest::new("ranked.custom.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                )
                .drive::<CustomSendRuntime>()
                .await
                .unwrap();
            assert_eq!(
                ranked,
                vec![
                    "198.51.100.20:443".parse::<SocketAddr>().unwrap(),
                    "192.0.2.10:443".parse::<SocketAddr>().unwrap(),
                ]
            );
            let raw = raw_resolver
                .resolve(
                    ResolveRequest::new("ranked.custom.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                )
                .drive::<CustomSendRuntime>()
                .await
                .unwrap();
            assert_eq!(
                raw,
                vec![
                    "192.0.2.10:443".parse::<SocketAddr>().unwrap(),
                    "198.51.100.20:443".parse::<SocketAddr>().unwrap(),
                ]
            );

            let sb_send = resolver
                .resolve_service_binding(ServiceBindingQuery::https("udp.custom.test.", 443))
                .drive::<CustomSendRuntime>()
                .await
                .unwrap();
            assert_eq!(sb_send.endpoints.len(), 1);
            assert_eq!(sb_send.endpoints[0].target, "udp.custom.test.");
            assert_eq!(sb_send.endpoints[0].alpn, vec![b"h3".to_vec(), b"h2".to_vec()]);
            assert_eq!(
                sb_send.additional_addresses_for("udp.custom.test."),
                &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 150))]
            );
        })
        .unwrap();

        // LocalMode custom runtime uses AsyncIoTransport lifted into LocalMode.
        CustomLocalRuntime::block_on(async {
            let addrs = resolver
                .resolve(
                    ResolveRequest::new("tcp.custom.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                )
                .drive::<CustomLocalRuntime>()
                .await
                .unwrap();
            assert_eq!(
                addrs,
                vec!["192.0.2.151:443".parse::<SocketAddr>().unwrap()]
            );

            let sb_local = resolver
                .resolve_service_binding(ServiceBindingQuery::https("udp.custom.test.", 443))
                .drive::<CustomLocalRuntime>()
                .await
                .unwrap();
            assert_eq!(sb_local.endpoints.len(), 1);
            assert_eq!(sb_local.endpoints[0].target, "udp.custom.test.");
            assert_eq!(
                sb_local.additional_addresses_for("udp.custom.test."),
                &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 150))]
            );

            let zero = DnsResolver::from_config(tcp_failover_cfg.clone())
                .resolve(
                    ResolveRequest::new("zero.custom.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                )
                .drive::<CustomLocalRuntime>()
                .await
                .unwrap();
            assert_eq!(zero, vec!["192.0.2.152:443".parse::<SocketAddr>().unwrap()]);

            let eof = DnsResolver::from_config(tcp_failover_cfg)
                .resolve(
                    ResolveRequest::new("eof.custom.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                )
                .drive::<CustomLocalRuntime>()
                .await
                .unwrap();
            assert_eq!(eof, vec!["192.0.2.153:443".parse::<SocketAddr>().unwrap()]);

            let mut answers = resolver
                .resolve_endpoints(endpoint_query("udp.custom.test."))
                .drive::<CustomLocalRuntime>();
            let mut saw_addr = false;
            while let Some(item) = answers.next().await {
                if let EndpointOutcome::Addresses(addrs) = item.unwrap().outcome {
                    assert_eq!(
                        addrs,
                        vec!["192.0.2.150:8443".parse::<SocketAddr>().unwrap()]
                    );
                    saw_addr = true;
                }
            }
            assert!(saw_addr);

            let ranked = ranked_resolver
                .resolve(
                    ResolveRequest::new("ranked.custom.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                )
                .drive::<CustomLocalRuntime>()
                .await
                .unwrap();
            assert_eq!(
                ranked,
                vec![
                    "198.51.100.20:443".parse::<SocketAddr>().unwrap(),
                    "192.0.2.10:443".parse::<SocketAddr>().unwrap(),
                ]
            );
            let raw = raw_resolver
                .resolve(
                    ResolveRequest::new("ranked.custom.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                )
                .drive::<CustomLocalRuntime>()
                .await
                .unwrap();
            assert_eq!(
                raw,
                vec![
                    "192.0.2.10:443".parse::<SocketAddr>().unwrap(),
                    "198.51.100.20:443".parse::<SocketAddr>().unwrap(),
                ]
            );
        })
        .unwrap();

        let faulty_queries = faulty_tcp.queries();
        assert_eq!(
            faulty_queries
                .iter()
                .filter(
                    |q| q.qname_lower == "zero.custom.test." && q.transport == TransportKind::Tcp
                )
                .count(),
            2,
            "expected both SendMode and LocalMode custom runtimes to hit faulty TCP server for zero.custom.test."
        );
        assert_eq!(
            faulty_queries
                .iter()
                .filter(|q| q.qname_lower == "eof.custom.test." && q.transport == TransportKind::Tcp)
                .count(),
            2,
            "expected both SendMode and LocalMode custom runtimes to hit faulty TCP server for eof.custom.test."
        );
    }
}
