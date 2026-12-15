use std::time::{Duration, Instant};

use futures_util::FutureExt;
use hickory_resolver::{
    config::{NameServerConfig, ResolveHosts},
    proto::{
        op::Message,
        rr::{
            RData, Record,
            rdata::{A, AAAA, CNAME, SOA},
        },
    },
};
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

use super::*;
use crate::endpoint_discovery::membership::{Membership, Publication};
use crate::{
    EndpointPlan, EndpointSelection, FallbackResolver, HickoryResolver, Resolve, ResolveRequest,
    StaticResolver,
};

struct DnsFixture {
    socket: UdpSocket,
    resolver: HickoryResolver,
}

impl DnsFixture {
    async fn new(strategy: LookupIpStrategy, trust_negatives: bool) -> Self {
        Self::configured(
            &["first.test.", "second.test."],
            trust_negatives,
            |options| {
                options.ip_strategy = strategy;
            },
        )
        .await
    }

    async fn configured(
        search: &[&str],
        trust_negatives: bool,
        configure: impl FnOnce(&mut ResolverOpts),
    ) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let mut server = NameServerConfig::udp(addr.ip());
        server.connections[0].port = addr.port();
        server.trust_negative_responses = trust_negatives;
        let config = ResolverConfig::from_parts(
            None,
            search
                .iter()
                .map(|suffix| suffix.parse().unwrap())
                .collect(),
            vec![server],
        );
        let mut opts = ResolverOpts::default();
        opts.cache_size = 0;
        opts.use_hosts_file = ResolveHosts::Never;
        opts.attempts = 0;
        opts.timeout = Duration::from_secs(8);
        configure(&mut opts);
        Self {
            socket,
            resolver: HickoryResolver::from_config(config, opts).unwrap(),
        }
    }

    async fn receive(&self, hostname: &str) -> (Message, SocketAddr) {
        let mut buf = [0; 2048];
        let (len, peer) = timeout(Duration::from_secs(3), self.socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let message = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(
            message.queries[0].name(),
            &hostname.parse::<Name>().unwrap()
        );
        (message, peer)
    }

    async fn address_queries(
        &self,
        hostname: &str,
    ) -> ((Message, SocketAddr), (Message, SocketAddr)) {
        let first = self.receive(hostname).await;
        let second = self.receive(hostname).await;
        let (a, aaaa) = if first.0.queries[0].query_type() == RecordType::A {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(a.0.queries[0].query_type(), RecordType::A);
        assert_eq!(aaaa.0.queries[0].query_type(), RecordType::AAAA);
        (a, aaaa)
    }

    async fn answer(&self, request: (Message, SocketAddr), code: ResponseCode, has_record: bool) {
        if has_record {
            self.record(request, 30, RData::A(A("192.0.2.80".parse().unwrap())))
                .await;
        } else {
            let zone = request.0.queries[0].name().base_name();
            self.reply(request, code, |message| add_soa(message, zone))
                .await;
        }
    }

    async fn cname(&self, owner: &str, ty: RecordType, target: &str) {
        let request = self.receive(owner).await;
        assert_eq!(request.0.queries[0].query_type(), ty);
        self.record(request, 5, RData::CNAME(CNAME(target.parse().unwrap())))
            .await;
    }

    async fn record(&self, request: (Message, SocketAddr), ttl: u32, data: RData) {
        let owner = request.0.queries[0].name().clone();
        self.reply(request, ResponseCode::NoError, |message| {
            message.add_answer(Record::from_rdata(owner, ttl, data));
        })
        .await;
    }

    async fn reply(
        &self,
        (message, peer): (Message, SocketAddr),
        code: ResponseCode,
        write_records: impl FnOnce(&mut Message),
    ) {
        let mut response = Message::error_msg(message.metadata.id, message.metadata.op_code, code);
        response.metadata.authoritative = true;
        response.metadata.recursion_available = true;
        response.add_query(message.queries[0].clone());
        write_records(&mut response);
        self.socket
            .send_to(&response.to_vec().unwrap(), peer)
            .await
            .unwrap();
    }
}

fn add_soa(message: &mut Message, zone: Name) {
    let soa = SOA::new(zone.clone(), zone.clone(), 1, 30, 30, 30, 30);
    message.add_authority(Record::from_rdata(zone, 30, RData::SOA(soa)));
}

fn endpoint_query(host: &str) -> EndpointQuery {
    EndpointQuery {
        host: host.into(),
        port: 8443,
        address_family: AddressFamily::Any,
        selection: EndpointSelection::Initial,
        deadline: None,
    }
}

fn poll_answers(
    plan: EndpointPlan,
) -> mpsc::UnboundedReceiver<Result<EndpointAnswer, AioductError>> {
    let mut answers = plan.drive::<crate::runtime::TokioRuntime>();
    let (send, recv) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(item) = answers.next().await {
            if send.send(item).is_err() {
                break;
            }
        }
    });
    recv
}

async fn next(
    answers: &mut mpsc::UnboundedReceiver<Result<EndpointAnswer, AioductError>>,
) -> EndpointAnswer {
    timeout(Duration::from_secs(3), answers.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn endpoint_resolution_returns_first_family_and_pins_the_selected_search_name() {
    let dns = DnsFixture::new(LookupIpStrategy::Ipv6AndIpv4, true).await;
    let mut query = endpoint_query("infer");
    let mut answers = poll_answers(dns.resolver.resolve_endpoints(query.clone()));
    let (a, aaaa) = dns.address_queries("infer.first.test.").await;

    dns.answer(a, ResponseCode::NoError, true).await;
    let ipv4 = next(&mut answers).await;
    assert_eq!(ipv4.families, EndpointFamilies::Ipv4);
    assert_eq!(ipv4.scope.families, EndpointFamilies::Both);
    assert_eq!(ipv4.scope.fqdn.as_deref(), Some("infer.first.test."));
    assert!(ipv4.valid_until.unwrap() > Instant::now());
    assert!(
        matches!(ipv4.outcome, EndpointOutcome::Addresses(a) if a == [
            "192.0.2.80:8443".parse::<SocketAddr>().unwrap(),
        ])
    );

    dns.answer(aaaa, ResponseCode::NoError, false).await;
    let negative = next(&mut answers).await;
    assert_eq!(negative.scope, ipv4.scope);
    assert_eq!(negative.families, EndpointFamilies::Ipv6);
    assert!(matches!(negative.outcome, EndpointOutcome::NoData));
    assert!(
        timeout(Duration::from_secs(3), answers.recv())
            .await
            .unwrap()
            .is_none()
    );

    query.selection = EndpointSelection::Refresh(ipv4.scope.clone());
    query.address_family = AddressFamily::Ipv4Only;
    let mut refresh = poll_answers(dns.resolver.clone().resolve_endpoints(query));
    let request = dns.receive("infer.first.test.").await;
    dns.answer(request, ResponseCode::NXDomain, false).await;
    let gone = next(&mut refresh).await;
    assert_eq!(gone.scope, ipv4.scope);
    assert_eq!(gone.families, EndpointFamilies::Ipv4);
    assert!(matches!(gone.outcome, EndpointOutcome::NxDomain));
}

#[tokio::test]
async fn endpoint_resolution_does_not_promote_untrusted_negatives() {
    let dns = DnsFixture::new(LookupIpStrategy::Ipv4Only, false).await;
    let mut answers = poll_answers(
        dns.resolver
            .resolve_endpoints(endpoint_query("infer.first.test.")),
    );
    let request = dns.receive("infer.first.test.").await;
    dns.answer(request, ResponseCode::NXDomain, false).await;
    assert!(matches!(
        next(&mut answers).await.outcome,
        EndpointOutcome::Failed(_)
    ));
}

#[tokio::test]
async fn only_endpoint_resolution_rejects_sequential_strategies() {
    for (strategy, ty, address) in [
        (
            LookupIpStrategy::Ipv4thenIpv6,
            RecordType::A,
            RData::A(A("192.0.2.80".parse().unwrap())),
        ),
        (
            LookupIpStrategy::Ipv6thenIpv4,
            RecordType::AAAA,
            RData::AAAA(AAAA("2001:db8::1".parse().unwrap())),
        ),
    ] {
        let dns = DnsFixture::new(strategy, true).await;
        let mut answers = dns
            .resolver
            .resolve_endpoints(endpoint_query("service.test."))
            .drive::<crate::runtime::TokioRuntime>();
        assert!(matches!(answers.next().now_or_never(),
            Some(Some(Err(AioductError::Unsupported(message))))
                if message.contains(&format!("{strategy:?}")) && message.contains("Ipv6AndIpv4")));
        assert!(answers.next().await.is_none());

        let ordinary = tokio::spawn(
            dns.resolver
                .resolve(ResolveRequest::new("ordinary.test.", 8443))
                .drive::<crate::runtime::TokioRuntime>(),
        );
        let request = dns.receive("ordinary.test.").await;
        assert_eq!(request.0.queries[0].query_type(), ty);
        let expected = SocketAddr::new(address.ip_addr().unwrap(), 8443);
        dns.record(request, 30, address).await;
        assert_eq!(ordinary.await.unwrap().unwrap(), [expected]);
    }
}

#[tokio::test]
async fn endpoint_resolution_accepts_cname_and_expires_with_the_alias() {
    for preserve_intermediates in [true, false] {
        let dns = DnsFixture::configured(&[], true, |options| {
            options.ip_strategy = LookupIpStrategy::Ipv4Only;
            options.preserve_intermediates = preserve_intermediates;
            options.cache_size = if preserve_intermediates { 0 } else { 32 };
        })
        .await;
        let query = endpoint_query("alias.test.");
        let mut answers = poll_answers(dns.resolver.resolve_endpoints(query.clone()));

        let alias = dns.receive("alias.test.").await;
        dns.record(
            alias,
            5,
            RData::CNAME(CNAME("target.test.".parse().unwrap())),
        )
        .await;
        let target = dns.receive("target.test.").await;
        dns.answer(target, ResponseCode::NoError, true).await;
        if !preserve_intermediates {
            let missing_link = dns.receive("alias.test.").await;
            assert_eq!(missing_link.0.queries[0].query_type(), RecordType::CNAME);
            dns.record(
                missing_link,
                5,
                RData::CNAME(CNAME("target.test.".parse().unwrap())),
            )
            .await;
        }

        let answer = next(&mut answers).await;
        assert_eq!(answer.scope.fqdn.as_deref(), Some("alias.test."));
        assert_eq!(answer.scope.families, EndpointFamilies::Ipv4);
        assert_eq!(answer.families, EndpointFamilies::Ipv4);
        assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs)
            if addrs == ["192.0.2.80:8443".parse::<SocketAddr>().unwrap()]));
        assert!(answer.valid_until.unwrap() <= Instant::now() + Duration::from_secs(5));

        if !preserve_intermediates {
            let mut cached = poll_answers(dns.resolver.resolve_endpoints(query));
            let answer = next(&mut cached).await;
            assert!(matches!(answer.outcome, EndpointOutcome::Addresses(_)));
            assert!(answer.valid_until.unwrap() <= Instant::now() + Duration::from_secs(5));
        }
    }
}

#[tokio::test]
async fn endpoint_resolution_rechecks_alias_when_target_cache_hides_a_changed_link() {
    let dns = DnsFixture::configured(&[], true, |options| {
        options.ip_strategy = LookupIpStrategy::Ipv4Only;
        options.cache_size = 32;
    })
    .await;
    let mut warm = poll_answers(dns.resolver.resolve_endpoints(endpoint_query("old.test.")));
    let old = dns.receive("old.test.").await;
    dns.answer(old, ResponseCode::NoError, true).await;
    assert!(matches!(
        next(&mut warm).await.outcome,
        EndpointOutcome::Addresses(_)
    ));

    let mut answers = poll_answers(
        dns.resolver
            .resolve_endpoints(endpoint_query("alias.test.")),
    );
    let alias = dns.receive("alias.test.").await;
    dns.record(alias, 5, RData::CNAME(CNAME("old.test.".parse().unwrap())))
        .await;
    // The cached A response for old.test. contains no alias link.
    let missing_link = dns.receive("alias.test.").await;
    assert_eq!(missing_link.0.queries[0].query_type(), RecordType::CNAME);
    dns.record(
        missing_link,
        5,
        RData::CNAME(CNAME("new.test.".parse().unwrap())),
    )
    .await;
    let new = dns.receive("new.test.").await;
    dns.record(new, 30, RData::A(A("192.0.2.81".parse().unwrap())))
        .await;
    let answer = next(&mut answers).await;
    assert_eq!(answer.scope.fqdn.as_deref(), Some("alias.test."));
    assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs)
        if addrs == ["192.0.2.81:8443".parse::<SocketAddr>().unwrap()]));
    assert!(answer.valid_until.unwrap() <= Instant::now() + Duration::from_secs(5));
}

#[tokio::test]
async fn verified_target_negatives_keep_the_alias_scope_and_queried_family() {
    for (strategy, ty, code, family) in [
        (
            LookupIpStrategy::Ipv4Only,
            RecordType::A,
            ResponseCode::NXDomain,
            EndpointFamilies::Ipv4,
        ),
        (
            LookupIpStrategy::Ipv6Only,
            RecordType::AAAA,
            ResponseCode::NoError,
            EndpointFamilies::Ipv6,
        ),
    ] {
        let dns = DnsFixture::new(strategy, true).await;
        let mut answers = poll_answers(
            dns.resolver
                .resolve_endpoints(endpoint_query("alias.test.")),
        );
        dns.cname("alias.test.", ty, "mid.test.").await;
        dns.cname("mid.test.", ty, "target.other.").await;
        let target = dns.receive("target.other.").await;
        assert_eq!(target.0.queries[0].query_type(), ty);
        dns.answer(target, code, false).await;
        dns.cname("alias.test.", RecordType::CNAME, "mid.test.")
            .await;
        dns.cname("mid.test.", RecordType::CNAME, "target.other.")
            .await;

        let answer = next(&mut answers).await;
        assert_eq!(answer.scope.fqdn.as_deref(), Some("alias.test."));
        assert_eq!(answer.scope.families, family);
        assert_eq!(answer.families, family);
        assert_eq!(answer.valid_until, None);
        assert!(matches!(
            (code, answer.outcome),
            (ResponseCode::NXDomain, EndpointOutcome::NxDomain)
                | (ResponseCode::NoError, EndpointOutcome::NoData)
        ));
        assert!(answers.recv().await.is_none());
    }
}

#[tokio::test]
async fn pending_aaaa_cname_verification_does_not_delay_ipv4_addresses() {
    let dns = DnsFixture::configured(&[], true, |_| {}).await;
    assert_eq!(
        dns.resolver
            .discovery
            .record_types(AddressFamily::Any)
            .unwrap(),
        [RecordType::AAAA, RecordType::A]
    );
    let mut answers = poll_answers(
        dns.resolver
            .resolve_endpoints(endpoint_query("alias.test.")),
    );
    let (a, aaaa) = dns.address_queries("alias.test.").await;
    let cname = RData::CNAME(CNAME("target.other.".parse().unwrap()));
    dns.record(aaaa, 5, cname.clone()).await;
    let target = dns.receive("target.other.").await;
    assert_eq!(target.0.queries[0].query_type(), RecordType::AAAA);
    dns.answer(target, ResponseCode::NoError, false).await;
    let link = dns.receive("alias.test.").await;
    assert_eq!(link.0.queries[0].query_type(), RecordType::CNAME);

    dns.record(a, 5, cname.clone()).await;
    let target = dns.receive("target.other.").await;
    assert_eq!(target.0.queries[0].query_type(), RecordType::A);
    dns.answer(target, ResponseCode::NoError, true).await;
    let positive = next(&mut answers).await;
    assert!(matches!(positive.outcome, EndpointOutcome::Addresses(_)));
    assert_eq!(positive.families, EndpointFamilies::Ipv4);
    assert_eq!(positive.scope.families, EndpointFamilies::Both);

    dns.record(link, 5, cname).await;
    let negative = next(&mut answers).await;
    assert_eq!(negative.scope, positive.scope);
    assert_eq!(negative.families, EndpointFamilies::Ipv6);
    assert!(matches!(negative.outcome, EndpointOutcome::NoData));
}

#[tokio::test]
async fn target_negative_requires_trust_and_an_soa_covering_the_target() {
    for (trust, zone) in [(false, Some("other.")), (true, Some("test.")), (true, None)] {
        let dns = DnsFixture::new(LookupIpStrategy::Ipv4Only, trust).await;
        let mut answers = poll_answers(
            dns.resolver
                .resolve_endpoints(endpoint_query("alias.test.")),
        );
        dns.cname("alias.test.", RecordType::A, "target.other.")
            .await;
        let target = dns.receive("target.other.").await;
        dns.reply(target, ResponseCode::NXDomain, |message| {
            if let Some(zone) = zone {
                add_soa(message, zone.parse().unwrap());
            }
        })
        .await;
        assert!(matches!(
            next(&mut answers).await.outcome,
            EndpointOutcome::Failed(_)
        ));
    }
}

#[tokio::test]
async fn target_negative_requires_an_unambiguous_chain_to_the_same_name() {
    for targets in [
        &["changed.test."][..],
        &["alias.test."],
        &["target.other.", "changed.test."],
    ] {
        let dns = DnsFixture::new(LookupIpStrategy::Ipv4Only, true).await;
        let mut answers = poll_answers(
            dns.resolver
                .resolve_endpoints(endpoint_query("alias.test.")),
        );
        dns.cname("alias.test.", RecordType::A, "target.other.")
            .await;
        let target = dns.receive("target.other.").await;
        dns.answer(target, ResponseCode::NXDomain, false).await;
        let link = dns.receive("alias.test.").await;
        assert_eq!(link.0.queries[0].query_type(), RecordType::CNAME);
        dns.reply(link, ResponseCode::NoError, |message| {
            for target in targets {
                message.add_answer(Record::from_rdata(
                    "alias.test.".parse().unwrap(),
                    5,
                    RData::CNAME(CNAME(target.parse().unwrap())),
                ));
            }
        })
        .await;
        if targets == ["changed.test."] {
            let changed = dns.receive("changed.test.").await;
            assert_eq!(changed.0.queries[0].query_type(), RecordType::CNAME);
            dns.answer(changed, ResponseCode::NoError, false).await;
        }
        assert!(matches!(next(&mut answers).await.outcome,
            EndpointOutcome::Failed(AioductError::Other(source)) if source.is::<NetError>()));
    }
}

#[tokio::test]
async fn target_negative_allows_eight_cname_links_but_never_a_ninth() {
    for depth in [8, 9] {
        let dns = DnsFixture::new(LookupIpStrategy::Ipv4Only, true).await;
        let mut answers =
            poll_answers(dns.resolver.resolve_endpoints(endpoint_query("hop0.test.")));
        let name = |i| format!("hop{i}.test.");
        let request = dns.receive(&name(0)).await;
        dns.reply(request, ResponseCode::NoError, |message| {
            for i in 0..depth {
                message.add_answer(Record::from_rdata(
                    name(i).parse().unwrap(),
                    5,
                    RData::CNAME(CNAME(name(i + 1).parse().unwrap())),
                ));
            }
        })
        .await;
        let target = dns.receive(&name(depth)).await;
        dns.answer(target, ResponseCode::NXDomain, false).await;
        for i in 0..8 {
            dns.cname(&name(i), RecordType::CNAME, &name(i + 1)).await;
        }
        assert!(matches!(
            (depth, next(&mut answers).await.outcome),
            (8, EndpointOutcome::NxDomain) | (9, EndpointOutcome::Failed(_))
        ));
    }
}

#[tokio::test]
async fn cname_verification_reports_the_failed_lookup() {
    let dns = DnsFixture::new(LookupIpStrategy::Ipv4Only, true).await;
    let mut answers = poll_answers(
        dns.resolver
            .resolve_endpoints(endpoint_query("alias.test.")),
    );
    dns.cname("alias.test.", RecordType::A, "target.other.")
        .await;
    let target = dns.receive("target.other.").await;
    dns.answer(target, ResponseCode::NXDomain, false).await;
    let link = dns.receive("alias.test.").await;
    assert_eq!(link.0.queries[0].query_type(), RecordType::CNAME);
    dns.answer(link, ResponseCode::ServFail, false).await;

    let outcome = next(&mut answers).await.outcome;
    let EndpointOutcome::Failed(AioductError::Other(source)) = &outcome else {
        panic!("expected a failed CNAME lookup, got {outcome:?}");
    };
    assert!(
        matches!(
            source.downcast_ref::<NetError>(),
            Some(NetError::Dns(DnsError::ResponseCode(
                ResponseCode::ServFail
            )))
        ),
        "{source:?}"
    );
}

async fn split_cname_chain(
    dns: &DnsFixture,
    depth: usize,
    zone: &str,
    code: ResponseCode,
) -> mpsc::UnboundedReceiver<Result<EndpointAnswer, AioductError>> {
    let name = |i| {
        if i == depth {
            "target.other.".to_owned()
        } else {
            format!("hop{i}.test.")
        }
    };
    let mut query = endpoint_query("hop0.test.");
    query.address_family = AddressFamily::Ipv4Only;
    let answers = poll_answers(dns.resolver.resolve_endpoints(query));

    // Seven separate replies leave Hickory one last query. Its reply
    // contains one or two more links and a negative for the final target.
    for i in 0..7 {
        dns.cname(&name(i), RecordType::A, &name(i + 1)).await;
    }
    let last = dns.receive(&name(7)).await;
    assert_eq!(last.0.queries[0].query_type(), RecordType::A);
    dns.reply(last, code, |message| {
        for i in 7..depth {
            message.add_answer(Record::from_rdata(
                name(i).parse().unwrap(),
                5,
                RData::CNAME(CNAME(name(i + 1).parse().unwrap())),
            ));
        }
        add_soa(message, zone.parse().unwrap());
    })
    .await;

    for i in 0..8 {
        dns.cname(&name(i), RecordType::CNAME, &name(i + 1)).await;
    }
    if depth == 9 {
        dns.cname(&name(8), RecordType::A, &name(9)).await;
    }
    answers
}

#[tokio::test]
async fn split_cname_chain_requires_the_final_targets_soa_and_counts_all_links() {
    for (depth, zone, code) in [
        (8, "other.", ResponseCode::NXDomain),
        (8, "other.", ResponseCode::NoError),
        (8, "test.", ResponseCode::NXDomain),
        (9, "other.", ResponseCode::NXDomain),
        (9, "other.", ResponseCode::NoError),
    ] {
        let dns = DnsFixture::configured(&[], true, |opts| opts.cache_size = 32).await;
        let mut answers = split_cname_chain(&dns, depth, zone, code).await;
        let terminal = dns.receive("target.other.").await;
        assert_eq!(terminal.0.queries[0].query_type(), RecordType::A);
        dns.reply(terminal, code, |message| {
            add_soa(message, zone.parse().unwrap())
        })
        .await;

        let answer = next(&mut answers).await;
        assert_eq!(answer.scope.fqdn.as_deref(), Some("hop0.test."));
        let outcome = answer.outcome;
        if zone == "test." || depth > 8 {
            assert!(matches!(outcome, EndpointOutcome::Failed(_)), "{outcome:?}");
        } else if code == ResponseCode::NXDomain {
            assert!(matches!(outcome, EndpointOutcome::NxDomain), "{outcome:?}");
        } else {
            assert!(matches!(outcome, EndpointOutcome::NoData), "{outcome:?}");
        }
    }
}

#[tokio::test]
async fn rechecking_a_split_cname_chain_keeps_the_alias_expiry_on_recovery() {
    let dns = DnsFixture::new(LookupIpStrategy::Ipv4Only, true).await;
    let mut answers = split_cname_chain(&dns, 8, "other.", ResponseCode::NXDomain).await;
    let terminal = dns.receive("target.other.").await;
    dns.answer(terminal, ResponseCode::NoError, true).await;
    let answer = next(&mut answers).await;
    assert!(matches!(answer.outcome, EndpointOutcome::Addresses(_)));
    assert!(answer.valid_until.unwrap() <= Instant::now() + Duration::from_secs(5));
}

#[tokio::test]
async fn endpoint_resolution_matches_ordinary_lookup_with_duplicate_search_suffixes() {
    let dns = DnsFixture::configured(&["a.test.", "b.test.", "a.test."], true, |options| {
        options.ip_strategy = LookupIpStrategy::Ipv4Only;
    })
    .await;
    let ordinary = tokio::spawn(
        dns.resolver
            .resolve(ResolveRequest::new("infer", 8443))
            .drive::<crate::runtime::TokioRuntime>(),
    );
    let first = dns.receive("infer.b.test.").await;
    dns.answer(first, ResponseCode::NoError, true).await;
    let ordinary = ordinary.await.unwrap().unwrap();

    let mut answers = poll_answers(dns.resolver.resolve_endpoints(endpoint_query("infer")));
    let first = dns.receive("infer.b.test.").await;
    dns.answer(first, ResponseCode::NoError, true).await;
    let answer = next(&mut answers).await;
    assert_eq!(answer.scope.fqdn.as_deref(), Some("infer.b.test."));
    assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs == ordinary));
}

#[tokio::test]
async fn endpoint_resolution_keeps_search_candidate_errors_out_of_selected_scope() {
    let dns = DnsFixture::new(LookupIpStrategy::Ipv4Only, true).await;
    let query = endpoint_query("infer");
    let mut answers = poll_answers(dns.resolver.resolve_endpoints(query.clone()));
    let first = dns.receive("infer.first.test.").await;
    dns.answer(first, ResponseCode::ServFail, false).await;
    let second = dns.receive("infer.second.test.").await;
    dns.answer(second, ResponseCode::NoError, true).await;
    let positive = next(&mut answers).await;
    assert_eq!(positive.scope.fqdn.as_deref(), Some("infer.second.test."));
    assert!(matches!(positive.outcome, EndpointOutcome::Addresses(_)));
    assert!(
        timeout(Duration::from_secs(3), answers.recv())
            .await
            .unwrap()
            .is_none()
    );

    let mut answers = poll_answers(dns.resolver.resolve_endpoints(query));
    let first = dns.receive("infer.first.test.").await;
    dns.answer(first, ResponseCode::ServFail, false).await;
    let second = dns.receive("infer.second.test.").await;
    dns.answer(second, ResponseCode::NXDomain, false).await;
    let raw = dns.receive("infer.").await;
    dns.answer(raw, ResponseCode::NXDomain, false).await;
    let error = timeout(Duration::from_secs(3), answers.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(error, AioductError::Other(_)));
}

#[tokio::test]
async fn endpoint_resolution_preserves_family_errors_in_parallel_queries() {
    let dns = DnsFixture::new(LookupIpStrategy::Ipv4AndIpv6, true).await;
    let mut answers = poll_answers(
        dns.resolver
            .resolve_endpoints(endpoint_query("infer.first.test.")),
    );

    let (a, aaaa) = dns.address_queries("infer.first.test.").await;
    dns.answer(aaaa, ResponseCode::ServFail, false).await;
    let failed = next(&mut answers).await;
    assert_eq!(failed.families, EndpointFamilies::Ipv6);
    assert!(matches!(
        failed.outcome,
        EndpointOutcome::Failed(AioductError::Other(source)) if source.is::<NetError>()
    ));

    dns.answer(a, ResponseCode::NoError, true).await;
    let positive = next(&mut answers).await;
    assert_eq!(positive.scope, failed.scope);
    assert_eq!(positive.families, EndpointFamilies::Ipv4);
    assert!(matches!(positive.outcome, EndpointOutcome::Addresses(_)));
}

#[tokio::test]
async fn endpoint_resolution_rejects_invalid_names_and_incompatible_families() {
    let dns = DnsFixture::new(LookupIpStrategy::Ipv6Only, true).await;
    let mut query = endpoint_query("service.test.");
    query.address_family = AddressFamily::Ipv4Only;
    let error = dns
        .resolver
        .resolve_endpoints(query)
        .drive::<crate::runtime::TokioRuntime>()
        .next()
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, AioductError::Io(source) if source.kind() == io::ErrorKind::AddrNotAvailable)
    );

    let query = endpoint_query(&"x".repeat(64));
    let error = dns
        .resolver
        .resolve_endpoints(query)
        .drive::<crate::runtime::TokioRuntime>()
        .next()
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(error, AioductError::Other(_)));
}

#[tokio::test]
async fn endpoint_resolution_tries_absolute_name_first_with_lower_ndots() {
    let dns = DnsFixture::configured(&["search.test."], true, |options| {
        options.ip_strategy = LookupIpStrategy::Ipv4Only;
        options.ndots = 1;
    })
    .await;
    let mut answers = poll_answers(dns.resolver.resolve_endpoints(endpoint_query("infer.test")));
    let direct = dns.receive("infer.test.").await;
    dns.answer(direct, ResponseCode::NXDomain, false).await;
    let search = dns.receive("infer.test.search.test.").await;
    dns.answer(search, ResponseCode::NXDomain, false).await;

    let error = timeout(Duration::from_secs(3), answers.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, AioductError::Io(source) if source.kind() == io::ErrorKind::AddrNotAvailable)
    );
}

#[tokio::test]
async fn a_single_stack_primary_is_complete_under_any_family() {
    let dns = DnsFixture::new(LookupIpStrategy::Ipv4Only, true).await;
    let mut fallback = StaticResolver::new(None);
    let mut query = endpoint_query("infer.first.test.");
    fallback.add(query.host.clone(), vec!["192.0.2.2:8443".parse().unwrap()]);
    let resolver = FallbackResolver::new(dns.resolver.clone(), fallback);
    let mut initial = poll_answers(resolver.resolve_endpoints(query.clone()));
    let request = dns.receive("infer.first.test.").await;
    dns.answer(request, ResponseCode::ServFail, false).await;
    let scope = next(&mut initial).await.scope;
    assert_eq!(scope.families, EndpointFamilies::Both);
    query.selection = EndpointSelection::Refresh(scope.clone());
    let mut answers = poll_answers(resolver.resolve_endpoints(query));
    assert_eq!(next(&mut answers).await.scope, scope);
    let request = dns.receive("infer.first.test.").await;
    dns.answer(request, ResponseCode::NoError, true).await;
    let primary = next(&mut answers).await;
    assert_eq!(primary.scope.families, EndpointFamilies::Ipv4);
    assert_eq!(primary.families, EndpointFamilies::Ipv4);
    assert_ne!(primary.scope.view, scope.view);
    assert!(answers.recv().await.is_none());
}

#[tokio::test]
async fn tokio_membership_keeps_both_families_until_a_name_error_is_corroborated() {
    let dns = DnsFixture::new(LookupIpStrategy::Ipv6AndIpv4, true).await;
    let mut table = Membership::new(AddressFamily::Any, None).unwrap();
    let mut query = endpoint_query("infer");
    let mut answers = poll_answers(dns.resolver.resolve_endpoints(query.clone()));
    let (a, aaaa) = dns.address_queries("infer.first.test.").await;
    let id = table.begin(EndpointFamilies::Both, None);
    dns.answer(a, ResponseCode::NoError, true).await;
    let initial = next(&mut answers).await;
    let scope = initial.scope.clone();
    assert_eq!(
        table.observe(id, Instant::now(), Ok(initial)),
        Publication::Published
    );
    assert_eq!(table.members().len(), 1);
    dns.record(aaaa, 30, RData::AAAA(AAAA("2001:db8::1".parse().unwrap())))
        .await;
    let ipv6 = next(&mut answers).await;
    table.observe(id, Instant::now(), Ok(ipv6));
    assert!(table.finish(id).unwrap().retry.is_none());
    let initial = table.members().to_vec();
    assert_eq!(initial.len(), 2);

    for code in [ResponseCode::ServFail, ResponseCode::NoError] {
        query.selection = table.selection();
        let mut answers = poll_answers(dns.resolver.resolve_endpoints(query.clone()));
        let (a, aaaa) = dns.address_queries("infer.first.test.").await;
        let id = table.begin(EndpointFamilies::Both, None);
        dns.answer(aaaa, ResponseCode::NXDomain, false).await;
        let nx = next(&mut answers).await;
        assert_eq!(
            table.observe(id, Instant::now(), Ok(nx)),
            Publication::Pending
        );
        assert_eq!(table.members(), initial);
        dns.answer(a, code, false).await;
        let other = next(&mut answers).await;
        table.observe(id, Instant::now(), Ok(other));
        let result = table.finish(id).unwrap();
        if code == ResponseCode::ServFail {
            assert_eq!(result.retry, Some(EndpointFamilies::Both));
            assert!(
                matches!(result.failure, Some(AioductError::Other(source)) if source.is::<NetError>())
            );
            assert_eq!(table.members(), initial);
        } else {
            assert!(result.retry.is_none());
            assert!(table.members().is_empty());
            assert_eq!(table.selection(), EndpointSelection::Pinned(scope.clone()));
        }
    }
}
