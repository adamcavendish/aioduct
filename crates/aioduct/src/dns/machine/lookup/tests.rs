use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::EndpointDiscoveryErrorKind;
use crate::core::time::{MonoTime, UnixTime};
use crate::dns::addr_select::{AddressSelectionPolicy, SourceAddressInfo, SourceMobility};
use crate::dns::cache::{
    CacheEntry, CacheEntryMeta, CacheKey, CacheScope, DnsCache, DnsCacheConfig, NegativeEntryInput,
    NegativeKind, PositiveEntryInput,
};
use crate::dns::config::{
    CurrentSystemConfig, DnsConfig, DnssecPolicy, DnssecTrustAnchor, DomainRoute, LookupSource,
    MdnsPolicy, NameServer, NameServerProtocol, SystemConfigSnapshot, parse_doh_endpoint_url,
};
use crate::dns::dnssec::MockDnssecCrypto;
use crate::dns::hosts::HostsTable;
use crate::dns::machine::exchange::{QueryTransport, QueryTransportKind, SeededDnsRng};
use crate::dns::mdns::MDNS_IPV4_ADDR;
use crate::dns::servers::ServerTracker;
use crate::dns::wire::{
    DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnsClass, DnskeyRecord, DsRecord,
    Header, Message, Name, NsecRecord, Opcode, Rcode, Rdata, Record, RecordType, RrsigRecord,
    SoaRecord, WireMode, decode_message, encode_message, encode_rrsig_signed_data,
};
use crate::dns::{DnsError, DnssecValidationKind};
use crate::endpoint_discovery::membership::{Membership, Publication};
use crate::endpoint_discovery::types::{
    EndpointFamilies, EndpointOutcome, EndpointQuery, EndpointScope, EndpointSelection,
    EndpointView, ResolveRequest,
};
use crate::{AddressFamily, AioductError};

// ── Compile-time thread-safety contract ──────────────────────────────────────

const _: fn() = || {
    fn assert_send_static<T: Send + 'static>() {}
    assert_send_static::<LookupMachine>();
    assert_send_static::<LookupMachineConfig>();
    assert_send_static::<LookupMode>();
    assert_send_static::<LookupEndpointAnswer>();
    assert_send_static::<LookupServiceBindingAnswer>();
    assert_send_static::<LookupAction>();
    assert_send_static::<LookupResult>();
    assert_send_static::<ExchangeId>();
    assert_send_static::<RouteProbeId>();
    assert_send_static::<DnssecPolicy>();
    assert_send_static::<IdentityAddressSorter>();
};

// ── Deterministic zero-socket test harness ───────────────────────────────────

pub(super) fn resolve_mode(request: ResolveRequest) -> LookupMode {
    assert_eq!(request.timeout, None);
    LookupMode::Resolve {
        host: request.host,
        port: request.port,
        address_family: request.address_family,
    }
}

fn endpoints_mode(query: EndpointQuery) -> LookupMode {
    assert_eq!(query.timeout, None);
    LookupMode::Endpoints {
        host: query.host,
        port: query.port,
        address_family: query.address_family,
        selection: query.selection,
    }
}

#[derive(Debug)]
struct SentQuery {
    id: ExchangeId,
    server: NameServer,
    transport: QueryTransport,
    message: Message,
    deadline: MonoTime,
}

impl SentQuery {
    fn qname(&self) -> &Name {
        &self.message.questions[0].qname
    }

    fn qtype(&self) -> RecordType {
        self.message.questions[0].qtype
    }
}

struct TestEnv {
    cache: DnsCache,
    tracker: ServerTracker,
    rng: SeededDnsRng,
    now: MonoTime,
    wall_now: UnixTime,
    snapshot: SystemConfigSnapshot,
    view: EndpointView,
    generation: u64,
    machine_config: LookupMachineConfig,
}

impl TestEnv {
    fn new(trust_negatives: bool) -> Self {
        let mut snapshot = SystemConfigSnapshot::default();
        snapshot.config.name_servers = vec![
            NameServer::udp("192.0.2.53:53".parse().unwrap())
                .unwrap()
                .with_trust_negative_responses(trust_negatives),
        ];
        snapshot.config.options.attempts = 1;
        snapshot.config.options.timeout = Duration::from_secs(5);
        Self {
            cache: DnsCache::new(DnsCacheConfig::default().with_max_entries(0)),
            tracker: ServerTracker::new(),
            rng: SeededDnsRng::new(0x5eed_cafe_1234_5678),
            now: MonoTime::ZERO,
            wall_now: UnixTime::from_secs(1_700_000_000),
            snapshot,
            view: EndpointView::new(),
            generation: 0,
            machine_config: LookupMachineConfig::default(),
        }
    }

    fn advance(&mut self, delta: Duration) {
        self.now = self.now.plus(delta);
        self.wall_now = self.wall_now.checked_add(delta).unwrap_or(UnixTime::MAX);
    }

    fn with_search(mut self, search: &[&str]) -> Self {
        self.snapshot.config.search = search.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    fn with_ndots(mut self, ndots: u8) -> Self {
        self.snapshot.config.options.ndots = ndots;
        self
    }

    fn with_no_aaaa(mut self, no_aaaa: bool) -> Self {
        self.snapshot.config.options.no_aaaa = no_aaaa;
        self
    }

    fn with_hosts(mut self, hosts_text: &str) -> Self {
        self.snapshot.hosts = HostsTable::parse(hosts_text);
        self
    }

    fn with_lookup_order(mut self, order: Vec<LookupSource>) -> Self {
        self.snapshot.config.options.lookup_order = order;
        self
    }

    fn with_cache_config(mut self, cfg: DnsCacheConfig) -> Self {
        self.cache = DnsCache::with_generation(cfg, self.generation);
        self
    }

    fn with_route(mut self, route: DomainRoute) -> Self {
        self.snapshot.config.domain_routes.push(route);
        self
    }

    fn with_servers(mut self, servers: Vec<NameServer>) -> Self {
        self.snapshot.config.name_servers = servers;
        self
    }

    fn with_address_sorter(mut self, sorter: Arc<dyn AddressSorter>) -> Self {
        self.machine_config = self.machine_config.with_address_sorter(sorter);
        self
    }

    fn with_address_selection(mut self, enabled: bool) -> Self {
        self.snapshot.config.address_selection = enabled;
        self
    }

    fn with_address_selection_policy(mut self, policy: AddressSelectionPolicy) -> Self {
        self.snapshot.config.address_selection_policy = policy;
        self
    }

    fn complete_route_probe(
        &mut self,
        machine: &mut LookupMachine,
        actions: Vec<LookupAction>,
        sources_fn: impl Fn(SocketAddr) -> Option<SourceAddressInfo>,
    ) -> Vec<LookupAction> {
        assert_eq!(
            actions.len(),
            1,
            "expected a single ProbeRoutes action, got {actions:?}"
        );
        let LookupAction::ProbeRoutes { id, destinations } = &actions[0] else {
            panic!("expected ProbeRoutes, got {:?}", actions[0]);
        };
        let sources: Vec<Option<SourceAddressInfo>> =
            destinations.iter().map(|&dst| sources_fn(dst)).collect();
        self.deliver_route_probed(machine, *id, &sources)
    }

    fn deliver_route_probed(
        &mut self,
        machine: &mut LookupMachine,
        id: RouteProbeId,
        sources: &[Option<SourceAddressInfo>],
    ) -> Vec<LookupAction> {
        machine.handle_event(
            LookupEvent::RouteProbed {
                id,
                sources,
                now: LookupTime::same(self.now),
            },
            &mut self.cache,
            &mut self.tracker,
            &mut self.rng,
            self.wall_now,
        );
        drain_actions(machine)
    }

    fn rotate_topology(&mut self, new_servers: Vec<NameServer>) {
        self.snapshot.config.name_servers = new_servers;
        self.view = EndpointView::new();
        self.generation += 1;
    }

    fn current(&self) -> CurrentSystemConfig {
        CurrentSystemConfig {
            snapshot: Arc::new(self.snapshot.clone()),
            view: self.view.clone(),
            generation: self.generation,
        }
    }

    fn start_endpoints(&mut self, query: EndpointQuery) -> (LookupMachine, Vec<LookupAction>) {
        self.start_endpoints_with_deadline(query, None)
    }

    fn start_endpoints_with_deadline(
        &mut self,
        query: EndpointQuery,
        deadline: Option<MonoTime>,
    ) -> (LookupMachine, Vec<LookupAction>) {
        let mut machine = LookupMachine::new(
            endpoints_mode(query),
            deadline,
            self.current(),
            self.machine_config.clone(),
        );
        machine.start(
            &mut self.cache,
            &mut self.tracker,
            &mut self.rng,
            LookupTime::same(self.now),
            self.wall_now,
        );
        let actions = drain_actions(&mut machine);
        (machine, actions)
    }

    fn start_resolve(&mut self, request: ResolveRequest) -> (LookupMachine, Vec<LookupAction>) {
        self.start_resolve_with_deadline(request, None)
    }

    fn start_resolve_with_deadline(
        &mut self,
        request: ResolveRequest,
        deadline: Option<MonoTime>,
    ) -> (LookupMachine, Vec<LookupAction>) {
        let mut machine = LookupMachine::new(
            resolve_mode(request),
            deadline,
            self.current(),
            self.machine_config.clone(),
        );
        machine.start(
            &mut self.cache,
            &mut self.tracker,
            &mut self.rng,
            LookupTime::same(self.now),
            self.wall_now,
        );
        let actions = drain_actions(&mut machine);
        (machine, actions)
    }

    fn respond(
        &mut self,
        machine: &mut LookupMachine,
        sent: &SentQuery,
        rcode: Rcode,
        answers: Vec<Record>,
        authorities: Vec<Record>,
    ) -> Vec<LookupAction> {
        let packet = encode_reply(&sent.message, rcode, false, answers, authorities);
        self.deliver_raw(
            machine,
            sent.id,
            sent.server.addr,
            sent.transport.kind(),
            &packet,
        )
    }

    fn respond_truncated(
        &mut self,
        machine: &mut LookupMachine,
        sent: &SentQuery,
    ) -> Vec<LookupAction> {
        let packet = encode_reply(&sent.message, Rcode::NoError, true, Vec::new(), Vec::new());
        self.deliver_raw(
            machine,
            sent.id,
            sent.server.addr,
            sent.transport.kind(),
            &packet,
        )
    }

    fn deliver_raw(
        &mut self,
        machine: &mut LookupMachine,
        id: ExchangeId,
        from: SocketAddr,
        transport: QueryTransportKind,
        packet: &[u8],
    ) -> Vec<LookupAction> {
        machine.handle_event(
            LookupEvent::ExchangeResponse {
                id,
                from,
                transport,
                packet,
                now: LookupTime::same(self.now),
            },
            &mut self.cache,
            &mut self.tracker,
            &mut self.rng,
            self.wall_now,
        );
        drain_actions(machine)
    }

    fn timeout(&mut self, machine: &mut LookupMachine, id: ExchangeId) -> Vec<LookupAction> {
        machine.handle_event(
            LookupEvent::ExchangeTimeout {
                id,
                now: LookupTime::same(self.now),
            },
            &mut self.cache,
            &mut self.tracker,
            &mut self.rng,
            self.wall_now,
        );
        drain_actions(machine)
    }

    fn expire_deadline(&mut self, machine: &mut LookupMachine) -> Vec<LookupAction> {
        machine.handle_event(
            LookupEvent::DeadlineExpired { now: self.now },
            &mut self.cache,
            &mut self.tracker,
            &mut self.rng,
            self.wall_now,
        );
        drain_actions(machine)
    }
}

fn drain_actions(machine: &mut LookupMachine) -> Vec<LookupAction> {
    let mut actions = Vec::new();
    while let Some(action) = machine.poll_action() {
        actions.push(action);
    }
    actions
}

fn decode_sent_queries(actions: Vec<LookupAction>) -> Vec<SentQuery> {
    actions
        .into_iter()
        .map(|action| match action {
            LookupAction::SendQuery {
                id,
                server,
                transport,
                packet,
                deadline,
            } => SentQuery {
                id,
                server,
                transport,
                message: decode_message(&packet, WireMode::Unicast).unwrap(),
                deadline,
            },
            other => panic!("expected SendQuery, got {other:?}"),
        })
        .collect()
}

fn take_single_query(actions: Vec<LookupAction>) -> SentQuery {
    let mut queries = decode_sent_queries(actions);
    assert_eq!(queries.len(), 1, "expected 1 query, got {queries:?}");
    queries.remove(0)
}

fn take_dual_queries(actions: Vec<LookupAction>, expected_host: &str) -> (SentQuery, SentQuery) {
    let mut queries = decode_sent_queries(actions);
    assert_eq!(queries.len(), 2, "expected 2 queries, got {queries:?}");
    let expected = Name::from_ascii(expected_host).unwrap();
    for q in &queries {
        assert_eq!(q.qname(), &expected);
    }
    let second = queries.pop().unwrap();
    let first = queries.pop().unwrap();
    if first.qtype() == RecordType::A {
        assert_eq!(second.qtype(), RecordType::Aaaa);
        (first, second)
    } else {
        assert_eq!(first.qtype(), RecordType::Aaaa);
        assert_eq!(second.qtype(), RecordType::A);
        (second, first)
    }
}

fn expect_finish_addresses(actions: Vec<LookupAction>) -> Result<Vec<SocketAddr>, AioductError> {
    assert_eq!(actions.len(), 1, "expected single Finish, got {actions:?}");
    match actions.into_iter().next().unwrap() {
        LookupAction::Finish(LookupResult::Addresses(res)) => res,
        other => panic!("expected Finish(Addresses), got {other:?}"),
    }
}

fn expect_finish_endpoints_err(actions: Vec<LookupAction>) -> AioductError {
    assert_eq!(
        actions.len(),
        1,
        "expected single Finish(Err), got {actions:?}"
    );
    match actions.into_iter().next().unwrap() {
        LookupAction::Finish(LookupResult::Endpoints(Err(err))) => err,
        other => panic!("expected Finish(Endpoints(Err)), got {other:?}"),
    }
}

fn expect_single_answer_and_finish(actions: Vec<LookupAction>) -> LookupEndpointAnswer {
    assert_eq!(
        actions.len(),
        2,
        "expected [EmitAnswer, Finish(Ok)], got {actions:?}"
    );
    let mut iter = actions.into_iter();
    let answer = match iter.next().unwrap() {
        LookupAction::EmitAnswer(answer) => answer,
        other => panic!("expected EmitAnswer, got {other:?}"),
    };
    match iter.next().unwrap() {
        LookupAction::Finish(LookupResult::Endpoints(Ok(()))) => answer,
        other => panic!("expected Finish(Endpoints(Ok(()))), got {other:?}"),
    }
}

fn expect_single_answer(actions: Vec<LookupAction>) -> LookupEndpointAnswer {
    assert_eq!(
        actions.len(),
        1,
        "expected single EmitAnswer, got {actions:?}"
    );
    match actions.into_iter().next().unwrap() {
        LookupAction::EmitAnswer(answer) => answer,
        other => panic!("expected EmitAnswer, got {other:?}"),
    }
}

fn endpoint_query(host: &str) -> EndpointQuery {
    EndpointQuery {
        host: host.to_owned(),
        port: 8443,
        address_family: AddressFamily::Any,
        selection: EndpointSelection::Initial,
        timeout: None,
    }
}

fn name(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn a_rr(owner: &str, ttl: u32, ip: &str) -> Record {
    Record::new(
        name(owner),
        DnsClass::In,
        ttl,
        Rdata::A(ip.parse::<Ipv4Addr>().unwrap()),
    )
}

fn aaaa_rr(owner: &str, ttl: u32, ip: &str) -> Record {
    Record::new(
        name(owner),
        DnsClass::In,
        ttl,
        Rdata::Aaaa(ip.parse::<Ipv6Addr>().unwrap()),
    )
}

fn cname_rr(owner: &str, ttl: u32, target: &str) -> Record {
    Record::new(name(owner), DnsClass::In, ttl, Rdata::Cname(name(target)))
}

fn soa_rr(zone: &str, ttl: u32, minimum: u32) -> Record {
    soa_rr_class(zone, DnsClass::In, ttl, minimum)
}

fn soa_rr_class(zone: &str, class: DnsClass, ttl: u32, minimum: u32) -> Record {
    let z = name(zone);
    Record::new(
        z.clone(),
        class,
        ttl,
        Rdata::Soa(SoaRecord {
            mname: z.clone(),
            rname: z,
            serial: 1,
            refresh: 30,
            retry: 30,
            expire: 30,
            minimum,
        }),
    )
}

fn unknown_rr(owner: &str, rtype: RecordType, ttl: u32) -> Record {
    Record::new(
        name(owner),
        DnsClass::In,
        ttl,
        Rdata::Unknown {
            rtype,
            data: vec![1, 2, 3],
        },
    )
}

fn encode_reply(
    query: &Message,
    rcode: Rcode,
    tc: bool,
    answers: Vec<Record>,
    authorities: Vec<Record>,
) -> Vec<u8> {
    let mut header = Header::new_query(query.header.id);
    header.qr = true;
    header.opcode = Opcode::Query;
    header.aa = true;
    header.tc = tc;
    header.rd = query.header.rd;
    header.ra = true;
    header.rcode = rcode;
    let message = Message {
        header,
        questions: query.questions.clone(),
        answers,
        authorities,
        additionals: Vec::new(),
        edns: None,
    };
    encode_message(&message, WireMode::Unicast).unwrap()
}

// ── Tests: IP literals, .onion., .localhost., lookup_order ───────────────────

#[test]
fn ip_literals_short_circuit_without_dns_and_respect_family_and_pinned_view() {
    let mut env = TestEnv::new(true);

    // Ordinary mode: IPv4, IPv6, bracketed IPv6, and IPv4-mapped IPv6.
    let (_, a) = env.start_resolve(ResolveRequest::new("192.0.2.10", 443));
    assert_eq!(
        expect_finish_addresses(a).unwrap(),
        vec!["192.0.2.10:443".parse().unwrap()]
    );

    let (_, a) = env.start_resolve(ResolveRequest::new("[2001:db8::1]", 443));
    assert_eq!(
        expect_finish_addresses(a).unwrap(),
        vec!["[2001:db8::1]:443".parse().unwrap()]
    );

    let (_, a) = env.start_resolve(
        ResolveRequest::new("::ffff:192.0.2.1", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    assert_eq!(
        expect_finish_addresses(a).unwrap(),
        vec!["192.0.2.1:443".parse().unwrap()]
    );

    // Family mismatch fails without DNS queries.
    let (_, a) = env.start_resolve(
        ResolveRequest::new("192.0.2.10", 443).with_address_family(AddressFamily::Ipv6Only),
    );
    assert!(matches!(
        expect_finish_addresses(a).unwrap_err(),
        AioductError::Io(err) if err.kind() == io::ErrorKind::AddrNotAvailable
    ));

    // Endpoints mode: Initial resolves cleanly with fqdn == None.
    let (_, a) = env.start_endpoints(endpoint_query("192.0.2.10"));
    let ans = expect_single_answer_and_finish(a);
    assert_eq!(ans.scope.fqdn, None);
    assert_eq!(ans.scope.view, env.view);
    assert_eq!(ans.scope.families, EndpointFamilies::Both);
    assert_eq!(ans.families, EndpointFamilies::Both);
    assert!(
        matches!(ans.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["192.0.2.10:8443".parse().unwrap()])
    );

    // Endpoints mode: Pinned with different view MUST fail with AddrNotAvailable.
    let stale_scope = EndpointScope {
        fqdn: None,
        view: EndpointView::new(),
        families: EndpointFamilies::Both,
    };
    let mut pinned = endpoint_query("192.0.2.10");
    pinned.selection = EndpointSelection::Pinned(stale_scope);
    let (_, a) = env.start_endpoints(pinned);
    let err = expect_finish_endpoints_err(a);
    assert!(matches!(err, AioductError::Io(io) if io.kind() == io::ErrorKind::AddrNotAvailable));

    // Endpoints mode: Pinned with same view and fqdn == Some(...) is unavailable for IP literal.
    let wrong_fqdn_scope = EndpointScope {
        fqdn: Some("example.test.".to_owned()),
        view: env.view.clone(),
        families: EndpointFamilies::Both,
    };
    let mut pinned_wrong_fqdn = endpoint_query("192.0.2.10");
    pinned_wrong_fqdn.selection = EndpointSelection::Pinned(wrong_fqdn_scope);
    let (_, a) = env.start_endpoints(pinned_wrong_fqdn);
    let err = expect_finish_endpoints_err(a);
    assert!(matches!(err, AioductError::Io(io) if io.kind() == io::ErrorKind::AddrNotAvailable));

    // Endpoints mode: Pinned with same view and fqdn == None succeeds.
    let valid_scope = EndpointScope {
        fqdn: None,
        view: env.view.clone(),
        families: EndpointFamilies::Both,
    };
    let mut pinned_ok = endpoint_query("192.0.2.10");
    pinned_ok.address_family = AddressFamily::Ipv4Only;
    pinned_ok.selection = EndpointSelection::Pinned(valid_scope);
    let (_, a) = env.start_endpoints(pinned_ok);
    let ans = expect_single_answer_and_finish(a);
    assert_eq!(ans.scope.families, EndpointFamilies::Both);
    assert_eq!(ans.families, EndpointFamilies::Ipv4);

    // IPv4-mapped IPv6 literal under Pinned(Ipv4) with AddressFamily::Any canonicalizes to IPv4.
    let v4_pinned_scope = EndpointScope {
        fqdn: None,
        view: env.view.clone(),
        families: EndpointFamilies::Ipv4,
    };
    let mut mapped_v4_pinned = endpoint_query("::ffff:192.0.2.1");
    mapped_v4_pinned.address_family = AddressFamily::Any;
    mapped_v4_pinned.selection = EndpointSelection::Pinned(v4_pinned_scope);
    let (_, a) = env.start_endpoints(mapped_v4_pinned);
    let ans = expect_single_answer_and_finish(a);
    assert_eq!(ans.scope.families, EndpointFamilies::Ipv4);
    assert_eq!(ans.families, EndpointFamilies::Ipv4);
    assert!(
        matches!(ans.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["192.0.2.1:8443".parse().unwrap()])
    );

    // IPv4-mapped IPv6 literal under Pinned(Ipv6) with AddressFamily::Any fails cleanly.
    let v6_pinned_scope = EndpointScope {
        fqdn: None,
        view: env.view.clone(),
        families: EndpointFamilies::Ipv6,
    };
    let mut mapped_v6_pinned = endpoint_query("::ffff:192.0.2.1");
    mapped_v6_pinned.address_family = AddressFamily::Any;
    mapped_v6_pinned.selection = EndpointSelection::Pinned(v6_pinned_scope);
    let (_, a) = env.start_endpoints(mapped_v6_pinned);
    let err = expect_finish_endpoints_err(a);
    assert!(matches!(err, AioductError::Io(io) if io.kind() == io::ErrorKind::AddrNotAvailable));
}

#[test]
fn onion_domains_never_touch_wire_directly_via_search_or_via_cname() {
    //= references/rfc/rfc7686.txt#section-2
    //= type=test
    //# Applications that do not implement the Tor
    //# protocol SHOULD generate an error upon the use of .onion and
    //# SHOULD NOT perform a DNS lookup.
    let mut env = TestEnv::new(true).with_search(&["corp.test"]).with_ndots(5);
    let v3_onion = format!("{}.onion", "a".repeat(56));

    for host in [
        "onion",
        "onion.",
        "example.onion",
        "SUB.EXAMPLE.ONION.",
        v3_onion.as_str(),
    ] {
        let (m, actions) = env.start_resolve(ResolveRequest::new(host, 443));
        assert!(m.is_complete());
        let err = expect_finish_addresses(actions).unwrap_err();
        assert!(
            matches!(err, AioductError::Io(ref io) if io.kind() == io::ErrorKind::AddrNotAvailable),
            "ordinary lookup for {host} should fail without wire queries: {err:?}"
        );

        let (m, actions) = env.start_endpoints(endpoint_query(host));
        assert!(m.is_complete());
        let err = expect_finish_endpoints_err(actions);
        assert!(
            matches!(err, AioductError::Io(ref io) if io.kind() == io::ErrorKind::AddrNotAvailable),
            "endpoint lookup for {host} should fail without wire queries: {err:?}"
        );
    }

    // Search suffix `onion` must never emit a wire query for `hidden.onion.`.
    let mut env_search_onion = TestEnv::new(true).with_search(&["onion"]);
    let mut q = endpoint_query("hidden");
    q.address_family = AddressFamily::Ipv4Only;
    let (_m, actions) = env_search_onion.start_endpoints(q);
    // `hidden.onion.` fails without touching the wire; advances immediately to `hidden.`.
    let sent = take_single_query(actions);
    assert_eq!(sent.qname(), &name("hidden."));

    // CNAME target pointing into `.onion.` must fail without querying `.onion.` upstream.
    let mut env_cname = TestEnv::new(true);
    let mut q = endpoint_query("alias.test.");
    q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env_cname.start_endpoints(q);
    let sent = take_single_query(actions);
    let actions = env_cname.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![cname_rr("alias.test.", 60, "secret.onion.")],
        Vec::new(),
    );
    let answer = expect_single_answer_and_finish(actions);
    assert!(matches!(
        answer.outcome,
        EndpointOutcome::Failed(AioductError::Io(io)) if io.kind() == io::ErrorKind::AddrNotAvailable
    ));
}

#[test]
fn localhost_honors_hosts_override_and_resolves_loopback_without_upstream_dns() {
    //= references/rfc/rfc6761.txt#section-6.3
    //= type=test
    //# Name resolution APIs and libraries SHOULD recognize localhost
    //# names as special and SHOULD always return the IP loopback address
    //# for address queries and negative responses for all other query
    //# types.  Name resolution APIs SHOULD NOT send queries for
    //# localhost names to their configured caching DNS server(s).
    let mut env = TestEnv::new(true).with_search(&["corp.test"]).with_ndots(5);

    // Without hosts override, localhost and *.localhost resolve locally to loopback.
    for host in ["localhost", "LOCALHOST.", "api.localhost", "a.b.localhost."] {
        let (mut m, actions) = env.start_resolve(
            ResolveRequest::new(host, 8080).with_address_family(AddressFamily::PreferIpv4),
        );
        let actions = env.complete_route_probe(&mut m, actions, |dst| {
            Some(SourceAddressInfo::from_ip(dst.ip()))
        });
        assert_eq!(
            expect_finish_addresses(actions).unwrap(),
            vec![
                "127.0.0.1:8080".parse().unwrap(),
                "[::1]:8080".parse().unwrap(),
            ]
        );
    }

    // `no_aaaa` suppresses ::1 for `.localhost.` and rejects Ipv6Only.
    let mut env_no_aaaa = TestEnv::new(true).with_no_aaaa(true);
    let (_, actions) = env_no_aaaa.start_endpoints(endpoint_query("sub.localhost"));
    let ans = expect_single_answer_and_finish(actions);
    assert_eq!(ans.scope.fqdn.as_deref(), Some("sub.localhost."));
    assert_eq!(ans.scope.families, EndpointFamilies::Ipv4);
    assert_eq!(ans.families, EndpointFamilies::Ipv4);
    assert!(
        matches!(ans.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["127.0.0.1:8443".parse().unwrap()])
    );

    let mut ipv6_q = endpoint_query("localhost");
    ipv6_q.address_family = AddressFamily::Ipv6Only;
    let (_, actions) = env_no_aaaa.start_endpoints(ipv6_q);
    assert!(matches!(
        expect_finish_endpoints_err(actions),
        AioductError::Io(io) if io.kind() == io::ErrorKind::AddrNotAvailable
    ));

    // HostsTable override takes precedence when `Files` is configured (even in `[Dns, Files]`).
    let mut env_override = TestEnv::new(true)
        .with_hosts("127.0.0.42 localhost\n127.0.0.99 app.localhost\n")
        .with_lookup_order(vec![LookupSource::Dns, LookupSource::Files]);
    let (_, actions) = env_override.start_resolve(ResolveRequest::new("app.localhost", 8080));
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["127.0.0.99:8080".parse().unwrap()]
    );

    // When `Files` is NOT in `lookup_order`, hosts override is ignored and loopback is returned.
    let mut env_dns_only = TestEnv::new(true)
        .with_hosts("127.0.0.42 localhost\n")
        .with_lookup_order(vec![LookupSource::Dns]);
    let (_, actions) = env_dns_only.start_resolve(
        ResolveRequest::new("localhost", 8080).with_address_family(AddressFamily::Ipv4Only),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["127.0.0.1:8080".parse().unwrap()]
    );

    // CNAME target pointing into `.localhost.` resolves locally without upstream query.
    let mut env_cname = TestEnv::new(true);
    let mut q = endpoint_query("alias.test.");
    q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env_cname.start_endpoints(q);
    let sent = take_single_query(actions);
    let actions = env_cname.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![cname_rr("alias.test.", 7, "svc.localhost.")],
        Vec::new(),
    );
    let ans = expect_single_answer_and_finish(actions);
    assert_eq!(ans.scope.fqdn.as_deref(), Some("alias.test."));
    assert_eq!(
        ans.valid_until,
        Some(env_cname.now.plus(Duration::from_secs(7)))
    );
    assert!(
        matches!(ans.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["127.0.0.1:8443".parse().unwrap()])
    );
}

#[test]
fn lookup_order_honors_files_and_dns_permutations() {
    let hosts = "10.0.0.5 app.example\n";

    // 1. `[Files, Dns]`: hits hosts without DNS; falls through to DNS on miss.
    let mut env = TestEnv::new(true)
        .with_hosts(hosts)
        .with_lookup_order(vec![LookupSource::Files, LookupSource::Dns]);
    let (_, actions) = env.start_resolve(ResolveRequest::new("app.example", 80));
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["10.0.0.5:80".parse().unwrap()]
    );

    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("other.example.", 80).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    assert_eq!(sent.qname(), &name("other.example."));
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![a_rr("other.example.", 30, "192.0.2.7")],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["192.0.2.7:80".parse().unwrap()]
    );

    // 2. `[Dns, Files]`: DNS wins when it succeeds; falls back to hosts when DNS fails.
    let mut env = TestEnv::new(true)
        .with_hosts(hosts)
        .with_lookup_order(vec![LookupSource::Dns, LookupSource::Files]);
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("app.example.", 80).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![a_rr("app.example.", 30, "198.51.100.1")],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["198.51.100.1:80".parse().unwrap()]
    );

    // `[Dns, Files]` fallback on NXDOMAIN in endpoints mode: no duplicate family answers!
    let mut q = endpoint_query("app.example.");
    q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env.start_endpoints(q);
    let sent = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NxDomain,
        Vec::new(),
        vec![soa_rr("example.", 30, 30)],
    );
    let ans = expect_single_answer_and_finish(actions);
    assert_eq!(ans.scope.fqdn.as_deref(), Some("app.example."));
    assert!(
        matches!(ans.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["10.0.0.5:8443".parse().unwrap()])
    );

    // 3. `[Files]`: resolves hits, fails on miss with zero DNS packets.
    let mut env = TestEnv::new(true)
        .with_hosts(hosts)
        .with_lookup_order(vec![LookupSource::Files]);
    let (_, actions) = env.start_resolve(ResolveRequest::new("app.example", 80));
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["10.0.0.5:80".parse().unwrap()]
    );
    let (_, actions) = env.start_resolve(ResolveRequest::new("missing.example", 80));
    let miss = expect_finish_addresses(actions).unwrap_err();
    assert!(matches!(
        miss,
        AioductError::Io(ref io) if io.kind() == io::ErrorKind::AddrNotAvailable
    ));
    assert!(miss.is_dns(), "static hosts miss must satisfy is_dns()");

    // 4. `[Dns]`: skips hosts completely and sends DNS query.
    let mut env = TestEnv::new(true)
        .with_hosts(hosts)
        .with_lookup_order(vec![LookupSource::Dns]);
    let (_, actions) = env.start_resolve(
        ResolveRequest::new("app.example.", 80).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    assert_eq!(sent.qname(), &name("app.example."));
}

// ── Tests: Discovery, search, selection, CNAME, negatives ──────────────────

#[test]
fn endpoint_resolution_returns_first_family_and_pins_selected_search_name() {
    let mut env = TestEnv::new(true).with_search(&["first.test.", "second.test."]);
    let mut query = endpoint_query("infer");
    let (mut machine, actions) = env.start_endpoints(query.clone());
    let (a, aaaa) = take_dual_queries(actions, "infer.first.test.");

    let actions = env.respond(
        &mut machine,
        &a,
        Rcode::NoError,
        vec![a_rr("infer.first.test.", 30, "192.0.2.80")],
        Vec::new(),
    );
    let ipv4 = expect_single_answer(actions);
    assert_eq!(ipv4.families, EndpointFamilies::Ipv4);
    assert_eq!(ipv4.scope.families, EndpointFamilies::Both);
    assert_eq!(ipv4.scope.fqdn.as_deref(), Some("infer.first.test."));
    assert_eq!(
        ipv4.valid_until,
        Some(env.now.plus(Duration::from_secs(30)))
    );
    assert!(
        matches!(ipv4.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["192.0.2.80:8443".parse().unwrap()])
    );

    let actions = env.respond(
        &mut machine,
        &aaaa,
        Rcode::NoError,
        Vec::new(),
        vec![soa_rr("first.test.", 30, 30)],
    );
    let negative = expect_single_answer_and_finish(actions);
    assert_eq!(negative.scope, ipv4.scope);
    assert_eq!(negative.families, EndpointFamilies::Ipv6);
    assert!(matches!(negative.outcome, EndpointOutcome::NoData));
    assert_eq!(
        negative.valid_until,
        Some(env.now.plus(Duration::from_secs(30)))
    );
    assert!(machine.is_complete());

    // Partial IPv4 refresh preserves scope.families == Both and queries only A.
    query.selection = EndpointSelection::Refresh(ipv4.scope.clone());
    query.address_family = AddressFamily::Ipv4Only;
    let (mut refresh, actions) = env.start_endpoints(query);
    let req = take_single_query(actions);
    assert_eq!(req.qname(), &name("infer.first.test."));
    assert_eq!(req.qtype(), RecordType::A);
    let actions = env.respond(
        &mut refresh,
        &req,
        Rcode::NxDomain,
        Vec::new(),
        vec![soa_rr("first.test.", 30, 20)],
    );
    let gone = expect_single_answer_and_finish(actions);
    assert_eq!(gone.scope, ipv4.scope);
    assert_eq!(gone.families, EndpointFamilies::Ipv4);
    assert!(matches!(gone.outcome, EndpointOutcome::NxDomain));
    assert_eq!(
        gone.valid_until,
        Some(env.now.plus(Duration::from_secs(20)))
    );
}

#[test]
fn endpoint_selection_pinned_and_refresh_handle_view_rotation_and_family_intersection() {
    let mut env = TestEnv::new(true).with_search(&["first.test.", "second.test."]);
    let old_scope = EndpointScope {
        fqdn: Some("infer.first.test.".to_owned()),
        view: env.view.clone(),
        families: EndpointFamilies::Both,
    };

    // Pinned with same view and Ipv4Only queries only pinned FQDN and preserves scope.families.
    let mut pinned = endpoint_query("ignored-host");
    pinned.address_family = AddressFamily::Ipv4Only;
    pinned.selection = EndpointSelection::Pinned(old_scope.clone());
    let (mut m, actions) = env.start_endpoints(pinned);
    let req = take_single_query(actions);
    assert_eq!(req.qname(), &name("infer.first.test."));
    assert_eq!(req.qtype(), RecordType::A);
    let actions = env.respond(
        &mut m,
        &req,
        Rcode::NoError,
        vec![a_rr("infer.first.test.", 30, "192.0.2.80")],
        Vec::new(),
    );
    let ans = expect_single_answer_and_finish(actions);
    assert_eq!(ans.scope, old_scope);
    assert_eq!(ans.families, EndpointFamilies::Ipv4);

    // Incompatible family intersection (Ipv6Only refreshing IPv4-only scope) fails immediately.
    let v4_scope = EndpointScope {
        fqdn: Some("infer.first.test.".to_owned()),
        view: env.view.clone(),
        families: EndpointFamilies::Ipv4,
    };
    let mut bad_refresh = endpoint_query("infer");
    bad_refresh.address_family = AddressFamily::Ipv6Only;
    bad_refresh.selection = EndpointSelection::Refresh(v4_scope);
    let (_, actions) = env.start_endpoints(bad_refresh);
    assert!(matches!(
        expect_finish_endpoints_err(actions),
        AioductError::Io(io) if io.kind() == io::ErrorKind::AddrNotAvailable
    ));

    // Rotate topology -> EndpointView changes!
    env.rotate_topology(vec![
        NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap(),
    ]);

    // Pinned against old view fails immediately with zero packets.
    let mut pinned_old = endpoint_query("infer");
    pinned_old.selection = EndpointSelection::Pinned(old_scope.clone());
    let (_, actions) = env.start_endpoints(pinned_old);
    assert!(matches!(
        expect_finish_endpoints_err(actions),
        AioductError::Io(io) if io.kind() == io::ErrorKind::AddrNotAvailable
    ));

    // Refresh against old view performs fresh resolution under the new view.
    let mut refresh_old = endpoint_query("infer");
    refresh_old.address_family = AddressFamily::Ipv4Only;
    refresh_old.selection = EndpointSelection::Refresh(old_scope);
    let (mut m, actions) = env.start_endpoints(refresh_old);
    let req = take_single_query(actions);
    assert_eq!(req.server.addr, "198.51.100.53:53".parse().unwrap());
    assert_eq!(req.qname(), &name("infer.first.test."));
    let actions = env.respond(
        &mut m,
        &req,
        Rcode::NoError,
        vec![a_rr("infer.first.test.", 30, "198.51.100.80")],
        Vec::new(),
    );
    let ans = expect_single_answer_and_finish(actions);
    assert_eq!(ans.scope.view, env.view);
    assert_eq!(ans.scope.families, EndpointFamilies::Ipv4);
}

#[test]
fn endpoint_resolution_does_not_promote_untrusted_negatives_even_when_cached() {
    // (a) Untrusted primary returns NXDOMAIN/NODATA while trusted secondary times out:
    //     fallback untrusted negative yields Failed and MUST NOT be cached, so a
    //     subsequent lookup succeeds once the trusted server recovers.
    let untrusted = NameServer::udp("192.0.2.53:53".parse().unwrap())
        .unwrap()
        .with_trust_negative_responses(false);
    let trusted = NameServer::udp("198.51.100.53:53".parse().unwrap())
        .unwrap()
        .with_trust_negative_responses(true);

    for rcode in [Rcode::NxDomain, Rcode::NoError] {
        let mut env = TestEnv::new(true)
            .with_servers(vec![untrusted.clone(), trusted.clone()])
            .with_cache_config(DnsCacheConfig::default().with_max_entries(32));
        let mut q = endpoint_query("untrusted.test.");
        q.address_family = AddressFamily::Ipv4Only;

        let (mut m, actions) = env.start_endpoints(q.clone());
        let first = take_single_query(actions);
        assert_eq!(first.server, untrusted);
        let actions = env.respond(
            &mut m,
            &first,
            rcode,
            Vec::new(),
            vec![soa_rr("test.", 300, 300)],
        );
        // Untrusted negative continues to trusted secondary.
        let second = take_single_query(actions);
        assert_eq!(second.server, trusted);
        // Trusted secondary transiently times out -> falls back to untrusted negative.
        let actions = env.timeout(&mut m, second.id);
        let ans = expect_single_answer_and_finish(actions);
        assert!(matches!(ans.outcome, EndpointOutcome::Failed(_)));
        assert_eq!(ans.valid_until, None);
        // Untrusted negative MUST NOT have been inserted into DnsCache!
        assert!(env.cache.is_empty());

        // Subsequent lookup after trusted secondary recovers MUST query wire & succeed.
        env.advance(Duration::from_secs(2));
        let (mut m2, actions) = env.start_endpoints(q);
        let retry1 = take_single_query(actions);
        let actions = if retry1.server == untrusted {
            let a = env.respond(
                &mut m2,
                &retry1,
                rcode,
                Vec::new(),
                vec![soa_rr("test.", 300, 300)],
            );
            let retry2 = take_single_query(a);
            assert_eq!(retry2.server, trusted);
            env.respond(
                &mut m2,
                &retry2,
                Rcode::NoError,
                vec![a_rr("untrusted.test.", 30, "192.0.2.88")],
                Vec::new(),
            )
        } else {
            env.respond(
                &mut m2,
                &retry1,
                Rcode::NoError,
                vec![a_rr("untrusted.test.", 30, "192.0.2.88")],
                Vec::new(),
            )
        };
        let recovered = expect_single_answer_and_finish(actions);
        assert!(
            matches!(recovered.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["192.0.2.88:8443".parse().unwrap()])
        );
    }

    // (b) Defense-in-depth: even if an untrusted negative is pre-populated directly in
    //     DnsCache, cache reads still refuse to promote it to NxDomain/NoData.
    let mut env =
        TestEnv::new(true).with_cache_config(DnsCacheConfig::default().with_max_entries(32));
    for kind in [NegativeKind::NxDomain, NegativeKind::NoData] {
        let soa = soa_rr("test.", 60, 60);
        let target = name("preseeded.test.");
        let inserted = env.cache.insert_negative(
            CacheKey::global(target.clone(), RecordType::A),
            NegativeEntryInput {
                kind,
                target_name: &target,
                soa_record: Some(&soa),
                chain_min_ttl: None,
                meta: CacheEntryMeta {
                    responder: untrusted.addr,
                    trust_negative_responses: false,
                    authenticated_data: false,
                },
            },
            env.now,
        );
        assert!(inserted.is_cached());

        let mut q = endpoint_query("preseeded.test.");
        q.address_family = AddressFamily::Ipv4Only;
        let (_m, cached_actions) = env.start_endpoints(q);
        let cached_ans = expect_single_answer_and_finish(cached_actions);
        assert!(matches!(cached_ans.outcome, EndpointOutcome::Failed(_)));
        assert_eq!(cached_ans.valid_until, None);
        env.cache.clear();
    }

    // (c) Caching a trusted negative invalidates any stale cached CNAME for that owner.
    let owner = name("gone.test.");
    let cname_key = CacheKey::global(owner, RecordType::Cname);
    let mut env_stale = TestEnv::new(true).with_cache_config(
        DnsCacheConfig::default()
            .with_max_entries(32)
            .with_stale_grace(Duration::from_secs(60)),
    );
    let _ = env_stale.cache.insert_positive(
        cname_key.clone(),
        PositiveEntryInput {
            records: vec![cname_rr("gone.test.", 5, "old-target.test.")],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: trusted.addr,
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_stale.now,
    );
    env_stale.advance(Duration::from_secs(5));
    let mut q = endpoint_query("gone.test.");
    q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env_stale.start_endpoints(q);
    let sent = take_single_query(actions);
    let actions = env_stale.respond(
        &mut m,
        &sent,
        Rcode::NxDomain,
        Vec::new(),
        vec![soa_rr("test.", 30, 30)],
    );
    let ans = expect_single_answer_and_finish(actions);
    assert!(matches!(ans.outcome, EndpointOutcome::NxDomain));
    // Stale cached CNAME was invalidated by the authoritative negative.
    assert!(
        env_stale
            .cache
            .lookup_stale(&cname_key, env_stale.now)
            .is_none()
    );
}

#[test]
fn endpoint_resolution_accepts_cname_and_expires_with_alias_across_cache_modes() {
    for max_entries in [0, 32] {
        let mut env = TestEnv::new(true)
            .with_cache_config(DnsCacheConfig::default().with_max_entries(max_entries));
        let mut q = endpoint_query("alias.test.");
        q.address_family = AddressFamily::Ipv4Only;
        let (mut m, actions) = env.start_endpoints(q.clone());

        let alias = take_single_query(actions);
        assert_eq!(alias.qname(), &name("alias.test."));
        let actions = env.respond(
            &mut m,
            &alias,
            Rcode::NoError,
            vec![cname_rr("alias.test.", 5, "target.test.")],
            Vec::new(),
        );
        let target = take_single_query(actions);
        assert_eq!(target.qname(), &name("target.test."));
        let actions = env.respond(
            &mut m,
            &target,
            Rcode::NoError,
            vec![a_rr("target.test.", 30, "192.0.2.80")],
            Vec::new(),
        );

        let answer = expect_single_answer_and_finish(actions);
        assert_eq!(answer.scope.fqdn.as_deref(), Some("alias.test."));
        assert_eq!(answer.scope.families, EndpointFamilies::Ipv4);
        assert_eq!(answer.families, EndpointFamilies::Ipv4);
        assert_eq!(
            answer.valid_until,
            Some(env.now.plus(Duration::from_secs(5)))
        );
        assert!(
            matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["192.0.2.80:8443".parse().unwrap()])
        );

        if max_entries > 0 {
            let expected_expiry = env.now.plus(Duration::from_secs(5));
            env.advance(Duration::from_secs(1));
            let (_, cached) = env.start_endpoints(q);
            let cached_answer = expect_single_answer_and_finish(cached);
            assert_eq!(cached_answer.valid_until, Some(expected_expiry));
            assert!(matches!(
                cached_answer.outcome,
                EndpointOutcome::Addresses(_)
            ));
        }
    }
}

#[test]
fn endpoint_resolution_rechecks_alias_when_cname_expires_while_target_remains_cached() {
    let mut env =
        TestEnv::new(true).with_cache_config(DnsCacheConfig::default().with_max_entries(32));

    // Warm cache with `old.test.` (30s TTL).
    let mut warm_q = endpoint_query("old.test.");
    warm_q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env.start_endpoints(warm_q);
    let old = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &old,
        Rcode::NoError,
        vec![a_rr("old.test.", 30, "192.0.2.80")],
        Vec::new(),
    );
    assert!(matches!(
        expect_single_answer_and_finish(actions).outcome,
        EndpointOutcome::Addresses(_)
    ));

    // `alias.test.` points to `old.test.` with 5s TTL; target hits cache immediately!
    let mut alias_q = endpoint_query("alias.test.");
    alias_q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env.start_endpoints(alias_q.clone());
    let alias = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &alias,
        Rcode::NoError,
        vec![cname_rr("alias.test.", 5, "old.test.")],
        Vec::new(),
    );
    let ans1 = expect_single_answer_and_finish(actions);
    assert_eq!(ans1.scope.fqdn.as_deref(), Some("alias.test."));
    assert_eq!(ans1.valid_until, Some(env.now.plus(Duration::from_secs(5))));
    assert!(
        matches!(ans1.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["192.0.2.80:8443".parse().unwrap()])
    );

    // Advance 5s: `alias.test.` CNAME expired while `old.test.` A is still cached for 25s.
    env.advance(Duration::from_secs(5));
    let (mut m, actions) = env.start_endpoints(alias_q);
    let recheck = take_single_query(actions);
    assert_eq!(recheck.qname(), &name("alias.test."));
    let actions = env.respond(
        &mut m,
        &recheck,
        Rcode::NoError,
        vec![cname_rr("alias.test.", 5, "new.test.")],
        Vec::new(),
    );
    let new_req = take_single_query(actions);
    assert_eq!(new_req.qname(), &name("new.test."));
    let actions = env.respond(
        &mut m,
        &new_req,
        Rcode::NoError,
        vec![a_rr("new.test.", 30, "192.0.2.81")],
        Vec::new(),
    );
    let ans2 = expect_single_answer_and_finish(actions);
    assert_eq!(ans2.scope.fqdn.as_deref(), Some("alias.test."));
    assert_eq!(ans2.valid_until, Some(env.now.plus(Duration::from_secs(5))));
    assert!(
        matches!(ans2.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["192.0.2.81:8443".parse().unwrap()])
    );
}

#[test]
fn verified_target_negatives_keep_alias_scope_queried_family_and_clamped_expiry() {
    //= references/rfc/rfc2308.txt#section-2.1
    //= type=test
    //# Where no CNAME records appear, the NXDOMAIN response refers to the
    //# name in the label of the RR in the question section.
    //= references/rfc/rfc2308.txt#section-2.2
    //= type=test
    //# NODATA is indicated by an answer with the RCODE set to NOERROR and no
    //# relevant answers in the answer section.  The authority section will
    //# contain an SOA record, or there will be no NS records there.
    //= references/rfc/rfc2308.txt#section-3
    //= type=test
    //# Name servers authoritative for a zone MUST include the SOA record of
    //# the zone in the authority section of the response when reporting an
    //# NXDOMAIN or indicating that no data of the requested type exists.
    //# This is required so that the response may be cached.
    for (family_policy, expected_qtype, rcode, expected_family, soa_ttl, soa_min, expected_secs) in [
        (
            AddressFamily::Ipv4Only,
            RecordType::A,
            Rcode::NxDomain,
            EndpointFamilies::Ipv4,
            30,
            20,
            5, // Clamped by 5s CNAME hop (< 20s negative TTL).
        ),
        (
            AddressFamily::Ipv6Only,
            RecordType::Aaaa,
            Rcode::NoError,
            EndpointFamilies::Ipv6,
            3,
            30,
            3, // Clamped by 3s negative TTL (< 5s CNAME hop).
        ),
    ] {
        let mut env = TestEnv::new(true);
        let mut q = endpoint_query("alias.test.");
        q.address_family = family_policy;
        let (mut m, actions) = env.start_endpoints(q);

        let hop1 = take_single_query(actions);
        assert_eq!(hop1.qname(), &name("alias.test."));
        assert_eq!(hop1.qtype(), expected_qtype);
        let actions = env.respond(
            &mut m,
            &hop1,
            Rcode::NoError,
            vec![cname_rr("alias.test.", 5, "mid.test.")],
            Vec::new(),
        );
        let hop2 = take_single_query(actions);
        assert_eq!(hop2.qname(), &name("mid.test."));
        let actions = env.respond(
            &mut m,
            &hop2,
            Rcode::NoError,
            vec![cname_rr("mid.test.", 10, "target.other.")],
            Vec::new(),
        );
        let target = take_single_query(actions);
        assert_eq!(target.qname(), &name("target.other."));
        assert_eq!(target.qtype(), expected_qtype);
        let actions = env.respond(
            &mut m,
            &target,
            rcode,
            Vec::new(),
            vec![soa_rr("other.", soa_ttl, soa_min)],
        );

        let answer = expect_single_answer_and_finish(actions);
        assert_eq!(answer.scope.fqdn.as_deref(), Some("alias.test."));
        assert_eq!(answer.scope.families, expected_family);
        assert_eq!(answer.families, expected_family);
        assert_eq!(
            answer.valid_until,
            Some(env.now.plus(Duration::from_secs(expected_secs)))
        );
        assert!(matches!(
            (rcode, answer.outcome),
            (Rcode::NxDomain, EndpointOutcome::NxDomain)
                | (Rcode::NoError, EndpointOutcome::NoData)
        ));
    }
}

#[test]
fn pending_aaaa_cname_chase_does_not_delay_ipv4_addresses() {
    //= references/rfc/rfc1035.txt#section-7.1
    //= type=test
    //# Where possible, the QTYPE and QCLASS should correspond to a single type
    //# and a single class, because this makes the use of cached data much
    //# simpler.
    let mut env = TestEnv::new(true);
    let (mut m, actions) = env.start_endpoints(endpoint_query("alias.test."));
    let (a, aaaa) = take_dual_queries(actions, "alias.test.");
    assert_eq!(a.message.questions[0].qclass, DnsClass::In);
    assert_eq!(aaaa.message.questions[0].qclass, DnsClass::In);

    // AAAA chases a split CNAME and stays pending on `target.other.`.
    let actions = env.respond(
        &mut m,
        &aaaa,
        Rcode::NoError,
        vec![cname_rr("alias.test.", 5, "target.other.")],
        Vec::new(),
    );
    let aaaa_target = take_single_query(actions);
    assert_eq!(aaaa_target.qname(), &name("target.other."));
    assert_eq!(aaaa_target.qtype(), RecordType::Aaaa);

    // Meanwhile IPv4 resolves and MUST emit immediately without waiting for AAAA.
    let actions = env.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![
            cname_rr("alias.test.", 5, "target.other."),
            a_rr("target.other.", 30, "192.0.2.80"),
        ],
        Vec::new(),
    );
    let positive = expect_single_answer(actions);
    assert_eq!(positive.families, EndpointFamilies::Ipv4);
    assert_eq!(positive.scope.families, EndpointFamilies::Both);
    assert_eq!(positive.scope.fqdn.as_deref(), Some("alias.test."));
    assert!(matches!(positive.outcome, EndpointOutcome::Addresses(_)));
    assert!(!m.is_complete());

    // Now AAAA completes with NoData.
    let actions = env.respond(
        &mut m,
        &aaaa_target,
        Rcode::NoError,
        Vec::new(),
        vec![soa_rr("other.", 30, 30)],
    );
    let negative = expect_single_answer_and_finish(actions);
    assert_eq!(negative.scope, positive.scope);
    assert_eq!(negative.families, EndpointFamilies::Ipv6);
    assert!(matches!(negative.outcome, EndpointOutcome::NoData));
}

#[test]
fn target_negative_requires_trust_and_enclosing_in_soa() {
    for (trust, zone, class) in [
        (false, Some("other."), DnsClass::In),
        (true, Some("test."), DnsClass::In),
        (true, None, DnsClass::In),
        (true, Some("other."), DnsClass::Ch),
    ] {
        let mut env = TestEnv::new(trust);
        let mut q = endpoint_query("alias.test.");
        q.address_family = AddressFamily::Ipv4Only;
        let (mut m, actions) = env.start_endpoints(q);
        let alias = take_single_query(actions);
        let actions = env.respond(
            &mut m,
            &alias,
            Rcode::NoError,
            vec![cname_rr("alias.test.", 5, "target.other.")],
            Vec::new(),
        );
        let target = take_single_query(actions);
        let authorities = zone
            .map(|z| vec![soa_rr_class(z, class, 30, 30)])
            .unwrap_or_default();
        let actions = env.respond(&mut m, &target, Rcode::NxDomain, Vec::new(), authorities);
        let ans = expect_single_answer_and_finish(actions);
        assert!(
            matches!(ans.outcome, EndpointOutcome::Failed(_)),
            "expected Failed for trust={trust}, zone={zone:?}, class={class:?}, got {:?}",
            ans.outcome
        );
    }
}

#[test]
fn cname_exclusivity_and_loop_detection_enforce_rfc1034() {
    //= references/rfc/rfc1034.txt#section-3.6.2
    //= type=test
    //# If a CNAME RR is present at a node, no other data should be
    //# present; this ensures that the data for a canonical name and its aliases
    //# cannot be different.
    //= references/rfc/rfc1034.txt#section-3.6.2
    //= type=test
    //# Of course, by the robustness
    //# principle, domain software should not fail when presented with CNAME
    //# chains or loops; CNAME chains should be followed and CNAME loops
    //# signalled as an error.

    // 1. Self-loop, in-packet 2-hop cycle, conflicting CNAMEs, hop-2 conflict,
    //    co-located A/TXT, and NXDOMAIN-with-A all fail without polluting cache
    //    or wiping prior retained entries.
    let invalid_cases = vec![
        (
            Rcode::NoError,
            vec![cname_rr("alias.test.", 5, "alias.test.")],
        ),
        (
            Rcode::NoError,
            vec![
                cname_rr("alias.test.", 5, "hop.test."),
                cname_rr("hop.test.", 5, "alias.test."),
            ],
        ),
        (
            Rcode::NoError,
            vec![
                cname_rr("alias.test.", 5, "a.test."),
                cname_rr("alias.test.", 5, "b.test."),
            ],
        ),
        (
            Rcode::NoError,
            vec![
                cname_rr("alias.test.", 5, "hop.test."),
                cname_rr("hop.test.", 5, "final.test."),
                a_rr("hop.test.", 5, "192.0.2.1"),
            ],
        ),
        (
            Rcode::NoError,
            vec![
                cname_rr("alias.test.", 5, "target.test."),
                a_rr("alias.test.", 5, "192.0.2.1"),
            ],
        ),
        (
            Rcode::NoError,
            vec![
                cname_rr("alias.test.", 5, "target.test."),
                unknown_rr("alias.test.", RecordType::Txt, 5),
            ],
        ),
        (
            Rcode::NxDomain,
            vec![
                cname_rr("alias.test.", 5, "target.test."),
                a_rr("target.test.", 30, "192.0.2.9"),
            ],
        ),
    ];
    for (rcode, answers) in invalid_cases {
        let mut env = TestEnv::new(true).with_cache_config(
            DnsCacheConfig::default()
                .with_max_entries(32)
                .with_stale_grace(Duration::from_secs(60)),
        );
        // Seed an expired-but-retained A entry for `alias.test.` so we verify
        // malformed multi-hop packets neither insert earlier CNAME hops nor wipe
        // prior cached entries.
        let prior_key = CacheKey::global(name("alias.test."), RecordType::A);
        let _ = env.cache.insert_positive(
            prior_key.clone(),
            PositiveEntryInput {
                records: vec![a_rr("alias.test.", 5, "192.0.2.5")],
                chain_min_ttl: None,
                meta: CacheEntryMeta {
                    responder: "192.0.2.53:53".parse().unwrap(),
                    trust_negative_responses: true,
                    authenticated_data: false,
                },
            },
            env.now,
        );
        env.advance(Duration::from_secs(5));

        let mut q = endpoint_query("alias.test.");
        q.address_family = AddressFamily::Ipv4Only;
        let (mut m, actions) = env.start_endpoints(q);
        let sent = take_single_query(actions);
        let actions = env.respond(&mut m, &sent, rcode, answers, Vec::new());
        let ans = expect_single_answer_and_finish(actions);
        assert!(matches!(ans.outcome, EndpointOutcome::Failed(_)));
        // Rejected multi-hop packets must not pollute cache or wipe prior entry.
        assert_eq!(env.cache.len(), 1);
        assert!(env.cache.lookup_stale(&prior_key, env.now).is_some());
        assert!(
            env.cache
                .peek(
                    &CacheKey::global(name("alias.test."), RecordType::Cname),
                    env.now
                )
                .is_none()
        );
    }

    // 2. Multi-hop cycle across separate replies fails cleanly.
    let mut env = TestEnv::new(true);
    let mut q = endpoint_query("a.test.");
    q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env.start_endpoints(q);
    let s1 = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &s1,
        Rcode::NoError,
        vec![cname_rr("a.test.", 5, "b.test.")],
        Vec::new(),
    );
    let s2 = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &s2,
        Rcode::NoError,
        vec![cname_rr("b.test.", 5, "a.test.")],
        Vec::new(),
    );
    let ans = expect_single_answer_and_finish(actions);
    assert!(matches!(ans.outcome, EndpointOutcome::Failed(_)));

    // 3. Co-located DNSSEC RRs (`RRSIG`, `NSEC`, `NSEC3`, `DS`, `DNSKEY`) alongside CNAME succeed.
    let mut env = TestEnv::new(true);
    let mut q = endpoint_query("signed.test.");
    q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env.start_endpoints(q);
    let sent = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![
            cname_rr("signed.test.", 10, "target.test."),
            unknown_rr("signed.test.", RecordType::Rrsig, 10),
            unknown_rr("signed.test.", RecordType::Nsec, 10),
            unknown_rr("signed.test.", RecordType::Nsec3, 10),
            unknown_rr("signed.test.", RecordType::Ds, 10),
            unknown_rr("signed.test.", RecordType::Dnskey, 10),
            a_rr("target.test.", 30, "192.0.2.42"),
        ],
        Vec::new(),
    );
    let ans = expect_single_answer_and_finish(actions);
    assert!(
        matches!(ans.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["192.0.2.42:8443".parse().unwrap()])
    );
}

#[test]
fn cname_chain_allows_eight_links_but_rejects_ninth_in_packet_and_split() {
    //= references/rfc/rfc1035.txt#section-7.1
    //= type=test
    //# While
    //# local limits on the number of times a resolver will retransmit
    //# a particular query to a particular name server address are
    //# essential, the resolver should have a global per-request
    //# counter to limit work on a single request.

    // 1. In-packet 8 vs 9 CNAME hops ending in NXDOMAIN with enclosing SOA.
    //    A 9-hop packet MUST fail without polluting cache with hops 0..8.
    for depth in [MAX_CNAME_HOPS, MAX_CNAME_HOPS + 1] {
        let mut env = TestEnv::new(true).with_cache_config(
            DnsCacheConfig::default()
                .with_max_entries(32)
                .with_stale_grace(Duration::from_secs(60)),
        );
        let prior_key = CacheKey::global(name("hop0.test."), RecordType::A);
        let _ = env.cache.insert_positive(
            prior_key.clone(),
            PositiveEntryInput {
                records: vec![a_rr("hop0.test.", 5, "192.0.2.5")],
                chain_min_ttl: None,
                meta: CacheEntryMeta {
                    responder: "192.0.2.53:53".parse().unwrap(),
                    trust_negative_responses: true,
                    authenticated_data: false,
                },
            },
            env.now,
        );
        env.advance(Duration::from_secs(5));

        let mut q = endpoint_query("hop0.test.");
        q.address_family = AddressFamily::Ipv4Only;
        let (mut m, actions) = env.start_endpoints(q);
        let sent = take_single_query(actions);
        let answers: Vec<Record> = (0..depth)
            .map(|i| cname_rr(&format!("hop{i}.test."), 5, &format!("hop{}.test.", i + 1)))
            .collect();
        let actions = env.respond(
            &mut m,
            &sent,
            Rcode::NxDomain,
            answers,
            vec![soa_rr("test.", 30, 30)],
        );
        let ans = expect_single_answer_and_finish(actions);
        if depth == MAX_CNAME_HOPS {
            assert!(matches!(ans.outcome, EndpointOutcome::NxDomain));
            assert_eq!(ans.valid_until, Some(env.now.plus(Duration::from_secs(5))));
        } else {
            assert!(matches!(ans.outcome, EndpointOutcome::Failed(_)));
            // Rejected 9-hop chain must not cache earlier hops or evict prior entry.
            assert_eq!(env.cache.len(), 1);
            assert!(env.cache.lookup_stale(&prior_key, env.now).is_some());
        }
    }

    // 2. Split 7 + 1/2 CNAME chain: checks total hop budget, enclosing SOA, and recovery expiry.
    for (depth, zone, rcode, recover) in [
        (8, "other.", Rcode::NxDomain, false),
        (8, "other.", Rcode::NoError, false),
        (8, "test.", Rcode::NxDomain, false),
        (9, "other.", Rcode::NxDomain, false),
        (9, "other.", Rcode::NoError, false),
        (8, "other.", Rcode::NoError, true),
    ] {
        let mut env =
            TestEnv::new(true).with_cache_config(DnsCacheConfig::default().with_max_entries(32));
        let hop_name = |i: usize| -> String {
            if i == depth {
                "target.other.".to_owned()
            } else {
                format!("hop{i}.test.")
            }
        };
        let mut q = endpoint_query("hop0.test.");
        q.address_family = AddressFamily::Ipv4Only;
        let (mut m, mut actions) = env.start_endpoints(q);

        for i in 0..7 {
            let sent = take_single_query(actions);
            assert_eq!(sent.qname(), &name(&hop_name(i)));
            actions = env.respond(
                &mut m,
                &sent,
                Rcode::NoError,
                vec![cname_rr(&hop_name(i), 5, &hop_name(i + 1))],
                Vec::new(),
            );
        }

        let last = take_single_query(actions);
        assert_eq!(last.qname(), &name(&hop_name(7)));
        let tail_cnames: Vec<Record> = (7..depth)
            .map(|i| cname_rr(&hop_name(i), 5, &hop_name(i + 1)))
            .collect();

        let actions = if recover {
            let mut ans = tail_cnames;
            ans.push(a_rr("target.other.", 30, "192.0.2.80"));
            env.respond(&mut m, &last, Rcode::NoError, ans, Vec::new())
        } else {
            env.respond(
                &mut m,
                &last,
                rcode,
                tail_cnames,
                vec![soa_rr(zone, 30, 30)],
            )
        };

        let answer = expect_single_answer_and_finish(actions);
        assert_eq!(answer.scope.fqdn.as_deref(), Some("hop0.test."));
        if recover {
            assert!(matches!(answer.outcome, EndpointOutcome::Addresses(_)));
            assert_eq!(
                answer.valid_until,
                Some(env.now.plus(Duration::from_secs(5)))
            );
        } else if zone == "test." || depth > MAX_CNAME_HOPS {
            assert!(
                matches!(answer.outcome, EndpointOutcome::Failed(_)),
                "expected Failed for depth={depth}, zone={zone}, rcode={rcode:?}, got {:?}",
                answer.outcome
            );
        } else if rcode == Rcode::NxDomain {
            assert!(matches!(answer.outcome, EndpointOutcome::NxDomain));
        } else {
            assert!(matches!(answer.outcome, EndpointOutcome::NoData));
        }
    }
}

#[test]
fn cname_followup_servfail_preserves_exchange_error_and_classification() {
    let mut env = TestEnv::new(true);
    let mut q = endpoint_query("alias.test.");
    q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env.start_endpoints(q);
    let alias = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &alias,
        Rcode::NoError,
        vec![cname_rr("alias.test.", 5, "target.other.")],
        Vec::new(),
    );
    let target = take_single_query(actions);
    let actions = env.respond(&mut m, &target, Rcode::ServFail, Vec::new(), Vec::new());
    let answer = expect_single_answer_and_finish(actions);

    let EndpointOutcome::Failed(err) = answer.outcome else {
        panic!("expected Failed outcome, got {:?}", answer.outcome);
    };
    assert_eq!(
        EndpointDiscoveryErrorKind::classify(&err),
        EndpointDiscoveryErrorKind::ServFail
    );
    assert!(matches!(
        err.dns(),
        Some(DnsError::AllServersFailed { last_failure, .. })
            if **last_failure == DnsError::ServerRcode { rcode: Rcode::ServFail.raw_u16() }
    ));
}

#[test]
fn search_order_matches_ordinary_and_endpoints_with_duplicate_suffixes_and_ndots() {
    // 1. Duplicate search suffixes retain their last occurrence in BOTH modes.
    let mut env = TestEnv::new(true).with_search(&["a.test.", "b.test.", "a.test."]);
    let (mut m_ord, actions_ord) = env.start_resolve(
        ResolveRequest::new("infer", 8443).with_address_family(AddressFamily::Ipv4Only),
    );
    let first_ord = take_single_query(actions_ord);
    assert_eq!(first_ord.qname(), &name("infer.b.test."));
    let actions_ord = env.respond(
        &mut m_ord,
        &first_ord,
        Rcode::NoError,
        vec![a_rr("infer.b.test.", 30, "192.0.2.80")],
        Vec::new(),
    );
    let ord_addrs = expect_finish_addresses(actions_ord).unwrap();

    let mut q = endpoint_query("infer");
    q.address_family = AddressFamily::Ipv4Only;
    let (mut m_ep, actions_ep) = env.start_endpoints(q);
    let first_ep = take_single_query(actions_ep);
    assert_eq!(first_ep.qname(), &name("infer.b.test."));
    let actions_ep = env.respond(
        &mut m_ep,
        &first_ep,
        Rcode::NoError,
        vec![a_rr("infer.b.test.", 30, "192.0.2.80")],
        Vec::new(),
    );
    let ans = expect_single_answer_and_finish(actions_ep);
    assert_eq!(ans.scope.fqdn.as_deref(), Some("infer.b.test."));
    assert!(matches!(ans.outcome, EndpointOutcome::Addresses(addrs) if addrs == ord_addrs));

    // 2. `dots >= ndots` tries absolute name first, then search suffix.
    let mut env = TestEnv::new(true)
        .with_search(&["search.test."])
        .with_ndots(1);
    let mut q = endpoint_query("infer.test");
    q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env.start_endpoints(q);
    let direct = take_single_query(actions);
    assert_eq!(direct.qname(), &name("infer.test."));
    let actions = env.respond(
        &mut m,
        &direct,
        Rcode::NxDomain,
        Vec::new(),
        vec![soa_rr("test.", 30, 30)],
    );
    let searched = take_single_query(actions);
    assert_eq!(searched.qname(), &name("infer.test.search.test."));
    let actions = env.respond(
        &mut m,
        &searched,
        Rcode::NxDomain,
        Vec::new(),
        vec![soa_rr("search.test.", 30, 30)],
    );
    let err = expect_finish_endpoints_err(actions);
    assert!(matches!(err, AioductError::Io(io) if io.kind() == io::ErrorKind::AddrNotAvailable));
}

#[test]
fn search_candidate_errors_stay_out_of_selected_scope_and_surface_if_all_fail() {
    let mut env = TestEnv::new(true).with_search(&["first.test.", "second.test."]);
    let mut q = endpoint_query("infer");
    q.address_family = AddressFamily::Ipv4Only;

    // Candidate 1 SERVFAIL -> discarded when Candidate 2 succeeds.
    let (mut m, actions) = env.start_endpoints(q.clone());
    let first = take_single_query(actions);
    assert_eq!(first.qname(), &name("infer.first.test."));
    let actions = env.respond(&mut m, &first, Rcode::ServFail, Vec::new(), Vec::new());
    let second = take_single_query(actions);
    assert_eq!(second.qname(), &name("infer.second.test."));
    let actions = env.respond(
        &mut m,
        &second,
        Rcode::NoError,
        vec![a_rr("infer.second.test.", 30, "192.0.2.80")],
        Vec::new(),
    );
    let positive = expect_single_answer_and_finish(actions);
    assert_eq!(positive.scope.fqdn.as_deref(), Some("infer.second.test."));
    assert!(matches!(positive.outcome, EndpointOutcome::Addresses(_)));

    // Candidate 1 SERVFAIL, Candidate 2 NXDOMAIN, raw NXDOMAIN -> returns SERVFAIL error.
    let (mut m, actions) = env.start_endpoints(q);
    let first = take_single_query(actions);
    let actions = env.respond(&mut m, &first, Rcode::ServFail, Vec::new(), Vec::new());
    let second = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &second,
        Rcode::NxDomain,
        Vec::new(),
        vec![soa_rr("second.test.", 30, 30)],
    );
    let raw = take_single_query(actions);
    assert_eq!(raw.qname(), &name("infer."));
    let actions = env.respond(
        &mut m,
        &raw,
        Rcode::NxDomain,
        Vec::new(),
        vec![soa_rr(".", 30, 30)],
    );
    let err = expect_finish_endpoints_err(actions);
    assert!(matches!(err, AioductError::Dns(_)));
    assert_eq!(
        EndpointDiscoveryErrorKind::classify(&err),
        EndpointDiscoveryErrorKind::ServFail
    );
}

#[test]
fn parallel_queries_preserve_family_errors_and_reject_invalid_names_and_no_aaaa_conflicts() {
    let mut env = TestEnv::new(true);
    let (mut m, actions) = env.start_endpoints(endpoint_query("infer.first.test."));
    let (a, aaaa) = take_dual_queries(actions, "infer.first.test.");

    let actions = env.respond(&mut m, &aaaa, Rcode::ServFail, Vec::new(), Vec::new());
    let failed = expect_single_answer(actions);
    assert_eq!(failed.families, EndpointFamilies::Ipv6);
    assert!(matches!(
        failed.outcome,
        EndpointOutcome::Failed(AioductError::Dns(_))
    ));

    let actions = env.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![a_rr("infer.first.test.", 30, "192.0.2.80")],
        Vec::new(),
    );
    let positive = expect_single_answer_and_finish(actions);
    assert_eq!(positive.scope, failed.scope);
    assert_eq!(positive.families, EndpointFamilies::Ipv4);
    assert!(matches!(positive.outcome, EndpointOutcome::Addresses(_)));

    // `options.no_aaaa` suppresses AAAA for Any and fails for Ipv6Only.
    let mut env_no_aaaa = TestEnv::new(true).with_no_aaaa(true);
    let (mut m, actions) = env_no_aaaa.start_endpoints(endpoint_query("svc.test."));
    let only_a = take_single_query(actions);
    assert_eq!(only_a.qtype(), RecordType::A);
    let actions = env_no_aaaa.respond(
        &mut m,
        &only_a,
        Rcode::NoError,
        vec![a_rr("svc.test.", 30, "192.0.2.9")],
        Vec::new(),
    );
    let ans = expect_single_answer_and_finish(actions);
    assert_eq!(ans.scope.families, EndpointFamilies::Ipv4);
    assert_eq!(ans.families, EndpointFamilies::Ipv4);

    let mut ipv6_q = endpoint_query("svc.test.");
    ipv6_q.address_family = AddressFamily::Ipv6Only;
    let (_, actions) = env_no_aaaa.start_endpoints(ipv6_q);
    assert!(matches!(
        expect_finish_endpoints_err(actions),
        AioductError::Io(io) if io.kind() == io::ErrorKind::AddrNotAvailable
    ));

    // Invalid hostnames fail cleanly without emitting any packets.
    let too_long_label = "x".repeat(64);
    for invalid in ["", ".", "a..b", "bad host.test", too_long_label.as_str()] {
        let (_, actions) = env.start_endpoints(endpoint_query(invalid));
        assert!(matches!(
            expect_finish_endpoints_err(actions),
            AioductError::Dns(DnsError::Wire(_))
        ));
    }
}

// ── Tests: Split-DNS routes, Cache, Serve-Stale, Deadlines, Ordinary mode ────

#[test]
fn split_dns_routes_select_servers_timeout_cache_scope_and_cname_crossings() {
    let vpn_server = NameServer::udp("10.53.0.1:53".parse().unwrap()).unwrap();
    let global_server = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
    let mut env = TestEnv::new(true)
        .with_servers(vec![global_server.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(32))
        .with_route(DomainRoute {
            domain: "corp.internal".to_owned(),
            name_servers: vec![vpn_server.clone()],
            search_order: Some(10),
            timeout: Some(Duration::from_secs(2)),
        });

    // 1. Direct query to `svc.corp.internal.` routes to VPN server with 2s timeout & route CacheScope.
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("svc.corp.internal.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    assert_eq!(sent.server, vpn_server);
    assert_eq!(sent.deadline, env.now.plus(Duration::from_secs(2)));
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![a_rr("svc.corp.internal.", 60, "10.0.0.42")],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["10.0.0.42:443".parse().unwrap()]
    );
    // Cached strictly under Route("corp.internal"), NOT Global.
    assert!(
        env.cache
            .peek(
                &CacheKey::new(
                    name("svc.corp.internal."),
                    RecordType::A,
                    CacheScope::route("corp.internal").unwrap()
                ),
                env.now
            )
            .is_some()
    );
    assert!(
        env.cache
            .peek(
                &CacheKey::global(name("svc.corp.internal."), RecordType::A),
                env.now
            )
            .is_none()
    );

    // 2. CNAME crossing global -> split-DNS ignores global server's glue/NXDOMAIN and queries VPN route.
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("public.example.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    assert_eq!(sent.server, global_server);
    assert_eq!(sent.deadline, env.now.plus(Duration::from_secs(5)));
    // Global server returns CNAME into `corp.internal` plus a poisoned global A / NXDOMAIN!
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NxDomain,
        vec![
            cname_rr("public.example.", 30, "other.corp.internal."),
            a_rr("other.corp.internal.", 30, "203.0.113.99"),
        ],
        vec![soa_rr(".", 30, 30)],
    );
    let vpn_followup = take_single_query(actions);
    assert_eq!(vpn_followup.server, vpn_server);
    assert_eq!(vpn_followup.qname(), &name("other.corp.internal."));
    let actions = env.respond(
        &mut m,
        &vpn_followup,
        Rcode::NoError,
        vec![a_rr("other.corp.internal.", 60, "10.0.0.99")],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["10.0.0.99:443".parse().unwrap()]
    );

    // 3. CNAME crossing split-DNS -> global queries global server.
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("alias.corp.internal.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    assert_eq!(sent.server, vpn_server);
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![cname_rr("alias.corp.internal.", 30, "cdn.example.")],
        Vec::new(),
    );
    let global_followup = take_single_query(actions);
    assert_eq!(global_followup.server, global_server);
    assert_eq!(global_followup.qname(), &name("cdn.example."));
    let actions = env.respond(
        &mut m,
        &global_followup,
        Rcode::NoError,
        vec![a_rr("cdn.example.", 60, "198.51.100.5")],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["198.51.100.5:443".parse().unwrap()]
    );
}

#[test]
fn cache_hits_expiry_generation_sync_and_rfc8767_serve_stale() {
    let mut env = TestEnv::new(true).with_cache_config(
        DnsCacheConfig::default()
            .with_max_entries(32)
            .with_stale_grace(Duration::from_secs(60)),
    );

    // Populate positive entry (TTL 30s) and record server RTT in tracker.
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("cached.example.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    env.advance(Duration::from_millis(10));
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![a_rr("cached.example.", 30, "192.0.2.50")],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["192.0.2.50:443".parse().unwrap()]
    );
    assert!(!env.tracker.is_empty());

    // At +29s: fresh cache hit with ZERO wire packets.
    env.advance(Duration::from_secs(29));
    let (_, actions) = env.start_resolve(
        ResolveRequest::new("cached.example.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["192.0.2.50:443".parse().unwrap()]
    );

    // At +30s: expired, inside 60s stale_grace.
    env.advance(Duration::from_secs(1));

    // Ordinary mode: upstream SERVFAIL falls back to stale positive data!
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("cached.example.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    let actions = env.respond(&mut m, &sent, Rcode::ServFail, Vec::new(), Vec::new());
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["192.0.2.50:443".parse().unwrap()]
    );

    // Endpoints mode: upstream SERVFAIL MUST NOT serve stale data.
    let mut ep_q = endpoint_query("cached.example.");
    ep_q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env.start_endpoints(ep_q);
    let sent = take_single_query(actions);
    let actions = env.respond(&mut m, &sent, Rcode::ServFail, Vec::new(), Vec::new());
    let ans = expect_single_answer_and_finish(actions);
    assert!(matches!(ans.outcome, EndpointOutcome::Failed(_)));

    // Topology generation change clears BOTH DnsCache and ServerTracker on `start`.
    env.rotate_topology(vec![
        NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap(),
    ]);
    assert!(!env.cache.is_empty());
    assert!(!env.tracker.is_empty());
    let (_m, actions) = env.start_resolve(
        ResolveRequest::new("cached.example.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    assert!(env.cache.is_empty());
    assert!(env.tracker.is_empty());
    assert_eq!(env.cache.generation(), env.generation);
    assert_eq!(env.tracker.generation(), env.generation);
    let sent = take_single_query(actions);
    assert_eq!(sent.server.addr, "198.51.100.53:53".parse().unwrap());
}

#[test]
fn endpoint_and_ordinary_deadlines_cancel_active_exchanges_accurately() {
    let mut env = TestEnv::new(true);
    let t0 = env.now;

    // 1. Already-expired deadline at `start` fails immediately with Timeout and zero packets.
    let expired_q = endpoint_query("slow.test.");
    let (_, actions) = env.start_endpoints_with_deadline(expired_q, Some(t0));
    assert!(matches!(
        expect_finish_endpoints_err(actions),
        AioductError::Timeout
    ));

    // 2. Early/spurious DeadlineExpired before `deadline` is a safe no-op that
    //    keeps active exchanges alive; expiry at `deadline` cancels both and fails.
    let q = endpoint_query("slow.test.");
    let dl = t0.plus(Duration::from_secs(2));
    let (mut m, actions) = env.start_endpoints_with_deadline(q, Some(dl));
    let (a, aaaa) = take_dual_queries(actions, "slow.test.");
    assert!(m.is_exchange_active(a.id));
    assert!(m.is_exchange_active(aaaa.id));
    assert_eq!(m.next_deadline(), Some(dl));

    env.now = dl.minus(Duration::from_millis(1));
    assert!(
        env.expire_deadline(&mut m).is_empty(),
        "spurious early DeadlineExpired before deadline must be a no-op"
    );
    assert!(!m.is_complete());
    assert!(m.is_exchange_active(a.id));
    assert!(m.is_exchange_active(aaaa.id));

    env.now = dl;
    let actions = env.expire_deadline(&mut m);
    assert_eq!(actions.len(), 3);
    assert!(matches!(actions[0], LookupAction::CancelExchange { id } if id == aaaa.id));
    assert!(matches!(actions[1], LookupAction::CancelExchange { id } if id == a.id));
    assert!(matches!(
        actions[2],
        LookupAction::Finish(LookupResult::Endpoints(Err(AioductError::Timeout)))
    ));
    assert!(m.is_complete());
    assert!(!m.is_exchange_active(a.id));
    assert!(!m.is_exchange_active(aaaa.id));

    // 3. Endpoint deadline expires AFTER one family delivered -> CancelExchange remaining + Ok(()).
    env.now = t0;
    let q2 = endpoint_query("partial.test.");
    let (mut m, actions) = env.start_endpoints_with_deadline(q2, Some(dl));
    let (a, aaaa) = take_dual_queries(actions, "partial.test.");

    let actions = env.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![a_rr("partial.test.", 30, "192.0.2.1")],
        Vec::new(),
    );
    let ipv4 = expect_single_answer(actions);
    assert_eq!(ipv4.families, EndpointFamilies::Ipv4);
    assert!(!m.is_exchange_active(a.id));
    assert!(m.is_exchange_active(aaaa.id));

    env.now = dl;
    let actions = env.expire_deadline(&mut m);
    assert_eq!(actions.len(), 2);
    assert!(matches!(actions[0], LookupAction::CancelExchange { id } if id == aaaa.id));
    assert!(matches!(
        actions[1],
        LookupAction::Finish(LookupResult::Endpoints(Ok(())))
    ));

    // 4. Ordinary mode deadline expiry cancels all active exchanges and returns Err(Timeout).
    env.now = t0;
    let req = ResolveRequest::new("slow.test.", 443);
    let (mut m, actions) = env.start_resolve_with_deadline(req, Some(dl));
    let (a, aaaa) = take_dual_queries(actions, "slow.test.");
    env.now = dl;
    let actions = env.expire_deadline(&mut m);
    assert_eq!(actions.len(), 3);
    assert!(matches!(actions[0], LookupAction::CancelExchange { id } if id == aaaa.id));
    assert!(matches!(actions[1], LookupAction::CancelExchange { id } if id == a.id));
    assert!(matches!(
        actions[2],
        LookupAction::Finish(LookupResult::Addresses(Err(AioductError::Timeout)))
    ));
}

#[test]
fn ordinary_mode_handles_partial_success_ordering_dedup_and_address_sorter() {
    struct ReverseSorter;
    impl AddressSorter for ReverseSorter {
        fn sort(&self, addrs: &mut [SocketAddr]) {
            addrs.reverse();
        }
    }

    // 1. Dual-stack partial success (`AAAA` fails, `A` succeeds) + deduplication.
    let mut env = TestEnv::new(true);
    let (mut m, actions) = env.start_resolve(ResolveRequest::new("partial.example.", 443));
    let (a, aaaa) = take_dual_queries(actions, "partial.example.");
    assert!(
        env.respond(&mut m, &aaaa, Rcode::ServFail, Vec::new(), Vec::new())
            .is_empty()
    );
    let actions = env.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![
            a_rr("partial.example.", 30, "192.0.2.1"),
            a_rr("partial.example.", 30, "192.0.2.2"),
            a_rr("partial.example.", 30, "192.0.2.1"),
        ],
        Vec::new(),
    );
    let actions = env.complete_route_probe(&mut m, actions, |_| {
        Some(SourceAddressInfo::from_ip("198.51.100.10".parse().unwrap()))
    });
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec![
            "192.0.2.1:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        ]
    );

    // 2. `PreferIpv4` vs `PreferIpv6` deterministic regardless of A-before-AAAA arrival.
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("dual.example.", 443).with_address_family(AddressFamily::PreferIpv4),
    );
    let (a, aaaa) = take_dual_queries(actions, "dual.example.");
    assert!(
        env.respond(
            &mut m,
            &a,
            Rcode::NoError,
            vec![a_rr("dual.example.", 30, "192.0.2.1")],
            Vec::new(),
        )
        .is_empty()
    );
    let actions = env.respond(
        &mut m,
        &aaaa,
        Rcode::NoError,
        vec![aaaa_rr("dual.example.", 30, "2001:db8::1")],
        Vec::new(),
    );
    let actions = env.complete_route_probe(&mut m, actions, |dst| {
        Some(SourceAddressInfo::from_ip(dst.ip()))
    });
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec![
            "192.0.2.1:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        ]
    );

    // 3. Custom `AddressSorter` seam orders addresses before `AddressFamily::apply`.
    let mut env_sorted = TestEnv::new(true).with_address_sorter(Arc::new(ReverseSorter));
    let (mut m, actions) = env_sorted.start_resolve(
        ResolveRequest::new("sorted.example.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    let actions = env_sorted.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![
            a_rr("sorted.example.", 30, "192.0.2.1"),
            a_rr("sorted.example.", 30, "192.0.2.2"),
            a_rr("sorted.example.", 30, "192.0.2.3"),
        ],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec![
            "192.0.2.3:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
        ]
    );
}

#[test]
fn post_completion_spoofed_and_stale_exchange_events_are_safe_noops() {
    let mut env = TestEnv::new(true);
    let mut q = endpoint_query("robust.test.");
    q.address_family = AddressFamily::Ipv4Only;

    let mut machine = LookupMachine::new(
        endpoints_mode(q),
        None,
        env.current(),
        env.machine_config.clone(),
    );
    // Event before `start` is a safe no-op.
    assert!(env.timeout(&mut machine, ExchangeId(999)).is_empty());

    machine.start(
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        LookupTime::same(env.now),
        env.wall_now,
    );
    let udp_query = take_single_query(drain_actions(&mut machine));
    // Double `start` is a safe no-op.
    machine.start(
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        LookupTime::same(env.now),
        env.wall_now,
    );
    assert!(drain_actions(&mut machine).is_empty());

    // DeadlineExpired with `deadline == None` is ignored.
    assert!(env.expire_deadline(&mut machine).is_empty());
    assert!(machine.is_exchange_active(udp_query.id));

    // Spoofed UDP packet from wrong source IP is ignored; exchange stays active!
    let spoofed_pkt = encode_reply(
        &udp_query.message,
        Rcode::NoError,
        false,
        vec![a_rr("robust.test.", 30, "203.0.113.66")],
        Vec::new(),
    );
    let actions = env.deliver_raw(
        &mut machine,
        udp_query.id,
        "203.0.113.1:53".parse().unwrap(),
        QueryTransportKind::Udp,
        &spoofed_pkt,
    );
    assert!(actions.is_empty());
    assert!(machine.is_exchange_active(udp_query.id));

    // TC=1 UDP reply transitions to TCP with a fresh monotonic ExchangeId.
    let actions = env.respond_truncated(&mut machine, &udp_query);
    let tcp_query = take_single_query(actions);
    assert!(tcp_query.id > udp_query.id);
    assert_eq!(tcp_query.transport, QueryTransport::Tcp);
    assert!(!machine.is_exchange_active(udp_query.id));
    assert!(machine.is_exchange_active(tcp_query.id));

    // Late event for retired UDP ExchangeId is safely ignored!
    assert!(env.timeout(&mut machine, udp_query.id).is_empty());
    assert!(machine.is_exchange_active(tcp_query.id));

    // Complete over TCP.
    let actions = env.respond(
        &mut machine,
        &tcp_query,
        Rcode::NoError,
        vec![a_rr("robust.test.", 30, "192.0.2.10")],
        Vec::new(),
    );
    let ans = expect_single_answer_and_finish(actions);
    assert!(
        matches!(ans.outcome, EndpointOutcome::Addresses(addrs) if addrs == ["192.0.2.10:8443".parse().unwrap()])
    );
    assert!(machine.is_complete());
    assert_eq!(machine.next_deadline(), None);

    // Events after completion never panic and emit nothing.
    assert!(env.timeout(&mut machine, tcp_query.id).is_empty());
    assert!(env.expire_deadline(&mut machine).is_empty());
    machine.handle_event(
        LookupEvent::ExchangeTransportError {
            id: tcp_query.id,
            server: tcp_query.server.addr,
            transport: QueryTransportKind::Tcp,
            error: DnsError::UnexpectedEof,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    assert!(drain_actions(&mut machine).is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn membership_corroboration_integrates_with_lookup_machine() {
    let mut env = TestEnv::new(true).with_search(&["first.test.", "second.test."]);
    let mut table = Membership::new(AddressFamily::Any, None).unwrap();
    let mut query = endpoint_query("infer");

    // Round 1: establish dual-stack scope on `infer.first.test.`.
    let (mut m, actions) = env.start_endpoints(query.clone());
    let (a, aaaa) = take_dual_queries(actions, "infer.first.test.");
    let id = table.begin(EndpointFamilies::Both, None);

    let ipv4 = expect_single_answer(env.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![a_rr("infer.first.test.", 30, "192.0.2.80")],
        Vec::new(),
    ));
    let scope = ipv4.scope.clone();
    assert_eq!(
        table.observe(id, env.now, Ok(ipv4.into_public(env.now))),
        Publication::Published
    );
    assert_eq!(table.members().len(), 1);

    let ipv6 = expect_single_answer_and_finish(env.respond(
        &mut m,
        &aaaa,
        Rcode::NoError,
        vec![aaaa_rr("infer.first.test.", 30, "2001:db8::1")],
        Vec::new(),
    ));
    table.observe(id, env.now, Ok(ipv6.into_public(env.now)));
    assert!(table.finish(id).unwrap().retry.is_none());
    let initial = table.members().to_vec();
    assert_eq!(initial.len(), 2);

    // Round 2: NXDOMAIN on AAAA + SERVFAIL on A preserves members;
    // Round 3: NXDOMAIN on AAAA + NODATA on A corroborates empty & pins scope.
    for a_rcode in [Rcode::ServFail, Rcode::NoError] {
        query.selection = table.selection();
        let (mut m, actions) = env.start_endpoints(query.clone());
        let (a, aaaa) = take_dual_queries(actions, "infer.first.test.");
        let id = table.begin(EndpointFamilies::Both, None);

        let nx = expect_single_answer(env.respond(
            &mut m,
            &aaaa,
            Rcode::NxDomain,
            Vec::new(),
            vec![soa_rr("first.test.", 30, 30)],
        ));
        assert_eq!(
            table.observe(id, env.now, Ok(nx.into_public(env.now))),
            Publication::Pending
        );
        assert_eq!(table.members(), initial);

        let other = expect_single_answer_and_finish(env.respond(
            &mut m,
            &a,
            a_rcode,
            Vec::new(),
            vec![soa_rr("first.test.", 30, 30)],
        ));
        table.observe(id, env.now, Ok(other.into_public(env.now)));
        let result = table.finish(id).unwrap();
        if a_rcode == Rcode::ServFail {
            assert_eq!(result.retry, Some(EndpointFamilies::Both));
            assert_eq!(
                EndpointDiscoveryErrorKind::classify(result.failure.as_ref().unwrap()),
                EndpointDiscoveryErrorKind::ServFail
            );
            assert_eq!(table.members(), initial);
        } else {
            assert!(result.retry.is_none());
            assert!(table.members().is_empty());
            assert_eq!(table.selection(), EndpointSelection::Pinned(scope.clone()));
        }
    }
}

#[test]
fn search_candidate_buffering_flushes_on_lock_and_times_out_if_unemitted() {
    // 1. Multi-candidate search: AAAA settles with NoData first (buffered!), then A
    //    succeeds -> A emits FIRST, buffered AAAA NoData flushes SECOND, then Finish(Ok).
    let mut env = TestEnv::new(true).with_search(&["first.test.", "second.test."]);
    let (mut m, actions) = env.start_endpoints(endpoint_query("infer"));
    let (a, aaaa) = take_dual_queries(actions, "infer.first.test.");

    let actions = env.respond(
        &mut m,
        &aaaa,
        Rcode::NoError,
        Vec::new(),
        vec![soa_rr("first.test.", 30, 30)],
    );
    assert!(
        actions.is_empty(),
        "non-address answer on multi-candidate search must buffer until locked"
    );

    let actions = env.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![a_rr("infer.first.test.", 30, "192.0.2.80")],
        Vec::new(),
    );
    assert_eq!(actions.len(), 3);
    let mut iter = actions.into_iter();
    match iter.next().unwrap() {
        LookupAction::EmitAnswer(ans) => {
            assert_eq!(ans.families, EndpointFamilies::Ipv4);
            assert!(matches!(ans.outcome, EndpointOutcome::Addresses(_)));
        }
        other => panic!("expected IPv4 Addresses first, got {other:?}"),
    }
    match iter.next().unwrap() {
        LookupAction::EmitAnswer(ans) => {
            assert_eq!(ans.families, EndpointFamilies::Ipv6);
            assert!(matches!(ans.outcome, EndpointOutcome::NoData));
        }
        other => panic!("expected buffered IPv6 NoData second, got {other:?}"),
    }
    assert!(matches!(
        iter.next().unwrap(),
        LookupAction::Finish(LookupResult::Endpoints(Ok(())))
    ));

    // 2. If deadline expires while only buffered (unemitted!) answers exist -> Err(Timeout)!
    let t0 = env.now;
    let q = endpoint_query("infer");
    let dl = t0.plus(Duration::from_secs(2));
    let (mut m, actions) = env.start_endpoints_with_deadline(q, Some(dl));
    assert_eq!(m.deadline(), Some(dl));
    let (a, aaaa) = take_dual_queries(actions, "infer.first.test.");
    assert!(
        env.respond(
            &mut m,
            &aaaa,
            Rcode::NoError,
            Vec::new(),
            vec![soa_rr("first.test.", 30, 30)],
        )
        .is_empty()
    );
    env.now = t0.plus(Duration::from_secs(2));
    let actions = env.expire_deadline(&mut m);
    assert_eq!(actions.len(), 2);
    assert!(matches!(actions[0], LookupAction::CancelExchange { id } if id == a.id));
    assert!(matches!(
        actions[1],
        LookupAction::Finish(LookupResult::Endpoints(Err(AioductError::Timeout)))
    ));
}

#[test]
fn zero_ttl_cached_negatives_and_stale_cname_chain_invariants() {
    let mut env = TestEnv::new(true).with_cache_config(
        DnsCacheConfig::default()
            .with_max_entries(32)
            .with_stale_grace(Duration::from_secs(60)),
    );

    // 1. TTL == 0 positive record is not cached, yet reports valid_until == Some(now).
    let mut q = endpoint_query("ephemeral.test.");
    q.address_family = AddressFamily::Ipv4Only;
    let (mut m, actions) = env.start_endpoints(q);
    let sent = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![a_rr("ephemeral.test.", 0, "192.0.2.1")],
        Vec::new(),
    );
    let ans = expect_single_answer_and_finish(actions);
    assert_eq!(ans.valid_until, Some(env.now));
    assert!(env.cache.is_empty());

    // 2. Cached CNAME (5s) + cached NoData (30s) returns NoData with valid_until == t0 + 5s.
    let mut q = endpoint_query("neg-alias.test.");
    q.address_family = AddressFamily::Ipv6Only;
    let (mut m, actions) = env.start_endpoints(q.clone());
    let sent = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![cname_rr("neg-alias.test.", 5, "neg-target.other.")],
        vec![soa_rr("other.", 30, 30)],
    );
    let first_expiry = env.now.plus(Duration::from_secs(5));
    let ans1 = expect_single_answer_and_finish(actions);
    assert!(matches!(ans1.outcome, EndpointOutcome::NoData));
    assert_eq!(ans1.valid_until, Some(first_expiry));

    env.advance(Duration::from_secs(1));
    let (_, cached_actions) = env.start_endpoints(q);
    let ans2 = expect_single_answer_and_finish(cached_actions);
    assert!(matches!(ans2.outcome, EndpointOutcome::NoData));
    assert_eq!(ans2.valid_until, Some(first_expiry));

    // 3. Stale negative in cache is NEVER promoted as verified negative on upstream failure.
    env.advance(Duration::from_secs(30)); // Both CNAME and NoData expired, within stale_grace.
    let mut q_neg = endpoint_query("neg-target.other.");
    q_neg.address_family = AddressFamily::Ipv6Only;
    let (mut m, actions) = env.start_endpoints(q_neg);
    let sent = take_single_query(actions);
    let actions = env.respond(&mut m, &sent, Rcode::ServFail, Vec::new(), Vec::new());
    let ans = expect_single_answer_and_finish(actions);
    assert!(matches!(ans.outcome, EndpointOutcome::Failed(_)));

    // 4. Stale CNAME chain in ordinary mode falls back on upstream failure.
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("stale-alias.test.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![
            cname_rr("stale-alias.test.", 10, "stale-target.test."),
            a_rr("stale-target.test.", 10, "192.0.2.77"),
        ],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["192.0.2.77:443".parse().unwrap()]
    );

    env.advance(Duration::from_secs(15)); // Expired by 5s, inside 60s stale_grace.
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("stale-alias.test.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    let actions = env.timeout(&mut m, sent.id);
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["192.0.2.77:443".parse().unwrap()]
    );
}

#[test]
fn failover_config_builders_and_empty_source_edge_cases() {
    // Exercise LookupMachineConfig builders, Debug, IdentityAddressSorter, and ExchangeId::as_u64.
    let cfg = LookupMachineConfig::default()
        .with_exchange(ExchangeConfig::default())
        .with_address_sorter(Arc::new(IdentityAddressSorter));
    assert!(format!("{cfg:?}").contains("LookupMachineConfig"));

    let mut env = TestEnv::new(true).with_servers(vec![
        NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap(),
        NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap(),
    ]);
    env.machine_config = cfg;

    // Server 1 times out -> fails over to Server 2 with strictly increasing ExchangeId.
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("failover.test.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let first = take_single_query(actions);
    assert!(first.id.as_u64() >= 1);
    let actions = env.timeout(&mut m, first.id);
    let second = take_single_query(actions);
    assert!(second.id.as_u64() > first.id.as_u64());
    assert_eq!(second.server.addr, "198.51.100.53:53".parse().unwrap());
    let actions = env.respond(
        &mut m,
        &second,
        Rcode::NoError,
        vec![a_rr("failover.test.", 30, "192.0.2.99")],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["192.0.2.99:443".parse().unwrap()]
    );

    // Empty lookup_order fails immediately with AddrNotAvailable.
    let mut empty_order = TestEnv::new(true).with_lookup_order(Vec::new());
    let (_, actions) = empty_order.start_resolve(ResolveRequest::new("no-source.test.", 443));
    assert!(matches!(
        expect_finish_addresses(actions).unwrap_err(),
        AioductError::Io(io) if io.kind() == io::ErrorKind::AddrNotAvailable
    ));

    // Empty name_servers reports DnsError::NoNameServers classified as Permanent.
    let mut no_ns = TestEnv::new(true).with_servers(Vec::new());
    let mut q = endpoint_query("no-ns.test.");
    q.address_family = AddressFamily::Ipv4Only;
    let (_, actions) = no_ns.start_endpoints(q);
    let ans = expect_single_answer_and_finish(actions);
    let EndpointOutcome::Failed(err) = ans.outcome else {
        panic!("expected Failed outcome");
    };
    assert_eq!(
        EndpointDiscoveryErrorKind::classify(&err),
        EndpointDiscoveryErrorKind::Permanent
    );
    assert!(err.is_dns(), "NoNameServers failure must satisfy is_dns()");

    // Ordinary NXDOMAIN lookup producing no addresses must also satisfy is_dns().
    let mut env = TestEnv::new(true);
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("missing.test.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_a = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &q_a,
        Rcode::NxDomain,
        Vec::new(),
        vec![soa_rr("test.", 30, 30)],
    );
    let nx_err = expect_finish_addresses(actions).unwrap_err();
    assert!(matches!(
        nx_err,
        AioductError::Io(ref io) if io.kind() == io::ErrorKind::AddrNotAvailable
    ));
    assert!(nx_err.is_dns(), "ordinary NXDOMAIN must satisfy is_dns()");
}

#[test]
fn doh_age_header_reduces_positive_and_negative_cache_lifetimes() {
    use crate::dns::config::{NameServerProtocol, parse_doh_endpoint_url};

    let doh_server = NameServer::new(
        "1.1.1.1:443".parse().unwrap(),
        NameServerProtocol::DoH {
            endpoint: Arc::new(
                parse_doh_endpoint_url("https://cloudflare-dns.com/dns-query").unwrap(),
            ),
        },
    );
    let mut env = TestEnv::new(true)
        .with_servers(vec![doh_server])
        .with_cache_config(
            DnsCacheConfig::default()
                .with_max_entries(16)
                .with_max_positive_ttl(Duration::from_secs(600))
                .with_max_negative_ttl(Duration::from_secs(600))
                .with_stale_grace(Duration::ZERO),
        );

    // 1. Positive A record (TTL=120) with Age=100 -> valid_until = t0 + 20s.
    let mut q1 = endpoint_query("aged-pos.test.");
    q1.address_family = AddressFamily::Ipv4Only;
    let (mut m1, actions) = env.start_endpoints(q1.clone());
    let sent1 = take_single_query(actions);
    assert_eq!(sent1.message.header.id, 0);
    let pkt1 = encode_reply(
        &sent1.message,
        Rcode::NoError,
        false,
        vec![a_rr("aged-pos.test.", 120, "192.0.2.10")],
        Vec::new(),
    );
    m1.handle_event(
        LookupEvent::ExchangeDohResponse {
            id: sent1.id,
            from: sent1.server.addr,
            packet: &pkt1,
            age_secs: 100,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let ans1 = expect_single_answer_and_finish(drain_actions(&mut m1));
    let expected_expiry = env.now.plus(Duration::from_secs(20));
    assert_eq!(ans1.valid_until, Some(expected_expiry));

    // At t0 + 19s, cache hit returns the same valid_until without issuing a query.
    env.advance(Duration::from_secs(19));
    let (_, cached_actions) = env.start_endpoints(q1.clone());
    let ans1_cached = expect_single_answer_and_finish(cached_actions);
    assert_eq!(ans1_cached.valid_until, Some(expected_expiry));

    // At t0 + 21s, entry has expired and a new wire query is emitted.
    env.advance(Duration::from_secs(2));
    let (_, miss_actions) = env.start_endpoints(q1);
    let _ = take_single_query(miss_actions);

    // 2. Positive A record (TTL=60) with Age=90 (Age >= TTL) returns address without caching.
    let mut q2 = endpoint_query("aged-expired.test.");
    q2.address_family = AddressFamily::Ipv4Only;
    let (mut m2, actions) = env.start_endpoints(q2.clone());
    let sent2 = take_single_query(actions);
    let pkt2 = encode_reply(
        &sent2.message,
        Rcode::NoError,
        false,
        vec![a_rr("aged-expired.test.", 60, "192.0.2.11")],
        Vec::new(),
    );
    m2.handle_event(
        LookupEvent::ExchangeDohResponse {
            id: sent2.id,
            from: sent2.server.addr,
            packet: &pkt2,
            age_secs: 90,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let ans2 = expect_single_answer_and_finish(drain_actions(&mut m2));
    assert_eq!(ans2.valid_until, Some(env.now));
    let (_, q2_again) = env.start_endpoints(q2);
    let _ = take_single_query(q2_again);

    // 3. Negative NXDOMAIN with enclosing SOA(ttl=180, min=100) and Age=40 -> valid_until = now + 60s.
    let mut q3 = endpoint_query("aged-neg.test.");
    q3.address_family = AddressFamily::Ipv4Only;
    let (mut m3, actions) = env.start_endpoints(q3);
    let sent3 = take_single_query(actions);
    let pkt3 = encode_reply(
        &sent3.message,
        Rcode::NxDomain,
        false,
        Vec::new(),
        vec![soa_rr("test.", 180, 100)],
    );
    m3.handle_event(
        LookupEvent::ExchangeDohResponse {
            id: sent3.id,
            from: sent3.server.addr,
            packet: &pkt3,
            age_secs: 40,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let ans3 = expect_single_answer_and_finish(drain_actions(&mut m3));
    assert!(matches!(ans3.outcome, EndpointOutcome::NxDomain));
    assert_eq!(
        ans3.valid_until,
        Some(env.now.plus(Duration::from_secs(60)))
    );
}

#[test]
fn rng_failure_aborts_dual_stack_lookup_without_emitting_queries_or_serving_stale() {
    struct LimitedRng {
        remaining: usize,
        inner: SeededDnsRng,
    }

    impl DnsRng for LimitedRng {
        fn next_u16(&mut self) -> Result<u16, DnsError> {
            if self.remaining == 0 {
                return Err(DnsError::Entropy {
                    os_code: None,
                    message: "csprng unavailable".to_owned(),
                });
            }
            self.remaining -= 1;
            self.inner.next_u16()
        }

        fn next_u64(&mut self) -> Result<u64, DnsError> {
            if self.remaining == 0 {
                return Err(DnsError::Entropy {
                    os_code: None,
                    message: "csprng unavailable".to_owned(),
                });
            }
            self.remaining -= 1;
            self.inner.next_u64()
        }
    }

    let mut env = TestEnv::new(true)
        .with_search(&["search.test"])
        .with_cache_config(
            DnsCacheConfig::default()
                .with_max_entries(16)
                .with_stale_grace(Duration::from_secs(300)),
        );

    // Pre-populate stale A record to prove serve-stale never masks RNG failure.
    let stale_name = name("dual-rng.test.");
    env.cache.insert_positive(
        CacheKey::new(stale_name.clone(), RecordType::A, CacheScope::Global),
        PositiveEntryInput {
            records: vec![a_rr("dual-rng.test.", 10, "192.0.2.99")],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env.now,
    );
    env.advance(Duration::from_secs(20));

    // Allow AAAA (1x u16 + 1x u64 = 2 draws) to build, then fail on A.
    // LookupMachine must strip the unsent AAAA SendQuery and finish fatally.
    let mut rng = LimitedRng {
        remaining: 2,
        inner: SeededDnsRng::new(99),
    };
    let mut m = LookupMachine::new(
        resolve_mode(
            ResolveRequest::new("dual-rng.test.", 443).with_address_family(AddressFamily::Any),
        ),
        None,
        env.current(),
        env.machine_config.clone(),
    );
    m.start(
        &mut env.cache,
        &mut env.tracker,
        &mut rng,
        LookupTime::same(env.now),
        env.wall_now,
    );
    let actions = drain_actions(&mut m);
    assert!(
        actions.len() == 1
            && matches!(
                &actions[0],
                LookupAction::Finish(LookupResult::Addresses(Err(err)))
                    if err.dns()
                        == Some(&DnsError::Entropy {
                            os_code: None,
                            message: "csprng unavailable".to_owned(),
                        })
            ),
        "same-step abort_fatal must strip unsent SendQuery without emitting orphan CancelExchange: {actions:?}"
    );
    let err = match actions.into_iter().next().unwrap() {
        LookupAction::Finish(LookupResult::Addresses(Err(err))) => err,
        _ => unreachable!(),
    };
    assert!(err.is_dns());
    assert_eq!(
        EndpointDiscoveryErrorKind::classify(&err),
        EndpointDiscoveryErrorKind::Permanent
    );

    // Same-step Endpoints abort_fatal: cached multi-address AAAA queues ProbeRoutes(1),
    // then A hits RNG failure in the same step -> must strip ProbeRoutes(1) WITHOUT
    // emitting an orphan CancelRouteProbe(1).
    let mut env_ep =
        TestEnv::new(true).with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    let ep_name = name("ep-fatal.test.");
    let _ = env_ep.cache.insert_positive(
        CacheKey::new(ep_name.clone(), RecordType::Aaaa, CacheScope::Global),
        PositiveEntryInput {
            records: vec![
                aaaa_rr("ep-fatal.test.", 60, "2001:db8::1"),
                aaaa_rr("ep-fatal.test.", 60, "2001:db8::2"),
            ],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: "192.0.2.53:53".parse().unwrap(),
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_ep.now,
    );
    let mut fail_rng = LimitedRng {
        remaining: 0,
        inner: SeededDnsRng::new(7),
    };
    let mut m_ep = LookupMachine::new(
        endpoints_mode(endpoint_query("ep-fatal.test.")),
        None,
        env_ep.current(),
        env_ep.machine_config.clone(),
    );
    m_ep.start(
        &mut env_ep.cache,
        &mut env_ep.tracker,
        &mut fail_rng,
        LookupTime::same(env_ep.now),
        env_ep.wall_now,
    );
    let ep_actions = drain_actions(&mut m_ep);
    assert_eq!(
        ep_actions.len(),
        1,
        "same-step abort_fatal must strip unsent ProbeRoutes without emitting orphan CancelRouteProbe: {ep_actions:?}"
    );
    assert!(matches!(
        &ep_actions[0],
        LookupAction::Finish(LookupResult::Endpoints(Err(err)))
            if matches!(err.dns(), Some(DnsError::Entropy { .. }))
    ));

    // Subsequent-step Endpoints abort_fatal: AAAA returns 2 addresses on step 1
    // (emitting and draining ProbeRoutes(1)), then A returns a CNAME hop on step 2
    // whose follow-up query hits RNG failure -> MUST emit CancelRouteProbe(1) + Finish.
    let mut env_step2 = TestEnv::new(true);
    let mut step2_rng = LimitedRng {
        remaining: 4, // 2 draws for initial AAAA + 2 draws for initial A; CNAME follow-up fails
        inner: SeededDnsRng::new(13),
    };
    let mut m_step2 = LookupMachine::new(
        endpoints_mode(endpoint_query("step2-fatal.test.")),
        None,
        env_step2.current(),
        env_step2.machine_config.clone(),
    );
    m_step2.start(
        &mut env_step2.cache,
        &mut env_step2.tracker,
        &mut step2_rng,
        LookupTime::same(env_step2.now),
        env_step2.wall_now,
    );
    let (a_q, aaaa_q) = take_dual_queries(drain_actions(&mut m_step2), "step2-fatal.test.");
    let v6_pkt = encode_reply(
        &aaaa_q.message,
        Rcode::NoError,
        false,
        vec![
            aaaa_rr("step2-fatal.test.", 60, "2001:db8::1"),
            aaaa_rr("step2-fatal.test.", 60, "2001:db8::2"),
        ],
        Vec::new(),
    );
    m_step2.handle_event(
        LookupEvent::ExchangeResponse {
            id: aaaa_q.id,
            from: aaaa_q.server.addr,
            transport: aaaa_q.transport.kind(),
            packet: &v6_pkt,
            now: LookupTime::same(env_step2.now),
        },
        &mut env_step2.cache,
        &mut env_step2.tracker,
        &mut step2_rng,
        env_step2.wall_now,
    );
    let step1_actions = drain_actions(&mut m_step2);
    let LookupAction::ProbeRoutes {
        id: drained_probe_id,
        ..
    } = step1_actions[0]
    else {
        panic!("expected ProbeRoutes on step 1, got {step1_actions:?}");
    };
    assert!(m_step2.is_route_probe_active(drained_probe_id));

    let cname_pkt = encode_reply(
        &a_q.message,
        Rcode::NoError,
        false,
        vec![cname_rr("step2-fatal.test.", 60, "target-fatal.test.")],
        Vec::new(),
    );
    m_step2.handle_event(
        LookupEvent::ExchangeResponse {
            id: a_q.id,
            from: a_q.server.addr,
            transport: a_q.transport.kind(),
            packet: &cname_pkt,
            now: LookupTime::same(env_step2.now),
        },
        &mut env_step2.cache,
        &mut env_step2.tracker,
        &mut step2_rng,
        env_step2.wall_now,
    );
    let step2_actions = drain_actions(&mut m_step2);
    assert!(m_step2.is_complete());
    assert!(!m_step2.is_route_probe_active(drained_probe_id));
    assert!(
        matches!(
            step2_actions.as_slice(),
            [
                LookupAction::CancelRouteProbe { id },
                LookupAction::Finish(LookupResult::Endpoints(Err(err)))
            ] if *id == drained_probe_id && matches!(err.dns(), Some(DnsError::Entropy { .. }))
        ),
        "subsequent-step abort_fatal must cancel previously-drained ProbeRoutes: {step2_actions:?}"
    );
}

#[test]
fn ordinary_resolve_probe_routes_applies_rfc6724_and_honors_explicit_family_preference() {
    //= references/rfc/rfc6724.txt#section-1
    //= type=test
    //# The selection rules specified in this document MUST NOT be construed
    //# to override an application or upper layer's explicit choice of a
    //# legal destination or source address.
    let mut env = TestEnv::new(true);

    // 1. Default AddressFamily::Any: unreachable IPv6 loses to reachable IPv4 (Rule 1).
    let (mut m, actions) = env.start_resolve(ResolveRequest::new("dual-probe.test.", 443));
    let (a, aaaa) = take_dual_queries(actions, "dual-probe.test.");
    assert!(
        env.respond(
            &mut m,
            &aaaa,
            Rcode::NoError,
            vec![aaaa_rr("dual-probe.test.", 60, "2001:db8::1")],
            Vec::new(),
        )
        .is_empty()
    );
    let actions = env.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![a_rr("dual-probe.test.", 60, "198.51.100.1")],
        Vec::new(),
    );
    assert!(m.is_route_probe_active(RouteProbeId(1)));
    assert_eq!(RouteProbeId(1).as_u64(), 1);
    let actions = env.complete_route_probe(&mut m, actions, |dst| match dst.ip() {
        IpAddr::V6(_) => None,
        IpAddr::V4(_) => Some(SourceAddressInfo::from_ip("198.51.100.2".parse().unwrap())),
    });
    assert!(m.is_complete());
    assert!(!m.is_route_probe_active(RouteProbeId(1)));
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec![
            "198.51.100.1:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        ]
    );

    // 2. Explicit PreferIpv6 must not be overridden by RFC 6724 even when IPv6 is unreachable,
    //    while intra-family RFC 6724 ordering is preserved within IPv6.
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("explicit-pref.test.", 443)
            .with_address_family(AddressFamily::PreferIpv6),
    );
    let (a, aaaa) = take_dual_queries(actions, "explicit-pref.test.");
    assert!(
        env.respond(
            &mut m,
            &aaaa,
            Rcode::NoError,
            vec![
                aaaa_rr("explicit-pref.test.", 60, "fd11::1"),
                aaaa_rr("explicit-pref.test.", 60, "2001:db8::1"),
            ],
            Vec::new(),
        )
        .is_empty()
    );
    let actions = env.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![a_rr("explicit-pref.test.", 60, "198.51.100.1")],
        Vec::new(),
    );
    let actions = env.complete_route_probe(&mut m, actions, |dst| match dst.ip() {
        IpAddr::V6(_) => None,
        IpAddr::V4(_) => Some(SourceAddressInfo::from_ip("198.51.100.2".parse().unwrap())),
    });
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec![
            "[2001:db8::1]:443".parse().unwrap(),
            "[fd11::1]:443".parse().unwrap(),
            "198.51.100.1:443".parse().unwrap(),
        ]
    );

    // 3. Custom AddressSelectionPolicy (prefer IPv4 via ::ffff:0:0/96 -> 100) reorders Any.
    let prefer_v4_policy = AddressSelectionPolicy::default()
        .with_precedence(Ipv4Addr::UNSPECIFIED.into(), 0, 100)
        .unwrap();
    let mut env_custom = TestEnv::new(true).with_address_selection_policy(prefer_v4_policy);
    let (mut m, actions) = env_custom.start_resolve(ResolveRequest::new("policy.test.", 443));
    let (a, aaaa) = take_dual_queries(actions, "policy.test.");
    assert!(
        env_custom
            .respond(
                &mut m,
                &aaaa,
                Rcode::NoError,
                vec![aaaa_rr("policy.test.", 60, "2001:db8::1")],
                Vec::new(),
            )
            .is_empty()
    );
    let actions = env_custom.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![a_rr("policy.test.", 60, "10.1.2.3")],
        Vec::new(),
    );
    let actions = env_custom.complete_route_probe(&mut m, actions, |dst| match dst.ip() {
        IpAddr::V6(_) => Some(SourceAddressInfo::from_ip("2001:db8::2".parse().unwrap())),
        IpAddr::V4(_) => Some(SourceAddressInfo::from_ip("10.1.2.4".parse().unwrap())),
    });
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec![
            "10.1.2.3:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        ]
    );
}

#[test]
fn single_address_and_disabled_address_selection_skip_route_probing() {
    // 1. Single address never emits ProbeRoutes.
    let mut env = TestEnv::new(true);
    let (mut m, actions) = env.start_resolve(
        ResolveRequest::new("single.test.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let sent = take_single_query(actions);
    let actions = env.respond(
        &mut m,
        &sent,
        Rcode::NoError,
        vec![a_rr("single.test.", 60, "192.0.2.1")],
        Vec::new(),
    );
    assert!(m.is_complete());
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["192.0.2.1:443".parse().unwrap()]
    );

    // 2. Ipv4Only filters dual-stack hosts down to 1 address before probing.
    let mut env_hosts = TestEnv::new(true).with_hosts("2001:db8::1 h.test\n192.0.2.1 h.test\n");
    let (m, actions) = env_hosts.start_resolve(
        ResolveRequest::new("h.test", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    assert!(m.is_complete());
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec!["192.0.2.1:443".parse().unwrap()]
    );

    // 3. Disabled address_selection preserves raw wire order without emitting ProbeRoutes.
    let mut env_disabled = TestEnv::new(true).with_address_selection(false);
    let (mut m, actions) = env_disabled.start_resolve(ResolveRequest::new("raw.test.", 443));
    let (a, aaaa) = take_dual_queries(actions, "raw.test.");
    assert!(
        env_disabled
            .respond(
                &mut m,
                &aaaa,
                Rcode::NoError,
                vec![
                    aaaa_rr("raw.test.", 60, "fd11::1"),
                    aaaa_rr("raw.test.", 60, "2001:db8::1"),
                ],
                Vec::new(),
            )
            .is_empty()
    );
    let actions = env_disabled.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![a_rr("raw.test.", 60, "192.0.2.1")],
        Vec::new(),
    );
    assert!(m.is_complete());
    assert_eq!(
        expect_finish_addresses(actions).unwrap(),
        vec![
            "[fd11::1]:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
        ]
    );
}

#[test]
fn endpoint_discovery_probe_routes_sorts_multi_address_family_and_locks_search_candidates() {
    let mut env = TestEnv::new(true).with_search(&["corp.test", "prod.test"]);
    let (mut m, actions) = env.start_endpoints(endpoint_query("api"));
    let (a, aaaa) = take_dual_queries(actions, "api.corp.test.");

    // A settles with NODATA (buffered because search candidate is unlocked).
    assert!(
        env.respond(
            &mut m,
            &a,
            Rcode::NoError,
            Vec::new(),
            vec![soa_rr("corp.test.", 30, 30)],
        )
        .is_empty()
    );

    // AAAA settles with 2 addresses (ULA + global) -> emits ProbeRoutes, does NOT finalize yet.
    let actions = env.respond(
        &mut m,
        &aaaa,
        Rcode::NoError,
        vec![
            aaaa_rr("api.corp.test.", 60, "fd22::1"),
            aaaa_rr("api.corp.test.", 60, "2001:db8:1::1"),
        ],
        Vec::new(),
    );
    assert!(!m.is_complete());
    let LookupAction::ProbeRoutes {
        id,
        ref destinations,
    } = actions[0]
    else {
        panic!("expected ProbeRoutes, got {actions:?}");
    };
    assert_eq!(destinations.len(), 2);
    assert!(m.is_route_probe_active(id));

    // Stale probe ID is ignored safely.
    assert!(
        env.deliver_route_probed(&mut m, RouteProbeId(999), &[])
            .is_empty()
    );
    assert!(m.is_route_probe_active(id));

    // Completing the probe sorts global before ULA, locks candidate, flushes buffered A NoData, and finishes.
    let actions = env.complete_route_probe(&mut m, actions, |dst| {
        if dst.ip() == "fd22::1".parse::<IpAddr>().unwrap() {
            Some(SourceAddressInfo {
                mobility: SourceMobility::CareOf,
                ..SourceAddressInfo::from_ip("fd22::2".parse().unwrap())
            })
        } else {
            Some(SourceAddressInfo::from_ip("2001:db8:1::2".parse().unwrap()))
        }
    });
    assert!(m.is_complete());
    assert!(!m.is_route_probe_active(id));
    assert_eq!(
        actions.len(),
        3,
        "expected AAAA answer + buffered A NoData + Finish: {actions:?}"
    );
    match &actions[0] {
        LookupAction::EmitAnswer(ans) => {
            assert_eq!(ans.families, EndpointFamilies::Ipv6);
            assert!(matches!(
                &ans.outcome,
                EndpointOutcome::Addresses(addrs)
                    if addrs == &[
                        "[2001:db8:1::1]:8443".parse().unwrap(),
                        "[fd22::1]:8443".parse().unwrap(),
                    ]
            ));
        }
        other => panic!("expected EmitAnswer(AAAA), got {other:?}"),
    }
    assert!(matches!(
        &actions[1],
        LookupAction::EmitAnswer(ans)
            if ans.families == EndpointFamilies::Ipv4
                && matches!(ans.outcome, EndpointOutcome::NoData)
    ));
    assert!(matches!(
        &actions[2],
        LookupAction::Finish(LookupResult::Endpoints(Ok(())))
    ));
}

#[test]
fn deadline_expiry_cancels_active_route_probes_in_both_ordinary_and_endpoint_modes() {
    // 1. Ordinary resolve deadline expiry during ProbingRoutes emits CancelRouteProbe + Timeout.
    let mut env = TestEnv::new(true);
    let dl = env.now.plus(Duration::from_secs(2));
    let (mut m, actions) =
        env.start_resolve_with_deadline(ResolveRequest::new("localhost", 443), Some(dl));
    let LookupAction::ProbeRoutes { id, .. } = actions[0] else {
        panic!("expected ProbeRoutes for dual-stack localhost, got {actions:?}");
    };
    assert_eq!(m.next_deadline(), Some(dl));
    assert!(m.is_route_probe_active(id));

    env.now = dl;
    let actions = env.expire_deadline(&mut m);
    assert!(m.is_complete());
    assert!(!m.is_route_probe_active(id));
    assert_eq!(actions.len(), 2);
    assert!(matches!(actions[0], LookupAction::CancelRouteProbe { id: cid } if cid == id));
    assert!(matches!(
        actions[1],
        LookupAction::Finish(LookupResult::Addresses(Err(AioductError::Timeout)))
    ));

    // 2. Endpoint discovery deadline after emitting A while AAAA ProbeRoutes is pending returns Ok(()).
    let q = endpoint_query("half-probe.test.");
    let (mut m, actions) =
        env.start_endpoints_with_deadline(q, Some(env.now.plus(Duration::from_secs(2))));
    let (a, aaaa) = take_dual_queries(actions, "half-probe.test.");
    let a_actions = env.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![a_rr("half-probe.test.", 60, "192.0.2.1")],
        Vec::new(),
    );
    let _a_ans = expect_single_answer(a_actions);
    let probe_actions = env.respond(
        &mut m,
        &aaaa,
        Rcode::NoError,
        vec![
            aaaa_rr("half-probe.test.", 60, "2001:db8::1"),
            aaaa_rr("half-probe.test.", 60, "2001:db8::2"),
        ],
        Vec::new(),
    );
    let LookupAction::ProbeRoutes { id: v6_probe, .. } = probe_actions[0] else {
        panic!("expected ProbeRoutes for AAAA, got {probe_actions:?}");
    };
    env.advance(Duration::from_secs(2));
    let actions = env.expire_deadline(&mut m);
    assert!(m.is_complete());
    assert!(!m.is_route_probe_active(v6_probe));
    assert_eq!(actions.len(), 2);
    assert!(matches!(
        actions[0],
        LookupAction::CancelRouteProbe { id } if id == v6_probe
    ));
    assert!(matches!(
        actions[1],
        LookupAction::Finish(LookupResult::Endpoints(Ok(())))
    ));
}

#[test]
fn route_probe_edge_cases_hosts_fallback_concurrent_probes_and_malformed_sources() {
    // 1. `[Dns, Files]` fallback in Endpoints mode to multi-address HostsTable triggers
    //    `ProbingRoutes(LocalEndpoints)` and handles both RouteProbed and DeadlineExpired.
    let mut env = TestEnv::new(true)
        .with_lookup_order(vec![LookupSource::Dns, LookupSource::Files])
        .with_hosts("198.51.100.10 fallback.test\n2001:db8::10 fallback.test\n");
    let (mut m, actions) = env.start_endpoints(endpoint_query("fallback.test."));
    let (a, aaaa) = take_dual_queries(actions, "fallback.test.");
    assert!(
        env.respond(&mut m, &a, Rcode::NxDomain, Vec::new(), Vec::new())
            .is_empty()
    );
    let probe_actions = env.respond(&mut m, &aaaa, Rcode::NxDomain, Vec::new(), Vec::new());
    let LookupAction::ProbeRoutes {
        id,
        ref destinations,
    } = probe_actions[0]
    else {
        panic!("expected ProbeRoutes for multi-address hosts fallback, got {probe_actions:?}");
    };
    assert_eq!(destinations.len(), 2);
    assert!(m.is_route_probe_active(id));
    // Short/mismatched sources slice (only 1 element for 2 destinations): entry 1 defaults to None
    // so entry 0 (reachable) beats entry 1 without panicking.
    let first_is_v4 = destinations[0].is_ipv4();
    let single_src = if first_is_v4 {
        vec![Some(SourceAddressInfo::from_ip(
            "198.51.100.2".parse().unwrap(),
        ))]
    } else {
        vec![Some(SourceAddressInfo::from_ip(
            "2001:db8::2".parse().unwrap(),
        ))]
    };
    let done = env.deliver_route_probed(&mut m, id, &single_src);
    assert!(m.is_complete());
    let ans = expect_single_answer_and_finish(done);
    assert!(matches!(
        ans.outcome,
        EndpointOutcome::Addresses(ref addrs) if addrs.len() == 2 && addrs[0] == destinations[0]
    ));
    // Post-completion RouteProbed is a safe no-op.
    assert!(env.deliver_route_probed(&mut m, id, &[]).is_empty());

    // 2. Concurrent multi-address A and AAAA probes in unlocked search Endpoints mode
    //    complete out-of-order cleanly, and RouteProbed arriving at `now >= deadline`
    //    expires instead of emitting stale answers.
    let mut env2 = TestEnv::new(true).with_search(&["a.test", "b.test"]);
    let (mut m2, actions) = env2.start_endpoints(endpoint_query("svc"));
    let (a, aaaa) = take_dual_queries(actions, "svc.a.test.");
    let p_v6 = env2.respond(
        &mut m2,
        &aaaa,
        Rcode::NoError,
        vec![
            aaaa_rr("svc.a.test.", 60, "fd11::1"),
            aaaa_rr("svc.a.test.", 60, "2001:db8::1"),
        ],
        Vec::new(),
    );
    let LookupAction::ProbeRoutes { id: id_v6, .. } = p_v6[0] else {
        panic!("expected ProbeRoutes for AAAA");
    };
    let p_v4 = env2.respond(
        &mut m2,
        &a,
        Rcode::NoError,
        vec![
            a_rr("svc.a.test.", 60, "192.0.2.1"),
            a_rr("svc.a.test.", 60, "198.51.100.1"),
        ],
        Vec::new(),
    );
    let LookupAction::ProbeRoutes { id: id_v4, .. } = p_v4[0] else {
        panic!("expected ProbeRoutes for A");
    };
    // Complete IPv4 probe first -> locks candidate & emits IPv4, still waiting for IPv6 probe.
    let a_done = env2.deliver_route_probed(
        &mut m2,
        id_v4,
        &[
            None,
            Some(SourceAddressInfo::from_ip("198.51.100.2".parse().unwrap())),
        ],
    );
    assert!(!m2.is_complete());
    let a_ans = expect_single_answer(a_done);
    assert!(matches!(
        a_ans.outcome,
        EndpointOutcome::Addresses(ref addrs)
            if addrs == &[
                "198.51.100.1:8443".parse().unwrap(),
                "192.0.2.1:8443".parse().unwrap(),
            ]
    ));
    // Complete IPv6 probe second -> emits IPv6 and finishes.
    let v6_done = env2.deliver_route_probed(
        &mut m2,
        id_v6,
        &[
            Some(SourceAddressInfo::from_ip("fd11::2".parse().unwrap())),
            Some(SourceAddressInfo::from_ip("2001:db8::2".parse().unwrap())),
        ],
    );
    assert!(m2.is_complete());
    let v6_ans = expect_single_answer_and_finish(v6_done);
    assert!(matches!(
        v6_ans.outcome,
        EndpointOutcome::Addresses(ref addrs)
            if addrs == &[
                "[2001:db8::1]:8443".parse().unwrap(),
                "[fd11::1]:8443".parse().unwrap(),
            ]
    ));

    // 3. RouteProbed arriving at `now >= deadline` triggers expiry and CancelRouteProbe.
    let dl = env.now.plus(Duration::from_secs(1));
    let (mut m3, actions) =
        env.start_resolve_with_deadline(ResolveRequest::new("localhost", 443), Some(dl));
    let LookupAction::ProbeRoutes { id: id3, .. } = actions[0] else {
        panic!("expected ProbeRoutes");
    };
    env.now = dl;
    let expired = env.deliver_route_probed(&mut m3, id3, &[]);
    assert!(m3.is_complete());
    assert!(matches!(
        expired.as_slice(),
        [
            LookupAction::CancelRouteProbe { id },
            LookupAction::Finish(LookupResult::Addresses(Err(AioductError::Timeout)))
        ] if *id == id3
    ));

    // 4. DNS Endpoints mode enforces explicit AddressFamily::PreferIpv6 / PreferIpv4
    //    after RFC 6724 sorting (RFC 6724 §1) even when an AAAA RRset mixes native
    //    IPv6 and IPv4-mapped IPv6 addresses.
    let prefer_v4_gai = AddressSelectionPolicy::parse_gai_conf(
        "precedence ::ffff:0:0/96 100\nprecedence ::/0 40\n",
    );
    let mut env_v6pref = TestEnv::new(true).with_address_selection_policy(prefer_v4_gai);
    let mut q_v6pref = endpoint_query("mapped-aaaa.test.");
    q_v6pref.address_family = AddressFamily::PreferIpv6;
    let (mut m_v6pref, actions) = env_v6pref.start_endpoints(q_v6pref);
    let (a_q, aaaa_q) = take_dual_queries(actions, "mapped-aaaa.test.");
    let probe_v6 = env_v6pref.respond(
        &mut m_v6pref,
        &aaaa_q,
        Rcode::NoError,
        vec![
            aaaa_rr("mapped-aaaa.test.", 60, "::ffff:192.0.2.1"),
            aaaa_rr("mapped-aaaa.test.", 60, "2001:db8::1"),
        ],
        Vec::new(),
    );
    let v6_done = env_v6pref.complete_route_probe(&mut m_v6pref, probe_v6, |dst| {
        if dst.ip() == "2001:db8::1".parse::<IpAddr>().unwrap() {
            Some(SourceAddressInfo::from_ip("2001:db8::2".parse().unwrap()))
        } else {
            Some(SourceAddressInfo::from_ip(
                "::ffff:192.0.2.2".parse().unwrap(),
            ))
        }
    });
    let v6_ans = expect_single_answer(v6_done);
    assert!(
        matches!(
            v6_ans.outcome,
            EndpointOutcome::Addresses(ref addrs)
                if addrs == &[
                    "[2001:db8::1]:8443".parse().unwrap(),
                    "[::ffff:192.0.2.1]:8443".parse().unwrap(),
                ]
        ),
        "PreferIpv6 in DNS Endpoints must not be inverted by IPv4-preferring gai.conf: {v6_ans:?}"
    );
    let _ = env_v6pref.respond(&mut m_v6pref, &a_q, Rcode::NoError, Vec::new(), Vec::new());

    // Conversely, PreferIpv4 with default (IPv6-preferring) policy keeps mapped IPv4 ahead of native IPv6.
    let mut env_v4pref = TestEnv::new(true);
    let mut q_v4pref = endpoint_query("mapped-aaaa-v4.test.");
    q_v4pref.address_family = AddressFamily::PreferIpv4;
    let (mut m_v4pref, actions) = env_v4pref.start_endpoints(q_v4pref);
    let (a_q2, aaaa_q2) = take_dual_queries(actions, "mapped-aaaa-v4.test.");
    let probe_v4 = env_v4pref.respond(
        &mut m_v4pref,
        &aaaa_q2,
        Rcode::NoError,
        vec![
            aaaa_rr("mapped-aaaa-v4.test.", 60, "2001:db8::1"),
            aaaa_rr("mapped-aaaa-v4.test.", 60, "::ffff:192.0.2.1"),
        ],
        Vec::new(),
    );
    let v4_done = env_v4pref.complete_route_probe(&mut m_v4pref, probe_v4, |dst| {
        if dst.ip() == "2001:db8::1".parse::<IpAddr>().unwrap() {
            Some(SourceAddressInfo::from_ip("2001:db8::2".parse().unwrap()))
        } else {
            Some(SourceAddressInfo::from_ip(
                "::ffff:192.0.2.2".parse().unwrap(),
            ))
        }
    });
    let v4_ans = expect_single_answer(v4_done);
    assert!(
        matches!(
            v4_ans.outcome,
            EndpointOutcome::Addresses(ref addrs)
                if addrs == &[
                    "[::ffff:192.0.2.1]:8443".parse().unwrap(),
                    "[2001:db8::1]:8443".parse().unwrap(),
                ]
        ),
        "PreferIpv4 in DNS Endpoints must not be inverted by IPv6-preferring default policy: {v4_ans:?}"
    );
    let _ = env_v4pref.respond(&mut m_v4pref, &a_q2, Rcode::NoError, Vec::new(), Vec::new());

    // 5. Additional state-machine edge coverage:
    //    - `is_route_probe_active` and `RouteProbed` in Idle / Running(Ordinary) / Completed
    //    - stale `RouteProbeId` during `ProbingRoutes`
    //    - `expire_deadline` during `ProbingRoutes(LocalEndpoints)` (`[Dns, Files]` fallback)
    //    - `filter_allowed_family` deduplicating IPv4 + mapped IPv4 under `Ipv4Only`.
    let mut idle_m = LookupMachine::new(
        resolve_mode(ResolveRequest::new("localhost", 443)),
        None,
        env.current(),
        env.machine_config.clone(),
    );
    assert!(!idle_m.is_route_probe_active(RouteProbeId(1)));
    assert!(
        env.deliver_route_probed(&mut idle_m, RouteProbeId(1), &[])
            .is_empty()
    );

    idle_m.start(
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        LookupTime::same(env.now),
        env.wall_now,
    );
    let probe_acts = drain_actions(&mut idle_m);
    let LookupAction::ProbeRoutes { id: local_id, .. } = probe_acts[0] else {
        panic!("expected ProbeRoutes for localhost");
    };
    assert_eq!(idle_m.next_deadline(), None);
    // Stale probe ID while in `ProbingRoutes` is ignored without completing.
    assert!(
        env.deliver_route_probed(&mut idle_m, RouteProbeId(999), &[])
            .is_empty()
    );
    assert!(idle_m.is_route_probe_active(local_id));
    let _ = env.complete_route_probe(&mut idle_m, probe_acts, |dst| {
        Some(SourceAddressInfo::from_ip(dst.ip()))
    });
    assert!(idle_m.is_complete());

    // `RouteProbed` while in `Running(Ordinary)` is a safe no-op.
    let (mut ord_m, _) = env.start_resolve(ResolveRequest::new("running-ord.test.", 443));
    assert!(!ord_m.is_route_probe_active(RouteProbeId(1)));
    assert!(
        env.deliver_route_probed(&mut ord_m, RouteProbeId(1), &[])
            .is_empty()
    );

    // `expire_deadline` while in `ProbingRoutes(LocalEndpoints)` cancels probe and times out.
    let mut env_fb = TestEnv::new(true)
        .with_lookup_order(vec![LookupSource::Dns, LookupSource::Files])
        .with_hosts("198.51.100.10 fb-dl.test\n2001:db8::10 fb-dl.test\n");
    let fb_q = endpoint_query("fb-dl.test.");
    let fb_dl = env_fb.now.plus(Duration::from_secs(2));
    let (mut fb_m, fb_acts) = env_fb.start_endpoints_with_deadline(fb_q, Some(fb_dl));
    let (fb_a, fb_aaaa) = take_dual_queries(fb_acts, "fb-dl.test.");
    assert!(
        env_fb
            .respond(&mut fb_m, &fb_a, Rcode::NxDomain, Vec::new(), Vec::new())
            .is_empty()
    );
    let fb_probe = env_fb.respond(&mut fb_m, &fb_aaaa, Rcode::NxDomain, Vec::new(), Vec::new());
    let LookupAction::ProbeRoutes { id: fb_pid, .. } = fb_probe[0] else {
        panic!("expected ProbeRoutes for hosts fallback");
    };
    assert_eq!(fb_m.next_deadline(), Some(fb_dl));
    env_fb.now = fb_dl;
    let fb_expired = env_fb.expire_deadline(&mut fb_m);
    assert!(matches!(
        fb_expired.as_slice(),
        [
            LookupAction::CancelRouteProbe { id },
            LookupAction::Finish(LookupResult::Endpoints(Err(AioductError::Timeout)))
        ] if *id == fb_pid
    ));

    // `filter_allowed_family` canonicalizes IPv4-mapped IPv6 before deduplication.
    let deduped_v4 = crate::dns::machine::lookup::plan::filter_allowed_family(
        vec![
            "192.0.2.1:443".parse().unwrap(),
            "[::ffff:192.0.2.1]:443".parse().unwrap(),
        ],
        AddressFamily::Ipv4Only,
    );
    assert_eq!(deduped_v4, vec!["192.0.2.1:443".parse().unwrap()]);
}

#[test]
fn family_cname_pointing_to_root_fails_inconsistent() {
    let mut env = TestEnv::new(true);
    let req = ResolveRequest::new("root-cname.example.test.", 443)
        .with_address_family(AddressFamily::Ipv4Only);
    let (mut m, acts) = env.start_resolve(req);
    let q = take_single_query(acts);
    let out = env.respond(
        &mut m,
        &q,
        Rcode::NoError,
        vec![Record::new(
            name("root-cname.example.test."),
            DnsClass::In,
            60,
            Rdata::Cname(Name::root()),
        )],
        vec![],
    );
    assert!(matches!(
        out.as_slice(),
        [LookupAction::Finish(LookupResult::Addresses(Err(
            AioductError::Io(_)
        )))]
    ));
}

#[test]
fn mono_time_pre_zero_crossing_and_clock_overflow_valid_until() {
    // 1. Pre-ZERO start crossing `MonoTime::ZERO` computes exact positive `valid_until`.
    let mut env =
        TestEnv::new(true).with_cache_config(DnsCacheConfig::default().with_max_entries(16));
    env.now = MonoTime::ZERO.minus(Duration::from_secs(10));
    let dl = MonoTime::ZERO.plus(Duration::from_secs(10));
    let (mut m, actions) =
        env.start_endpoints_with_deadline(endpoint_query("prezero.test."), Some(dl));
    let (a, aaaa) = take_dual_queries(actions, "prezero.test.");
    assert_eq!(
        m.next_deadline(),
        Some(MonoTime::ZERO.minus(Duration::from_secs(5)))
    );

    let a_ans = expect_single_answer(env.respond(
        &mut m,
        &a,
        Rcode::NoError,
        vec![a_rr("prezero.test.", 30, "192.0.2.50")],
        vec![],
    ));
    assert_eq!(
        a_ans.valid_until,
        Some(MonoTime::ZERO.plus(Duration::from_secs(20)))
    );

    let aaaa_ans = expect_single_answer_and_finish(env.respond(
        &mut m,
        &aaaa,
        Rcode::NoError,
        vec![],
        vec![soa_rr("test.", 25, 25)],
    ));
    assert_eq!(
        aaaa_ans.valid_until,
        Some(MonoTime::ZERO.plus(Duration::from_secs(15)))
    );

    // 2. Near-`MonoTime::MAX` triggers `NotCachedClockOverflow` in `DnsCache`
    //    while `FamilyTask` still settles cleanly with clamped `valid_until == MonoTime::MAX`.
    let mut env_max =
        TestEnv::new(true).with_cache_config(DnsCacheConfig::default().with_max_entries(16));
    env_max.now = MonoTime::MAX.minus(Duration::from_secs(5));
    let (mut m2, actions2) = env_max.start_endpoints(endpoint_query("maxclock.test."));
    let (a2, aaaa2) = take_dual_queries(actions2, "maxclock.test.");
    assert_eq!(a2.deadline, MonoTime::MAX);
    assert_eq!(aaaa2.deadline, MonoTime::MAX);

    let a2_ans = expect_single_answer(env_max.respond(
        &mut m2,
        &a2,
        Rcode::NoError,
        vec![a_rr("maxclock.test.", 30, "192.0.2.51")],
        vec![],
    ));
    assert_eq!(a2_ans.valid_until, Some(MonoTime::MAX));

    let aaaa2_ans = expect_single_answer_and_finish(env_max.respond(
        &mut m2,
        &aaaa2,
        Rcode::NoError,
        vec![],
        vec![soa_rr("test.", 30, 30)],
    ));
    assert_eq!(aaaa2_ans.valid_until, Some(MonoTime::MAX));
    assert!(env_max.cache.is_empty());
}

#[test]
fn mdns_policy_routing_domain_route_precedence_and_search_list_security() {
    //= references/rfc/rfc6762.txt#section-21
    //= type=test
    //# To avoid this, a host MUST NOT append the search suffix ".local.", if
    //# present, to any relative (partially qualified) host name containing
    //# two or more labels.
    let take_for = |acts: Vec<LookupAction>, host: &str, rtype: RecordType| -> SentQuery {
        let q = take_single_query(acts);
        assert_eq!(q.qname(), &name(host));
        assert_eq!(q.qtype(), rtype);
        q
    };

    let unicast_srv: SocketAddr = "198.51.100.53:53".parse().unwrap();
    let cluster_srv: SocketAddr = "198.51.100.99:53".parse().unwrap();

    // 1. Default `MdnsPolicy::Disabled` sends `.local.` to unicast upstream.
    let mut env_off = TestEnv::new(false);
    assert_eq!(env_off.snapshot.config.mdns_policy(), MdnsPolicy::Disabled);
    let (_m_off, acts_off) = env_off.start_resolve(
        ResolveRequest::new("api.svc.cluster.local.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let q_off = take_for(acts_off, "api.svc.cluster.local.", RecordType::A);
    assert_eq!(q_off.transport, QueryTransport::Udp);

    // 2. `MdnsPolicy::Rfc6762` routes `.local.` and link-local reverse domains
    //    to `QueryTransport::Mdns` with zero unicast leak, even when unicast
    //    `name_servers` are configured or empty.
    let mut env = TestEnv::new(false);
    env.snapshot.config = DnsConfig::from_name_servers([NameServer::udp(unicast_srv).unwrap()])
        .with_lookup_order([LookupSource::Dns])
        .with_domain_route(
            DomainRoute::new("cluster.local", [NameServer::udp(cluster_srv).unwrap()]).unwrap(),
        )
        .with_search(["local"])
        .with_mdns(MdnsPolicy::Rfc6762);

    // 2a. Explicit `DomainRoute("cluster.local")` overrides mDNS.
    let (_m_route, acts_route) = env.start_resolve(
        ResolveRequest::new("api.svc.cluster.local.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let q_route = take_for(acts_route, "api.svc.cluster.local.", RecordType::A);
    assert_eq!(q_route.transport, QueryTransport::Udp);
    assert_eq!(q_route.server.addr, cluster_srv);

    // 2b. Sibling `.local.` routes to mDNS and NEVER falls back to unicast.
    let (mut m_mdns, acts_mdns) = env.start_resolve(
        ResolveRequest::new("printer.local.", 80).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_mdns = take_for(acts_mdns, "printer.local.", RecordType::A);
    assert_eq!(q_mdns.transport, QueryTransport::Mdns);
    assert_eq!(q_mdns.server.addr, MDNS_IPV4_ADDR);

    // Timeout round 1 -> retry mDNS; timeout round 2 -> fail without ever querying unicast.
    env.advance(Duration::from_secs(1));
    m_mdns.handle_event(
        LookupEvent::ExchangeTimeout {
            id: q_mdns.id,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let q_retry = take_for(drain_actions(&mut m_mdns), "printer.local.", RecordType::A);
    assert_eq!(q_retry.transport, QueryTransport::Mdns);
    env.advance(Duration::from_secs(1));
    m_mdns.handle_event(
        LookupEvent::ExchangeTimeout {
            id: q_retry.id,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let err = expect_finish_addresses(drain_actions(&mut m_mdns)).unwrap_err();
    assert_eq!(err.dns(), Some(&DnsError::TimedOut));

    // 2c. Link-local reverse domains (`254.169.in-addr.arpa.` and `8.e.f.ip6.arpa.`)
    //     route to mDNS as well.
    for rev in ["1.2.254.169.in-addr.arpa.", "1.0.0.0.8.e.f.ip6.arpa."] {
        let (_m_rev, acts_rev) = env.start_resolve(
            ResolveRequest::new(rev, 80).with_address_family(AddressFamily::Ipv4Only),
        );
        let q_rev = take_for(acts_rev, rev, RecordType::A);
        assert_eq!(q_rev.transport, QueryTransport::Mdns);
    }

    // 2d. RFC 6762 §21: multi-label relative name (`www.example.com`) MUST NOT
    //     append `.local.` from the search list; single-label `printer` MAY.
    let (mut m_multi, acts_multi) = env.start_resolve(
        ResolveRequest::new("www.example.com", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_multi = take_for(acts_multi, "www.example.com.", RecordType::A);
    assert_eq!(q_multi.transport, QueryTransport::Udp);
    let nx_acts = env.respond(
        &mut m_multi,
        &q_multi,
        Rcode::NxDomain,
        vec![],
        vec![soa_rr("com.", 60, 60)],
    );
    // Must finish without issuing `www.example.com.local.` to mDNS!
    assert!(expect_finish_addresses(nx_acts).is_err());

    let (_m_single, acts_single) = env.start_resolve(
        ResolveRequest::new("printer", 80).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_single = take_for(acts_single, "printer.local.", RecordType::A);
    assert_eq!(q_single.transport, QueryTransport::Mdns);

    // 2e. Works even with zero unicast name servers configured.
    let mut env_empty = TestEnv::new(false);
    env_empty.snapshot.config = DnsConfig::default()
        .with_lookup_order([LookupSource::Dns])
        .with_mdns(MdnsPolicy::Rfc6762);
    let (_m_e, acts_e) = env_empty.start_resolve(
        ResolveRequest::new("solo.local.", 80).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_e = take_for(acts_e, "solo.local.", RecordType::A);
    assert_eq!(q_e.transport, QueryTransport::Mdns);
}

#[test]
fn mdns_cache_scope_cname_boundary_ipv6_scope_id_and_protection_isolation() {
    let take_for = |acts: Vec<LookupAction>, host: &str, rtype: RecordType| -> SentQuery {
        let q = take_single_query(acts);
        assert_eq!(q.qname(), &name(host));
        assert_eq!(q.qtype(), rtype);
        q
    };

    let doh_server = NameServer::new(
        "198.51.100.44:443".parse().unwrap(),
        NameServerProtocol::DoH {
            endpoint: Arc::new(
                parse_doh_endpoint_url("https://dns.example.test/dns-query").unwrap(),
            ),
        },
    );

    let mut env =
        TestEnv::new(false).with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env.snapshot.config = DnsConfig::from_name_servers([doh_server])
        .with_lookup_order([LookupSource::Dns])
        .with_trust_ad(true)
        .with_mdns(MdnsPolicy::Rfc6762);

    // 1. Even with global DoH + `trust_ad(true)`, `.local.` is NEVER considered
    //    cryptographically protected DNS (RFC 9460 §3.1 + RFC 6762 §18.9).
    let local_req = ResolveRequest::new("device.local.", 443);
    assert!(!is_resolve_pre_query_protected(
        &local_req,
        &env.snapshot,
        &env.view
    ));
    let global_req = ResolveRequest::new("api.example.com.", 443);
    assert!(is_resolve_pre_query_protected(
        &global_req,
        &env.snapshot,
        &env.view
    ));

    // 2. Link-local IPv6 `AAAA` answer over mDNS inherits responder's `scope_id`
    //    on BOTH the initial live response AND subsequent cached hits (clamped
    //    to <= 10s per RFC 6762 §6.7).
    let (mut m, acts) = env.start_resolve(
        ResolveRequest::new("fe80host.local.", 8080).with_address_family(AddressFamily::Ipv6Only),
    );
    let q = take_for(acts, "fe80host.local.", RecordType::Aaaa);
    assert_eq!(q.transport, QueryTransport::Mdns);

    let link_local_responder =
        SocketAddr::V6(SocketAddrV6::new("fe80::1234".parse().unwrap(), 5353, 0, 7));
    let v6_reply = encode_message(
        &Message {
            header: crate::dns::wire::Header {
                id: q.message.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                z: false,
                ad: true, // MUST be ignored on mDNS
                cd: false,
                rcode: Rcode::NoError,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 0,
            },
            questions: q.message.questions.clone(),
            answers: vec![aaaa_rr("fe80host.local.", 3600, "fe80::1234")],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        },
        WireMode::Multicast,
    )
    .unwrap();
    m.handle_event(
        LookupEvent::ExchangeResponse {
            id: q.id,
            from: link_local_responder,
            transport: QueryTransportKind::Mdns,
            packet: &v6_reply,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let addrs = expect_finish_addresses(drain_actions(&mut m)).unwrap();
    let expected_sa = SocketAddr::V6(SocketAddrV6::new("fe80::1234".parse().unwrap(), 8080, 0, 7));
    assert_eq!(addrs, vec![expected_sa]);

    // Cache hit at t+5s preserves scope_id and `authenticated_data == false`,
    // and expires at t+10s due to RFC 6762 §6.7 clamping.
    let cached_key = CacheKey::new(name("fe80host.local."), RecordType::Aaaa, CacheScope::Mdns);
    let entry = env
        .cache
        .lookup(&cached_key, env.now.plus(Duration::from_secs(5)))
        .expect("mDNS answer must be cached under CacheScope::Mdns");
    match entry {
        CacheEntry::Positive(pos) => {
            assert!(!pos.authenticated_data, "mDNS must never set AD=true");
            assert_eq!(pos.valid_until, env.now.plus(Duration::from_secs(10)));
        }
        other => panic!("expected positive cache entry, got {other:?}"),
    }
    env.advance(Duration::from_secs(5));
    let (_m_cached, acts_cached) = env.start_resolve(
        ResolveRequest::new("fe80host.local.", 8080).with_address_family(AddressFamily::Ipv6Only),
    );
    assert_eq!(
        expect_finish_addresses(acts_cached).unwrap(),
        vec![expected_sa]
    );
    assert!(
        env.cache
            .lookup(&cached_key, env.now.plus(Duration::from_secs(5)))
            .is_none(),
        "RFC 6762 §6.7 clamped 10s mDNS entry must expire at t+10s"
    );

    // 3. CNAME boundary isolation: an mDNS responder answering
    //    `evil.local. CNAME bank.example.com.` + forged `bank.example.com. A`
    //    MUST NOT poison `CacheScope::Global` and must chase `bank.example.com.`
    //    over the configured upstream instead.
    let (mut m_cname, acts_cname) = env.start_resolve(
        ResolveRequest::new("evil.local.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_cname = take_for(acts_cname, "evil.local.", RecordType::A);
    assert_eq!(q_cname.transport, QueryTransport::Mdns);

    let poison_reply = encode_message(
        &Message {
            header: crate::dns::wire::Header {
                id: q_cname.message.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                z: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qdcount: 1,
                ancount: 2,
                nscount: 0,
                arcount: 0,
            },
            questions: q_cname.message.questions.clone(),
            answers: vec![
                cname_rr("evil.local.", 120, "bank.example.com."),
                a_rr("bank.example.com.", 120, "192.168.1.250"),
            ],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        },
        WireMode::Multicast,
    )
    .unwrap();
    m_cname.handle_event(
        LookupEvent::ExchangeResponse {
            id: q_cname.id,
            from: "192.168.1.250:5353".parse().unwrap(),
            transport: QueryTransportKind::Mdns,
            packet: &poison_reply,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let follow_up = take_for(
        drain_actions(&mut m_cname),
        "bank.example.com.",
        RecordType::A,
    );
    assert!(
        matches!(follow_up.transport, QueryTransport::DoH { .. }),
        "cross-scope CNAME from mDNS must chase global target on upstream DoH, got {:?}",
        follow_up.transport
    );
    assert!(
        env.cache
            .lookup(
                &CacheKey::new(name("bank.example.com."), RecordType::A, CacheScope::Global),
                env.now,
            )
            .is_none(),
        "forged global A record inside mDNS packet must not poison Global cache"
    );

    // 4. Unqualified `printer.local` (no trailing dot!) with `search = ["corp.example.com"]`
    //    and `ndots = 5` MUST NOT expand to `printer.local.corp.example.com.` or
    //    falsely claim protected DNS (RFC 6762 §§3, 22.1).
    env.snapshot.config = env
        .snapshot
        .config
        .clone()
        .with_search(["corp.example.com"])
        .with_ndots(5);
    assert!(!is_resolve_pre_query_protected(
        &ResolveRequest::new("printer.local", 443),
        &env.snapshot,
        &env.view,
    ));
    let (_m_unqual, acts_unqual) = env.start_resolve(
        ResolveRequest::new("printer.local", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_unqual = take_for(acts_unqual, "printer.local.", RecordType::A);
    assert_eq!(q_unqual.transport, QueryTransport::Mdns);

    // 5. Synthesized RFC 6762 §6.1 NSEC under `EndpointQuery` yields `EndpointOutcome::NoData`
    //    (NOT `Failed`), caches for <= 10s, and settles in-packet `CNAME + NSEC` in one RTT.
    let mut eq = endpoint_query("v4only-device.local.");
    eq.address_family = AddressFamily::Ipv6Only;
    let (mut m_ep, acts_ep) = env.start_endpoints(eq.clone());
    let q_ep = take_for(acts_ep, "v4only-device.local.", RecordType::Aaaa);
    let nsec_reply = encode_message(
        &Message {
            header: Header {
                id: q_ep.message.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                z: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 0,
            },
            questions: q_ep.message.questions.clone(),
            answers: vec![Record::new(
                name("v4only-device.local."),
                DnsClass::In,
                120,
                Rdata::Nsec(NsecRecord::from_types(
                    name("v4only-device.local."),
                    &[RecordType::A],
                )),
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        },
        WireMode::Multicast,
    )
    .unwrap();
    m_ep.handle_event(
        LookupEvent::ExchangeMdnsResponse {
            id: q_ep.id,
            from: "192.168.1.40:5353".parse().unwrap(),
            scope_id: 4,
            packet: &nsec_reply,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let ep_ans = expect_single_answer_and_finish(drain_actions(&mut m_ep));
    assert!(
        matches!(ep_ans.outcome, EndpointOutcome::NoData),
        "mDNS synthesized NSEC must yield EndpointOutcome::NoData, got {:?}",
        ep_ans.outcome
    );
    assert_eq!(
        ep_ans.valid_until,
        Some(env.now.plus(Duration::from_secs(10)))
    );
    // Subsequent lookup within 10s hits cached mDNS NoData with 0 wire queries.
    let (_m_ep2, acts_ep2) = env.start_endpoints(eq);
    let ep_ans2 = expect_single_answer_and_finish(acts_ep2);
    assert!(matches!(ep_ans2.outcome, EndpointOutcome::NoData));

    // 6. IPv4 mDNS responder answering `AAAA fe80::...` with inferred `scope_id`
    //    preserves `scope_id` on both live and cached answers.
    let (mut m_v4s, acts_v4s) = env.start_resolve(
        ResolveRequest::new("dual-v4reply.local.", 8080)
            .with_address_family(AddressFamily::Ipv6Only),
    );
    let q_v4s = take_for(acts_v4s, "dual-v4reply.local.", RecordType::Aaaa);
    let v4_v6_reply = encode_message(
        &Message {
            header: Header {
                id: q_v4s.message.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                z: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 0,
            },
            questions: q_v4s.message.questions.clone(),
            answers: vec![aaaa_rr("dual-v4reply.local.", 120, "fe80::5555")],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        },
        WireMode::Multicast,
    )
    .unwrap();
    m_v4s.handle_event(
        LookupEvent::ExchangeMdnsResponse {
            id: q_v4s.id,
            from: "192.168.1.55:5353".parse().unwrap(),
            scope_id: 6,
            packet: &v4_v6_reply,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let expected_v4s = SocketAddr::V6(SocketAddrV6::new("fe80::5555".parse().unwrap(), 8080, 0, 6));
    assert_eq!(
        expect_finish_addresses(drain_actions(&mut m_v4s)).unwrap(),
        vec![expected_v4s]
    );
    let (_m_v4s_cached, acts_v4s_cached) = env.start_resolve(
        ResolveRequest::new("dual-v4reply.local.", 8080)
            .with_address_family(AddressFamily::Ipv6Only),
    );
    assert_eq!(
        expect_finish_addresses(acts_v4s_cached).unwrap(),
        vec![expected_v4s]
    );

    // 7. When caching is disabled (`max_entries = 0`) and `min_positive_ttl` > 10s,
    //    mDNS `LookupEndpointAnswer::valid_until` still honors the RFC 6762 §6.7 10s
    //    cap and never extends `TTL == 0` goodbye records.
    let mut disabled_env = TestEnv::new(true);
    disabled_env.snapshot.config = env.snapshot.config.clone();
    disabled_env.cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(0)
            .with_min_positive_ttl(Duration::from_secs(60)),
    );
    for (host, ttl, expected_delta) in [
        ("goodbye-disabled.local.", 0u32, Duration::ZERO),
        ("clamped-disabled.local.", 120u32, Duration::from_secs(10)),
    ] {
        let mut eq = endpoint_query(host);
        eq.address_family = AddressFamily::Ipv4Only;
        let (mut m, acts) = disabled_env.start_endpoints(eq);
        let q = take_for(acts, host, RecordType::A);
        let reply = encode_message(
            &Message {
                header: Header {
                    id: q.message.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: false,
                    ra: false,
                    z: false,
                    ad: false,
                    cd: false,
                    rcode: Rcode::NoError,
                    qdcount: 1,
                    ancount: 1,
                    nscount: 0,
                    arcount: 0,
                },
                questions: q.message.questions,
                answers: vec![a_rr(host, ttl, "192.168.1.88")],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            },
            WireMode::Multicast,
        )
        .unwrap();
        m.handle_event(
            LookupEvent::ExchangeMdnsResponse {
                id: q.id,
                from: "192.168.1.88:5353".parse().unwrap(),
                scope_id: 0,
                packet: &reply,
                now: LookupTime::same(disabled_env.now),
            },
            &mut disabled_env.cache,
            &mut disabled_env.tracker,
            &mut disabled_env.rng,
            disabled_env.wall_now,
        );
        let ans = expect_single_answer_and_finish(drain_actions(&mut m));
        assert_eq!(ans.valid_until, Some(disabled_env.now.plus(expected_delta)));
    }
}

// ── Pure Sans-IO DNSSEC integration tests (Miri-safe via MockDnssecCrypto) ───

pub(super) struct MockSignedHierarchy {
    pub(super) root_key: DnskeyRecord,
    pub(super) com_key: DnskeyRecord,
    pub(super) example_key: DnskeyRecord,
    pub(super) wall_now_secs: u32,
    pub(super) inception: u32,
    pub(super) expiration: u32,
}

impl MockSignedHierarchy {
    pub(super) fn new() -> Self {
        let make_key = |seed: u8| DnskeyRecord {
            flags: DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP,
            protocol: DNSKEY_PROTOCOL_DNSSEC,
            algorithm: 15, // ED25519
            public_key: vec![seed; 32],
        };
        Self {
            root_key: make_key(0x11),
            com_key: make_key(0x22),
            example_key: make_key(0x33),
            wall_now_secs: 1_700_000_000,
            inception: 1_699_999_000,
            expiration: 1_700_003_600,
        }
    }

    pub(super) fn root_trust_anchor(&self) -> DnssecTrustAnchor {
        let digest = crate::sha256::compute(&self.root_key.ds_digest_input(&Name::root())).to_vec();
        DnssecTrustAnchor::from_ds(
            ".",
            self.root_key.key_tag(),
            self.root_key.algorithm,
            2,
            digest,
        )
        .unwrap()
    }

    pub(super) fn ds_for(&self, child_zone: &Name, child_key: &DnskeyRecord, ttl: u32) -> Record {
        let digest = crate::sha256::compute(&child_key.ds_digest_input(child_zone)).to_vec();
        Record::new(
            child_zone.clone(),
            DnsClass::In,
            ttl,
            Rdata::Ds(DsRecord {
                key_tag: child_key.key_tag(),
                algorithm: child_key.algorithm,
                digest_type: 2,
                digest,
            }),
        )
    }

    pub(super) fn sign_rrset(
        &self,
        zone: &Name,
        key: &DnskeyRecord,
        rrset: &[Record],
        expiration: u32,
    ) -> Record {
        self.sign_rrset_with_labels(
            zone,
            key,
            rrset,
            rrset[0].name.label_count() as u8,
            expiration,
        )
    }

    pub(super) fn sign_rrset_with_labels(
        &self,
        zone: &Name,
        key: &DnskeyRecord,
        rrset: &[Record],
        labels: u8,
        expiration: u32,
    ) -> Record {
        let owner = &rrset[0].name;
        let ttl = rrset[0].raw_ttl;
        let mut rrsig = RrsigRecord {
            type_covered: rrset[0].rtype(),
            algorithm: key.algorithm,
            labels,
            orig_ttl: ttl,
            expiration,
            inception: self.inception,
            key_tag: key.key_tag(),
            signer_name: zone.to_lowercase(),
            signature: Vec::new(),
        };
        let refs: Vec<&Record> = rrset.iter().collect();
        let signed = encode_rrsig_signed_data(owner, DnsClass::In, &rrsig, &refs).unwrap();
        rrsig.signature = MockDnssecCrypto::sign(key.algorithm, &key.public_key, &signed);
        Record::new(owner.clone(), DnsClass::In, ttl, Rdata::Rrsig(rrsig))
    }

    /// Answer any `DNSKEY` or `DS` validation sub-query for the 3-level hierarchy
    /// `"." -> "com." -> "example.com."` plus unsigned child `"unsigned.example.com."`.
    pub(super) fn answer_chain_subquery(
        &self,
        query: &Message,
    ) -> Option<(Rcode, Vec<Record>, Vec<Record>)> {
        let q = &query.questions[0];
        let qname_lc = q.qname.to_lowercase();
        match (qname_lc.to_fqdn().as_str(), q.qtype) {
            (".", RecordType::Dnskey) => {
                let rr = Record::new(
                    Name::root(),
                    DnsClass::In,
                    300,
                    Rdata::Dnskey(self.root_key.clone()),
                );
                let sig = self.sign_rrset(
                    &Name::root(),
                    &self.root_key,
                    std::slice::from_ref(&rr),
                    self.expiration,
                );
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("com.", RecordType::Ds) => {
                let rr = self.ds_for(&name("com."), &self.com_key, 300);
                let sig = self.sign_rrset(
                    &Name::root(),
                    &self.root_key,
                    std::slice::from_ref(&rr),
                    self.expiration,
                );
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("com.", RecordType::Dnskey) => {
                let rr = Record::new(
                    name("com."),
                    DnsClass::In,
                    300,
                    Rdata::Dnskey(self.com_key.clone()),
                );
                let sig = self.sign_rrset(
                    &name("com."),
                    &self.com_key,
                    std::slice::from_ref(&rr),
                    self.expiration,
                );
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("example.com.", RecordType::Ds) => {
                let rr = self.ds_for(&name("example.com."), &self.example_key, 300);
                let sig = self.sign_rrset(
                    &name("com."),
                    &self.com_key,
                    std::slice::from_ref(&rr),
                    self.expiration,
                );
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("example.com.", RecordType::Dnskey) => {
                let rr = Record::new(
                    name("example.com."),
                    DnsClass::In,
                    300,
                    Rdata::Dnskey(self.example_key.clone()),
                );
                let sig = self.sign_rrset(
                    &name("example.com."),
                    &self.example_key,
                    std::slice::from_ref(&rr),
                    self.expiration,
                );
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("unsigned.example.com.", RecordType::Ds) => {
                // Signed NSEC at `unsigned.example.com.` with NS (and NO DS / CNAME)
                // proves an insecure delegation per RFC 4035 §5.2.
                let nsec = Record::new(
                    name("unsigned.example.com."),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("www.example.com."),
                        &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
                    )),
                );
                let nsec_sig = self.sign_rrset(
                    &name("example.com."),
                    &self.example_key,
                    std::slice::from_ref(&nsec),
                    self.expiration,
                );
                let soa = soa_rr("example.com.", 120, 120);
                let soa_sig = self.sign_rrset(
                    &name("example.com."),
                    &self.example_key,
                    std::slice::from_ref(&soa),
                    self.expiration,
                );
                Some((
                    Rcode::NoError,
                    Vec::new(),
                    vec![soa, soa_sig, nsec, nsec_sig],
                ))
            }
            (fqdn, RecordType::Ds) if fqdn.ends_with(".example.com.") => {
                // Signed NSEC at an in-zone leaf (NO NS, NO DS) proves the name
                // is NOT a delegated child zone (RFC 4035 §5.2 InZone).
                let next_name = name("zzzz.example.com.");
                let nsec = Record::new(
                    qname_lc.clone(),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        next_name,
                        &[
                            RecordType::A,
                            RecordType::Aaaa,
                            RecordType::Https,
                            RecordType::Nsec,
                            RecordType::Rrsig,
                        ],
                    )),
                );
                let nsec_sig = self.sign_rrset(
                    &name("example.com."),
                    &self.example_key,
                    std::slice::from_ref(&nsec),
                    self.expiration,
                );
                let soa = soa_rr("example.com.", 120, 120);
                let soa_sig = self.sign_rrset(
                    &name("example.com."),
                    &self.example_key,
                    std::slice::from_ref(&soa),
                    self.expiration,
                );
                Some((
                    Rcode::NoError,
                    Vec::new(),
                    vec![soa, soa_sig, nsec, nsec_sig],
                ))
            }
            _ => None,
        }
    }
}

#[test]
fn dnssec_full_chain_warm_zone_trust_ttl_clamping_and_insecure_delegation() {
    let hierarchy = MockSignedHierarchy::new();
    let mut env =
        TestEnv::new(true).with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env.snapshot.config = env
        .snapshot
        .config
        .clone()
        .with_trust_ad(false)
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env.machine_config = env
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    // 1. Cold `Endpoints` lookup for `www.example.com.` walks full 3-level chain
    //    `"." -> "com." -> "example.com."`, forces DO=1 + CD=1 + AD=0 on every
    //    query, clamps valid_until to RRSIG remaining lifetime (45s < 300s TTL),
    //    and populates `DnsCache` zone trust with 3 zones.
    let mut eq = endpoint_query("www.example.com.");
    eq.address_family = AddressFamily::Ipv4Only;
    let (mut m, mut actions) = env.start_endpoints(eq);
    let mut subquery_count = 0usize;
    let ans = loop {
        if actions.len() == 2
            && matches!(actions[0], LookupAction::EmitAnswer(_))
            && matches!(actions[1], LookupAction::Finish(_))
        {
            break expect_single_answer_and_finish(actions);
        }
        let sent = take_single_query(actions);
        assert!(sent.message.header.cd, "DNSSEC query must set CD=1");
        assert!(!sent.message.header.ad, "DNSSEC query must clear AD=0");
        assert!(
            sent.message.edns.as_ref().is_some_and(|opt| opt.dnssec_ok),
            "DNSSEC query must set EDNS0 DO=1"
        );
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            subquery_count += 1;
            actions = env.respond(&mut m, &sent, rcode, answers, authorities);
        } else {
            assert_eq!(sent.qname().to_lowercase(), name("www.example.com."));
            assert_eq!(sent.qtype(), RecordType::A);
            let a = a_rr("www.example.com.", 300, "192.0.2.42");
            // RRSIG expires 45 seconds after `wall_now` (RFC 4035 §5.3.3 clamp).
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&a),
                hierarchy.wall_now_secs + 45,
            );
            actions = env.respond(&mut m, &sent, Rcode::NoError, vec![a, sig], Vec::new());
        }
    };
    assert_eq!(
        subquery_count, 5,
        "cold 3-level walk requires 5 DS/DNSKEY queries"
    );
    assert_eq!(
        ans.valid_until,
        Some(env.now.plus(Duration::from_secs(45))),
        "RRSIG remaining lifetime must clamp Answer valid_until"
    );
    assert!(matches!(
        ans.outcome,
        EndpointOutcome::Addresses(ref addrs) if addrs == &["192.0.2.42:8443".parse().unwrap()]
    ));
    assert_eq!(env.cache.zone_trust_len(), 3);
    match env.cache.lookup(
        &CacheKey::global(name("www.example.com."), RecordType::A),
        env.now,
    ) {
        Some(CacheEntry::Positive(pos)) => {
            assert!(
                pos.authenticated_data,
                "local DNSSEC Secure must set authenticated_data=true even with trust_ad=false"
            );
        }
        other => panic!("expected cached positive A entry, got {other:?}"),
    }

    // 2. Sibling lookup `api.example.com.` reuses warm `DnsCache` zone trust
    //    with ZERO DS/DNSKEY sub-queries!
    let (mut m_warm, actions_warm) = env.start_resolve(
        ResolveRequest::new("api.example.com.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_warm = take_single_query(actions_warm);
    assert_eq!(q_warm.qname().to_lowercase(), name("api.example.com."));
    let a_api = a_rr("api.example.com.", 120, "192.0.2.43");
    let sig_api = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        std::slice::from_ref(&a_api),
        hierarchy.expiration,
    );
    let done_warm = env.respond(
        &mut m_warm,
        &q_warm,
        Rcode::NoError,
        vec![a_api, sig_api],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(done_warm).unwrap(),
        vec!["192.0.2.43:443".parse().unwrap()],
        "warm zone trust must complete in 1 RTT with zero DS/DNSKEY sub-queries"
    );

    // 3. Provably Insecure unsigned delegation succeeds and forces
    //    `authenticated_data = false` even if `trust_ad = true` and upstream
    //    sets AD=1!
    env.snapshot.config.options.trust_ad = true;
    let (mut m_ins, mut actions_ins) = env.start_resolve(
        ResolveRequest::new("host.unsigned.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let mut saw_unsigned_ds = false;
    let ins_addrs = loop {
        if actions_ins.len() == 1 && matches!(actions_ins[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(actions_ins).unwrap();
        }
        let sent = take_single_query(actions_ins);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            if sent.qname().to_lowercase() == name("unsigned.example.com.")
                && sent.qtype() == RecordType::Ds
            {
                saw_unsigned_ds = true;
            }
            actions_ins = env.respond(&mut m_ins, &sent, rcode, answers, authorities);
        } else {
            assert_eq!(
                sent.qname().to_lowercase(),
                name("host.unsigned.example.com.")
            );
            // Upstream lies with AD=1 on an unsigned delegation.
            let mut hdr = Header::new_query(sent.message.header.id);
            hdr.qr = true;
            hdr.rd = true;
            hdr.ra = true;
            hdr.ad = true;
            let reply = encode_message(
                &Message {
                    header: hdr,
                    questions: sent.message.questions.clone(),
                    answers: vec![a_rr("host.unsigned.example.com.", 60, "192.0.2.44")],
                    authorities: Vec::new(),
                    additionals: Vec::new(),
                    edns: None,
                },
                WireMode::Unicast,
            )
            .unwrap();
            actions_ins = env.deliver_raw(
                &mut m_ins,
                sent.id,
                sent.server.addr,
                sent.transport.kind(),
                &reply,
            );
        }
    };
    assert!(saw_unsigned_ds);
    assert_eq!(ins_addrs, vec!["192.0.2.44:443".parse().unwrap()]);
    match env.cache.lookup(
        &CacheKey::global(name("host.unsigned.example.com."), RecordType::A),
        env.now,
    ) {
        Some(CacheEntry::Positive(pos)) => {
            assert!(
                !pos.authenticated_data,
                "local Insecure verdict must override upstream AD=1"
            );
        }
        other => panic!("expected cached Insecure positive entry, got {other:?}"),
    }
}

#[test]
fn dnssec_bogus_fail_closed_multi_server_failover_clock_guard_and_bypasses() {
    let hierarchy = MockSignedHierarchy::new();
    let s1 = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
    let s2 = NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap();

    // 1. Single server returning tampered RRSIG fails closed, does NOT pollute
    //    DnsCache, and does NOT trigger RFC 8767 serve-stale.
    let mut env = TestEnv::new(true)
        .with_servers(vec![s1.clone()])
        .with_cache_config(
            DnsCacheConfig::default()
                .with_max_entries(64)
                .with_stale_grace(Duration::from_secs(300)),
        );
    env.snapshot.config = env
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env.machine_config = env
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    // Seed a stale A record inside grace window to prove DNSSEC Bogus never serves stale.
    env.cache.insert_positive(
        CacheKey::global(name("tampered.example.com."), RecordType::A),
        PositiveEntryInput {
            records: vec![a_rr("tampered.example.com.", 10, "192.0.2.99")],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: s1.addr,
                trust_negative_responses: true,
                authenticated_data: true,
            },
        },
        env.now,
    );
    env.advance(Duration::from_secs(20));

    let (mut m_bogus, mut acts_bogus) = env.start_resolve(
        ResolveRequest::new("tampered.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let err = loop {
        if acts_bogus.len() == 1 && matches!(acts_bogus[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_bogus).unwrap_err();
        }
        let sent = take_single_query(acts_bogus);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_bogus = env.respond(&mut m_bogus, &sent, rcode, answers, authorities);
        } else {
            let a = a_rr("tampered.example.com.", 60, "192.0.2.77");
            let mut bad_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&a),
                hierarchy.expiration,
            );
            if let Rdata::Rrsig(ref mut sig) = bad_sig.rdata {
                sig.signature[0] ^= 0xFF;
            }
            acts_bogus = env.respond(
                &mut m_bogus,
                &sent,
                Rcode::NoError,
                vec![a, bad_sig],
                Vec::new(),
            );
        }
    };
    assert_eq!(
        err.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::SignatureVerificationFailed)
    );
    assert_eq!(
        EndpointDiscoveryErrorKind::classify(&err),
        EndpointDiscoveryErrorKind::Permanent
    );
    assert!(
        env.cache
            .lookup(
                &CacheKey::global(name("tampered.example.com."), RecordType::A),
                env.now
            )
            .is_none(),
        "Bogus response must never be inserted into fresh DnsCache"
    );
    assert_eq!(
        env.cache.zone_trust_len(),
        3,
        "valid learned zones from chain walk must still be retained"
    );

    // 2. Multi-server failover: s1 returns Bogus -> fails over to s2 -> s2
    //    returns valid signed answer -> succeeds Secure!
    let mut env_fo = TestEnv::new(true)
        .with_servers(vec![s1.clone(), s2.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_fo.snapshot.config = env_fo
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_fo.machine_config = env_fo
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let (mut m_fo, mut acts_fo) = env_fo.start_resolve(
        ResolveRequest::new("failover.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let mut saw_s1_a = false;
    let mut saw_s2_a = false;
    let fo_addrs = loop {
        if acts_fo.len() == 1 && matches!(acts_fo[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_fo).unwrap();
        }
        let sent = take_single_query(acts_fo);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_fo = env_fo.respond(&mut m_fo, &sent, rcode, answers, authorities);
        } else if sent.server.addr == s1.addr {
            saw_s1_a = true;
            // s1 strips RRSIG -> Bogus(MissingSignature).
            acts_fo = env_fo.respond(
                &mut m_fo,
                &sent,
                Rcode::NoError,
                vec![a_rr("failover.example.com.", 60, "203.0.113.1")],
                Vec::new(),
            );
        } else {
            assert_eq!(sent.server.addr, s2.addr);
            saw_s2_a = true;
            let a = a_rr("failover.example.com.", 60, "192.0.2.88");
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&a),
                hierarchy.expiration,
            );
            acts_fo = env_fo.respond(&mut m_fo, &sent, Rcode::NoError, vec![a, sig], Vec::new());
        }
    };
    assert!(saw_s1_a && saw_s2_a);
    assert_eq!(fo_addrs, vec!["192.0.2.88:443".parse().unwrap()]);

    // 3. Multi-server failover when s1 is Bogus and s2 times out preserves
    //    s1's `DnsError::DnssecValidation` rather than downgrading to `TimedOut`.
    let mut env_fo_fail = TestEnv::new(true)
        .with_servers(vec![s1.clone(), s2.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_fo_fail.snapshot.config = env_fo_fail
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_fo_fail.machine_config = env_fo_fail
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    let (mut m_fof, mut acts_fof) = env_fo_fail.start_resolve(
        ResolveRequest::new("both-fail.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let err_fof = loop {
        if acts_fof.len() == 1 && matches!(acts_fof[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_fof).unwrap_err();
        }
        let sent = take_single_query(acts_fof);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_fof = env_fo_fail.respond(&mut m_fof, &sent, rcode, answers, authorities);
        } else if sent.server.addr == s1.addr {
            acts_fof = env_fo_fail.respond(
                &mut m_fof,
                &sent,
                Rcode::NoError,
                vec![a_rr("both-fail.example.com.", 60, "203.0.113.2")],
                Vec::new(),
            );
        } else {
            assert_eq!(sent.server.addr, s2.addr);
            env_fo_fail.advance(Duration::from_secs(6));
            acts_fof = env_fo_fail.timeout(&mut m_fof, sent.id);
        }
    };
    assert_eq!(
        err_fof.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::MissingRrsig)
    );

    // 4. `ClockBeforeUnixEpoch` fails closed immediately without failing over to s2.
    let mut env_clk = TestEnv::new(true).with_servers(vec![s1.clone(), s2.clone()]);
    env_clk.wall_now = UnixTime::from_secs(-10);
    env_clk.snapshot.config = env_clk
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_clk.machine_config = env_clk
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    let (mut m_clk, acts_clk) = env_clk.start_resolve(
        ResolveRequest::new("clock.example.com.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_clk = take_single_query(acts_clk);
    assert_eq!(q_clk.server.addr, s1.addr);
    let a_clk = a_rr("clock.example.com.", 60, "192.0.2.55");
    let sig_clk = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        std::slice::from_ref(&a_clk),
        hierarchy.expiration,
    );
    let clk_done = env_clk.respond(
        &mut m_clk,
        &q_clk,
        Rcode::NoError,
        vec![a_clk, sig_clk],
        Vec::new(),
    );
    let clk_err = expect_finish_addresses(clk_done).unwrap_err();
    assert_eq!(
        clk_err.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::ClockBeforeUnixEpoch)
    );

    // 5. Bypass invariants under `DnssecPolicy::Validate`: `/etc/hosts`, IP
    //    literals, `.localhost.`, `.onion.`, and mDNS (`.local.`) all bypass DNSSEC.
    let mut env_bypass = TestEnv::new(true).with_hosts("192.0.2.100 hosts.example.com\n");
    env_bypass.snapshot.config = env_bypass
        .snapshot
        .config
        .clone()
        .with_mdns(MdnsPolicy::Rfc6762)
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_bypass.machine_config = env_bypass
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let (_, acts_hosts) = env_bypass.start_resolve(
        ResolveRequest::new("hosts.example.com", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    assert_eq!(
        expect_finish_addresses(acts_hosts).unwrap(),
        vec!["192.0.2.100:443".parse().unwrap()]
    );
    let (_, acts_ip) = env_bypass.start_resolve(ResolveRequest::new("192.0.2.1", 443));
    assert_eq!(
        expect_finish_addresses(acts_ip).unwrap(),
        vec!["192.0.2.1:443".parse().unwrap()]
    );
    let (_, acts_local) = env_bypass.start_resolve(
        ResolveRequest::new("localhost", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    assert_eq!(
        expect_finish_addresses(acts_local).unwrap(),
        vec!["127.0.0.1:443".parse().unwrap()]
    );
    let (_, acts_onion) = env_bypass.start_resolve(ResolveRequest::new("hidden.onion", 443));
    assert!(expect_finish_addresses(acts_onion).is_err());

    // mDNS `.local.` sends unsigned mDNS query (no DO/CD) and accepts unsigned reply.
    let (mut m_mdns, acts_mdns) = env_bypass.start_resolve(
        ResolveRequest::new("printer.local.", 80).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_mdns = take_single_query(acts_mdns);
    assert_eq!(q_mdns.transport, QueryTransport::Mdns);
    assert!(!q_mdns.message.header.cd);
    assert!(q_mdns.message.edns.is_none());
    let mdns_reply = encode_message(
        &Message {
            header: Header {
                id: q_mdns.message.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                z: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 0,
            },
            questions: q_mdns.message.questions,
            answers: vec![a_rr("printer.local.", 120, "192.168.1.44")],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        },
        WireMode::Multicast,
    )
    .unwrap();
    m_mdns.handle_event(
        LookupEvent::ExchangeMdnsResponse {
            id: q_mdns.id,
            from: "192.168.1.44:5353".parse().unwrap(),
            scope_id: 0,
            packet: &mdns_reply,
            now: LookupTime::same(env_bypass.now),
        },
        &mut env_bypass.cache,
        &mut env_bypass.tracker,
        &mut env_bypass.rng,
        env_bypass.wall_now,
    );
    assert_eq!(
        expect_finish_addresses(drain_actions(&mut m_mdns)).unwrap(),
        vec!["192.168.1.44:80".parse().unwrap()]
    );
}

#[test]
fn dnssec_cname_boundaries_subquery_pinning_and_tracker_health() {
    let hierarchy = MockSignedHierarchy::new();
    let s1 = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
    let s2 = NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap();
    let corp_srv = NameServer::udp("203.0.113.53:53".parse().unwrap()).unwrap();

    // 1. CNAME crossing `.onion.`, `.localhost.`, and split-DNS `DomainRoute`
    //    must NEVER leak restricted names on the public wire or falsely fail
    //    `Bogus` on public `NXDOMAIN`!
    let mut env = TestEnv::new(true).with_servers(vec![s1.clone()]);
    env.snapshot.config = env
        .snapshot
        .config
        .clone()
        .with_domain_route(DomainRoute::new("corp.internal", [corp_srv.clone()]).unwrap())
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env.machine_config = env
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    // 1a. `to-onion.example.com.` -> signed CNAME `secret.onion.` with public NXDOMAIN.
    let (mut m_onion, mut acts_onion) = env.start_resolve(
        ResolveRequest::new("to-onion.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let onion_err = loop {
        if acts_onion.len() == 1 && matches!(acts_onion[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_onion).unwrap_err();
        }
        let sent = take_single_query(acts_onion);
        let qn = sent.qname().to_lowercase();
        assert!(
            !qn.to_fqdn().ends_with(".onion."),
            "DNSSEC validator must never send .onion. queries on wire: {qn}"
        );
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_onion = env.respond(&mut m_onion, &sent, rcode, answers, authorities);
        } else {
            let cname = cname_rr("to-onion.example.com.", 60, "secret.onion.");
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&cname),
                hierarchy.expiration,
            );
            // Public server also attaches unsigned NXDOMAIN SOA for `.onion.`.
            acts_onion = env.respond(
                &mut m_onion,
                &sent,
                Rcode::NxDomain,
                vec![cname, sig],
                vec![soa_rr(".", 60, 60)],
            );
        }
    };
    assert!(
        onion_err
            .dns()
            .and_then(DnsError::dnssec_validation_kind)
            .is_none(),
        "signed CNAME to .onion. must fail with .onion. prohibition, not Bogus: {onion_err:?}"
    );
    assert!(format!("{onion_err}").contains("onion"));

    // 1b. `to-local.example.com.` -> signed CNAME `app.localhost.` resolves to 127.0.0.1.
    let (mut m_loc, mut acts_loc) = env.start_resolve(
        ResolveRequest::new("to-local.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let loc_addrs = loop {
        if acts_loc.len() == 1 && matches!(acts_loc[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_loc).unwrap();
        }
        let sent = take_single_query(acts_loc);
        let qn = sent.qname().to_lowercase();
        assert!(
            !qn.to_fqdn().ends_with(".localhost."),
            "DNSSEC validator must never query .localhost. on wire: {qn}"
        );
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_loc = env.respond(&mut m_loc, &sent, rcode, answers, authorities);
        } else {
            let cname = cname_rr("to-local.example.com.", 60, "app.localhost.");
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&cname),
                hierarchy.expiration,
            );
            acts_loc = env.respond(
                &mut m_loc,
                &sent,
                Rcode::NoError,
                vec![cname, sig],
                Vec::new(),
            );
        }
    };
    assert_eq!(loc_addrs, vec!["127.0.0.1:443".parse().unwrap()]);

    // 1c. `to-corp.example.com.` -> signed CNAME `db.corp.internal.` with public
    //     NXDOMAIN + unsigned public guess `db.corp.internal. A 1.1.1.1` MUST NOT
    //     leak `corp.internal.` to `s1` and MUST chase `corp_srv` cleanly!
    let (mut m_corp, mut acts_corp) = env.start_resolve(
        ResolveRequest::new("to-corp.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let mut queried_corp = false;
    let corp_addrs = loop {
        if acts_corp.len() == 1 && matches!(acts_corp[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_corp).unwrap();
        }
        let sent = take_single_query(acts_corp);
        let qn = sent.qname().to_lowercase();
        if sent.server.addr == s1.addr {
            assert!(
                !qn.to_fqdn().ends_with(".corp.internal.") && qn.to_fqdn() != "corp.internal.",
                "public server s1 must never receive corp.internal. sub-queries: {qn}"
            );
            if let Some((rcode, answers, authorities)) =
                hierarchy.answer_chain_subquery(&sent.message)
            {
                acts_corp = env.respond(&mut m_corp, &sent, rcode, answers, authorities);
            } else {
                let cname = cname_rr("to-corp.example.com.", 60, "db.corp.internal.");
                let sig = hierarchy.sign_rrset(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&cname),
                    hierarchy.expiration,
                );
                acts_corp = env.respond(
                    &mut m_corp,
                    &sent,
                    Rcode::NxDomain,
                    vec![cname, sig, a_rr("db.corp.internal.", 60, "1.1.1.1")],
                    vec![soa_rr(".", 60, 60)],
                );
            }
        } else {
            assert_eq!(sent.server.addr, corp_srv.addr);
            queried_corp = true;
            if qn == name(".") && sent.qtype() == RecordType::Dnskey {
                let (rcode, answers, authorities) =
                    hierarchy.answer_chain_subquery(&sent.message).unwrap();
                acts_corp = env.respond(&mut m_corp, &sent, rcode, answers, authorities);
            } else if qn == name("internal.") && sent.qtype() == RecordType::Ds {
                // Provably unsigned delegation at `internal.` under root anchor.
                let nsec = Record::new(
                    name("internal."),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("zzz."),
                        &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
                    )),
                );
                let nsec_sig = hierarchy.sign_rrset(
                    &name("."),
                    &hierarchy.root_key,
                    std::slice::from_ref(&nsec),
                    hierarchy.expiration,
                );
                let soa = soa_rr(".", 120, 120);
                let soa_sig = hierarchy.sign_rrset(
                    &name("."),
                    &hierarchy.root_key,
                    std::slice::from_ref(&soa),
                    hierarchy.expiration,
                );
                acts_corp = env.respond(
                    &mut m_corp,
                    &sent,
                    Rcode::NoError,
                    Vec::new(),
                    vec![soa, soa_sig, nsec, nsec_sig],
                );
            } else {
                assert_eq!(qn, name("db.corp.internal."));
                acts_corp = env.respond(
                    &mut m_corp,
                    &sent,
                    Rcode::NoError,
                    vec![a_rr("db.corp.internal.", 60, "10.0.0.9")],
                    Vec::new(),
                );
            }
        }
    };
    assert!(queried_corp);
    assert_eq!(corp_addrs, vec!["10.0.0.9:443".parse().unwrap()]);

    // 2. Subquery pinning under `rotate = true` + slow `s1` SRTT: all DS/DNSKEY
    //    sub-queries for `s1`'s answer MUST stay pinned to `s1` (never routed to `s2`).
    let mut env_pin = TestEnv::new(true).with_servers(vec![s1.clone(), s2.clone()]);
    env_pin.snapshot.config = env_pin
        .snapshot
        .config
        .clone()
        .with_rotate(true)
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_pin.machine_config = env_pin
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    // Give `s1` a high SRTT (200ms) and `s2` a fast SRTT (5ms).
    env_pin
        .tracker
        .record_success(&s1, Duration::from_millis(200), env_pin.now);
    env_pin
        .tracker
        .record_success(&s2, Duration::from_millis(5), env_pin.now);

    let (mut m_pin, mut acts_pin) = env_pin.start_resolve(
        ResolveRequest::new("pinned.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let first_q = take_single_query(acts_pin);
    let initial_responder = first_q.server.addr;
    let a_pin = a_rr("pinned.example.com.", 60, "192.0.2.50");
    let sig_pin = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        std::slice::from_ref(&a_pin),
        hierarchy.expiration,
    );
    acts_pin = env_pin.respond(
        &mut m_pin,
        &first_q,
        Rcode::NoError,
        vec![a_pin, sig_pin],
        Vec::new(),
    );
    let mut sub_count = 0usize;
    let pin_addrs = loop {
        if acts_pin.len() == 1 && matches!(acts_pin[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_pin).unwrap();
        }
        let sent = take_single_query(acts_pin);
        assert_eq!(
            sent.server.addr, initial_responder,
            "every DS/DNSKEY subquery must stay pinned to initial responder"
        );
        sub_count += 1;
        let (rcode, answers, authorities) = hierarchy.answer_chain_subquery(&sent.message).unwrap();
        acts_pin = env_pin.respond(&mut m_pin, &sent, rcode, answers, authorities);
    };
    assert_eq!(sub_count, 5);
    assert_eq!(pin_addrs, vec!["192.0.2.50:443".parse().unwrap()]);

    // 3. `ClockBeforeUnixEpoch` does NOT penalize `s1` in `ServerTracker`, while
    //    persistent `Bogus` DOES escalate backoff (not reset by premature `record_success`).
    let mut env_trk = TestEnv::new(true).with_servers(vec![s1.clone()]);
    env_trk.wall_now = UnixTime::from_secs(-5);
    env_trk.snapshot.config = env_trk
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_trk.machine_config = env_trk
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    let (mut m_c, acts_c) = env_trk.start_resolve(
        ResolveRequest::new("clock-health.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let q_c = take_single_query(acts_c);
    let done_c = env_trk.respond(
        &mut m_c,
        &q_c,
        Rcode::NoError,
        vec![a_rr("clock-health.example.com.", 60, "192.0.2.51")],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(done_c)
            .unwrap_err()
            .dns()
            .and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::ClockBeforeUnixEpoch)
    );
    assert!(
        !env_trk.tracker.is_backed_off(&s1, env_trk.now),
        "ClockBeforeUnixEpoch must not mark a healthy server as backed off"
    );

    // Now set a valid wall clock and send two consecutive Bogus answers from `s1`:
    // backoff must escalate (1s -> 2s), proving `ExchangeMachine` did not call
    // `record_success` before DNSSEC validation passed.
    env_trk.wall_now = UnixTime::from_secs(1_700_000_000);
    for expected_backoff_secs in [1u64, 2u64] {
        let (mut m_b, mut acts_b) = env_trk.start_resolve(
            ResolveRequest::new("backoff.example.com.", 443)
                .with_address_family(AddressFamily::Ipv4Only),
        );
        let err_b = loop {
            if acts_b.len() == 1 && matches!(acts_b[0], LookupAction::Finish(_)) {
                break expect_finish_addresses(acts_b).unwrap_err();
            }
            let sent = take_single_query(acts_b);
            if let Some((rcode, answers, authorities)) =
                hierarchy.answer_chain_subquery(&sent.message)
            {
                acts_b = env_trk.respond(&mut m_b, &sent, rcode, answers, authorities);
            } else {
                acts_b = env_trk.respond(
                    &mut m_b,
                    &sent,
                    Rcode::NoError,
                    vec![a_rr("backoff.example.com.", 60, "192.0.2.52")],
                    Vec::new(),
                );
            }
        };
        assert_eq!(
            err_b.dns().and_then(DnsError::dnssec_validation_kind),
            Some(DnssecValidationKind::MissingRrsig)
        );
        assert!(
            env_trk
                .tracker
                .is_backed_off(&s1, env_trk.now.plus(Duration::from_millis(500)))
        );
        if expected_backoff_secs == 2 {
            assert!(
                env_trk
                    .tracker
                    .is_backed_off(&s1, env_trk.now.plus(Duration::from_millis(1500))),
                "second consecutive Bogus must escalate backoff past 1s to 2s"
            );
        }
        env_trk.advance(Duration::from_secs(expected_backoff_secs + 1));
    }
}

#[test]
fn dnssec_fail_closed_search_list_hosts_sibling_family_and_subquery_deadline() {
    let hierarchy = MockSignedHierarchy::new();
    let s1 = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();

    // 1. Multi-candidate search list + `[Dns, Files]` with matching `/etc/hosts`:
    //    `Bogus` on candidate 0 (`app.example.com.`) MUST fail closed immediately
    //    without querying candidate 1 (`app.fallback.test.`) or falling back to `/etc/hosts`.
    let mut env = TestEnv::new(true)
        .with_servers(vec![s1.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64))
        .with_hosts("192.0.2.200 app\n");
    env.snapshot.config = env
        .snapshot
        .config
        .clone()
        .with_lookup_order([LookupSource::Dns, LookupSource::Files])
        .with_search(["example.com", "fallback.test"])
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env.machine_config = env
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let (mut m_search, mut acts_search) = env.start_resolve(
        ResolveRequest::new("app", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let err_search = loop {
        if acts_search.len() == 1 && matches!(acts_search[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_search).unwrap_err();
        }
        let sent = take_single_query(acts_search);
        assert!(
            !sent
                .qname()
                .to_lowercase()
                .to_fqdn()
                .ends_with("fallback.test."),
            "Bogus on candidate 0 must never advance to search[1]"
        );
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_search = env.respond(&mut m_search, &sent, rcode, answers, authorities);
        } else {
            acts_search = env.respond(
                &mut m_search,
                &sent,
                Rcode::NoError,
                vec![a_rr("app.example.com.", 60, "203.0.113.9")],
                Vec::new(),
            );
        }
    };
    assert_eq!(
        err_search.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::MissingRrsig)
    );

    // 2. Partial-family `Bogus` in `Resolve::resolve` (AddressFamily::Any):
    //    `A` succeeds Secure first, then `AAAA` returns Bogus -> MUST fail closed
    //    with `DnssecValidation` instead of returning `A`'s addresses!
    let (mut m_dual, acts_dual) = env.start_resolve(
        ResolveRequest::new("dual.example.com.", 443).with_address_family(AddressFamily::Any),
    );
    let queries = decode_sent_queries(acts_dual);
    assert_eq!(queries.len(), 2);
    let q_aaaa = queries
        .iter()
        .find(|q| q.qtype() == RecordType::Aaaa)
        .unwrap();
    let q_a = queries.iter().find(|q| q.qtype() == RecordType::A).unwrap();
    // Deliver valid signed A first (zone trust already warm from test 1!).
    let a_ok = a_rr("dual.example.com.", 60, "192.0.2.60");
    let a_sig = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        std::slice::from_ref(&a_ok),
        hierarchy.expiration,
    );
    let acts_after_a = env.respond(
        &mut m_dual,
        q_a,
        Rcode::NoError,
        vec![a_ok, a_sig],
        Vec::new(),
    );
    assert!(acts_after_a.is_empty(), "A settled; waiting for AAAA");
    // Now deliver unsigned (Bogus) AAAA and answer the validator's in-zone DS
    // proof -> must fail closed immediately with `DnssecValidation` instead of
    // returning `A`'s addresses!
    let mut acts_after_aaaa = env.respond(
        &mut m_dual,
        q_aaaa,
        Rcode::NoError,
        vec![aaaa_rr("dual.example.com.", 60, "2001:db8::60")],
        Vec::new(),
    );
    let dual_err = loop {
        if acts_after_aaaa.len() == 1 && matches!(acts_after_aaaa[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_after_aaaa).unwrap_err();
        }
        let sent = take_single_query(acts_after_aaaa);
        let (rcode, answers, authorities) = hierarchy.answer_chain_subquery(&sent.message).unwrap();
        acts_after_aaaa = env.respond(&mut m_dual, &sent, rcode, answers, authorities);
    };
    assert_eq!(
        dual_err.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::MissingRrsig)
    );

    // 3. Partial-family `Bogus` arriving BEFORE sibling `A` cancels `A` immediately
    //    and fails closed (cannot be overwritten by a sibling timeout).
    let (mut m_dual2, acts_dual2) = env.start_resolve(
        ResolveRequest::new("dual2.example.com.", 443).with_address_family(AddressFamily::Any),
    );
    let queries2 = decode_sent_queries(acts_dual2);
    let q2_aaaa = queries2
        .iter()
        .find(|q| q.qtype() == RecordType::Aaaa)
        .unwrap();
    let q2_a = queries2
        .iter()
        .find(|q| q.qtype() == RecordType::A)
        .unwrap();
    let mut acts_abort = env.respond(
        &mut m_dual2,
        q2_aaaa,
        Rcode::NoError,
        vec![aaaa_rr("dual2.example.com.", 60, "2001:db8::61")],
        Vec::new(),
    );
    let acts_abort = loop {
        if acts_abort
            .iter()
            .any(|act| matches!(act, LookupAction::Finish(_)))
        {
            break acts_abort;
        }
        let sent = take_single_query(acts_abort);
        let (rcode, answers, authorities) = hierarchy.answer_chain_subquery(&sent.message).unwrap();
        acts_abort = env.respond(&mut m_dual2, &sent, rcode, answers, authorities);
    };
    assert!(
        acts_abort
            .iter()
            .any(|act| matches!(act, LookupAction::CancelExchange { id } if *id == q2_a.id)),
        "Bogus on AAAA must immediately cancel in-flight sibling A exchange: {acts_abort:?}"
    );
    let finish_err = acts_abort
        .into_iter()
        .find_map(|act| match act {
            LookupAction::Finish(LookupResult::Addresses(Err(err))) => Some(err),
            _ => None,
        })
        .expect("expected immediate Finish(Err) on sibling Bogus");
    assert_eq!(
        finish_err.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::MissingRrsig)
    );

    // 4. Overall deadline expiry during a `DS`/`DNSKEY` sub-query yields
    //    `AioductError::Timeout`, NOT `DnsError::DnssecValidation`.
    let mut env_dl = TestEnv::new(true).with_servers(vec![s1]);
    env_dl.snapshot.config = env_dl
        .snapshot
        .config
        .clone()
        .with_timeout(Duration::from_secs(10))
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_dl.machine_config = env_dl
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    let req_dl = ResolveRequest::new("deadline.example.com.", 443)
        .with_address_family(AddressFamily::Ipv4Only);
    let overall_dl = env_dl.now.plus(Duration::from_secs(2));
    let (mut m_dl, acts_dl) = env_dl.start_resolve_with_deadline(req_dl, Some(overall_dl));
    let q_init = take_single_query(acts_dl);
    let a_dl = a_rr("deadline.example.com.", 60, "192.0.2.70");
    let sig_dl = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        std::slice::from_ref(&a_dl),
        hierarchy.expiration,
    );
    let acts_sub = env_dl.respond(
        &mut m_dl,
        &q_init,
        Rcode::NoError,
        vec![a_dl, sig_dl],
        Vec::new(),
    );
    let q_sub = take_single_query(acts_sub);
    assert_eq!(q_sub.qtype(), RecordType::Dnskey);
    env_dl.advance(Duration::from_secs(2));
    let acts_timeout = env_dl.timeout(&mut m_dl, q_sub.id);
    assert_eq!(acts_timeout.len(), 2, "got {acts_timeout:?}");
    assert!(matches!(
        acts_timeout[0],
        LookupAction::CancelExchange { id } if id == q_sub.id
    ));
    assert!(matches!(
        &acts_timeout[1],
        LookupAction::Finish(LookupResult::Addresses(Err(AioductError::Timeout)))
    ));
}

#[test]
fn dnssec_secure_negative_trust_doh_age_soa_signed_cname_to_insecure_and_dname_only() {
    let hierarchy = MockSignedHierarchy::new();
    let s1_untrusted = NameServer::udp("192.0.2.53:53".parse().unwrap())
        .unwrap()
        .with_trust_negative_responses(false);
    let s2_servfail = NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap();

    // 1. Cryptographically `Secure` NXDOMAIN from `s1` (`trust_negative_responses=false`)
    //    when `s2` returns `SERVFAIL` MUST survive failover, verify `Secure`, and be
    //    cached as a trusted, authenticated negative entry!
    let mut env = TestEnv::new(true)
        .with_servers(vec![s1_untrusted.clone(), s2_servfail.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env.snapshot.config = env
        .snapshot
        .config
        .clone()
        .with_attempts(1)
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env.machine_config = env
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let mut eq = endpoint_query("missing.example.com.");
    eq.address_family = AddressFamily::Ipv4Only;
    let (mut m_neg, mut acts_neg) = env.start_endpoints(eq);
    let neg_ans = loop {
        if acts_neg.len() == 2
            && matches!(acts_neg[0], LookupAction::EmitAnswer(_))
            && matches!(acts_neg[1], LookupAction::Finish(_))
        {
            break expect_single_answer_and_finish(acts_neg);
        }
        let sent = take_single_query(acts_neg);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_neg = env.respond(&mut m_neg, &sent, rcode, answers, authorities);
        } else if sent.server.addr == s1_untrusted.addr {
            // Signed NXDOMAIN proof for `missing.example.com.`.
            let soa = soa_rr("example.com.", 120, 120);
            let soa_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&soa),
                hierarchy.expiration,
            );
            let nsec_owner = Record::new(
                name("example.com."),
                DnsClass::In,
                120,
                Rdata::Nsec(NsecRecord::from_types(
                    name("zzzz.example.com."),
                    &[
                        RecordType::Soa,
                        RecordType::Ns,
                        RecordType::Nsec,
                        RecordType::Rrsig,
                    ],
                )),
            );
            let nsec_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&nsec_owner),
                hierarchy.expiration,
            );
            acts_neg = env.respond(
                &mut m_neg,
                &sent,
                Rcode::NxDomain,
                Vec::new(),
                vec![soa, soa_sig, nsec_owner, nsec_sig],
            );
        } else {
            assert_eq!(sent.server.addr, s2_servfail.addr);
            acts_neg = env.respond(&mut m_neg, &sent, Rcode::ServFail, Vec::new(), Vec::new());
        }
    };
    assert!(matches!(neg_ans.outcome, EndpointOutcome::NxDomain));
    match env.cache.lookup(
        &CacheKey::global(name("missing.example.com."), RecordType::A),
        env.now,
    ) {
        Some(CacheEntry::Negative(neg)) => {
            assert_eq!(neg.kind, NegativeKind::NxDomain);
            assert!(neg.trust_negative_responses);
            assert!(neg.authenticated_data);
        }
        other => panic!("expected cached Secure negative entry, got {other:?}"),
    }

    // 2. DoH `Age: 20` header on a signed `NXDOMAIN` MUST keep SOA RDATA intact
    //    during DNSSEC signature verification AND subtract `age_secs=20` from
    //    SOA minimum after verification so cached negative TTL is `100s` (not `120s`)!
    let doh_srv = NameServer::new(
        "192.0.2.53:443".parse().unwrap(),
        NameServerProtocol::DoH {
            endpoint: Arc::new(parse_doh_endpoint_url("https://dns.example/dns-query").unwrap()),
        },
    );
    let mut env_doh = TestEnv::new(true)
        .with_servers(vec![doh_srv.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_doh.snapshot.config = env_doh
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_doh.machine_config = env_doh
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let mut eq_doh = endpoint_query("aged-nx.example.com.");
    eq_doh.address_family = AddressFamily::Ipv4Only;
    let (mut m_doh, mut acts_doh) = env_doh.start_endpoints(eq_doh);
    let doh_ans = loop {
        if acts_doh.len() == 2
            && matches!(acts_doh[0], LookupAction::EmitAnswer(_))
            && matches!(acts_doh[1], LookupAction::Finish(_))
        {
            break expect_single_answer_and_finish(acts_doh);
        }
        let sent = take_single_query(acts_doh);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            let pkt = encode_reply(&sent.message, rcode, false, answers, authorities);
            m_doh.handle_event(
                LookupEvent::ExchangeDohResponse {
                    id: sent.id,
                    from: doh_srv.addr,
                    packet: &pkt,
                    age_secs: 0,
                    now: LookupTime::same(env_doh.now),
                },
                &mut env_doh.cache,
                &mut env_doh.tracker,
                &mut env_doh.rng,
                env_doh.wall_now,
            );
            acts_doh = drain_actions(&mut m_doh);
        } else {
            let soa = soa_rr("example.com.", 300, 120);
            let soa_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&soa),
                hierarchy.expiration,
            );
            let nsec_owner = Record::new(
                name("example.com."),
                DnsClass::In,
                300,
                Rdata::Nsec(NsecRecord::from_types(
                    name("zzzz.example.com."),
                    &[
                        RecordType::Soa,
                        RecordType::Ns,
                        RecordType::Nsec,
                        RecordType::Rrsig,
                    ],
                )),
            );
            let nsec_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&nsec_owner),
                hierarchy.expiration,
            );
            let pkt = encode_reply(
                &sent.message,
                Rcode::NxDomain,
                false,
                Vec::new(),
                vec![soa, soa_sig, nsec_owner, nsec_sig],
            );
            m_doh.handle_event(
                LookupEvent::ExchangeDohResponse {
                    id: sent.id,
                    from: doh_srv.addr,
                    packet: &pkt,
                    age_secs: 20,
                    now: LookupTime::same(env_doh.now),
                },
                &mut env_doh.cache,
                &mut env_doh.tracker,
                &mut env_doh.rng,
                env_doh.wall_now,
            );
            acts_doh = drain_actions(&mut m_doh);
        }
    };
    assert!(matches!(doh_ans.outcome, EndpointOutcome::NxDomain));
    assert_eq!(
        doh_ans.valid_until,
        Some(env_doh.now.plus(Duration::from_secs(100))),
        "DoH Age=20 must subtract from SOA minimum=120 after DNSSEC validation"
    );

    // 3. Signed `CNAME` (RRSIG remaining = 15s) -> `Insecure` unsigned delegation
    //    (`A` TTL = 300s) MUST clamp cached TTL to 15s per RFC 4035 §5.3.3!
    let mut eq_ci = endpoint_query("alias-to-unsigned.example.com.");
    eq_ci.address_family = AddressFamily::Ipv4Only;
    let (mut m_ci, mut acts_ci) = env.start_endpoints(eq_ci);
    let ci_ans = loop {
        if acts_ci.len() == 2
            && matches!(acts_ci[0], LookupAction::EmitAnswer(_))
            && matches!(acts_ci[1], LookupAction::Finish(_))
        {
            break expect_single_answer_and_finish(acts_ci);
        }
        let sent = take_single_query(acts_ci);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_ci = env.respond(&mut m_ci, &sent, rcode, answers, authorities);
        } else {
            let cname = cname_rr(
                "alias-to-unsigned.example.com.",
                300,
                "leaf.unsigned.example.com.",
            );
            let cname_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&cname),
                env.wall_now.seconds() as u32 + 15,
            );
            let unsigned_a = a_rr("leaf.unsigned.example.com.", 300, "192.0.2.85");
            acts_ci = env.respond(
                &mut m_ci,
                &sent,
                Rcode::NoError,
                vec![cname, cname_sig, unsigned_a],
                Vec::new(),
            );
        }
    };
    assert_eq!(
        ci_ans.valid_until,
        Some(env.now.plus(Duration::from_secs(15))),
        "signed CNAME -> Insecure answer must still clamp TTL to signed CNAME RRSIG lifetime"
    );

    // 4. RFC 6672 `DNAME`-only synthesis (no synthesized `CNAME` in packet) resolves
    //    `host.old.example.com.` -> `host.new.example.com.` without caching a synthetic CNAME!
    let (mut m_dn, mut acts_dn) = env.start_resolve(
        ResolveRequest::new("host.old.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let dn_addrs = loop {
        if acts_dn.len() == 1 && matches!(acts_dn[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_dn).unwrap();
        }
        let sent = take_single_query(acts_dn);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts_dn = env.respond(&mut m_dn, &sent, rcode, answers, authorities);
        } else {
            let dname = Record::new(
                name("old.example.com."),
                DnsClass::In,
                120,
                Rdata::Dname(name("new.example.com.")),
            );
            let dname_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&dname),
                hierarchy.expiration,
            );
            let target_a = a_rr("host.new.example.com.", 120, "192.0.2.91");
            let target_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&target_a),
                hierarchy.expiration,
            );
            acts_dn = env.respond(
                &mut m_dn,
                &sent,
                Rcode::NoError,
                vec![dname, dname_sig, target_a, target_sig],
                Vec::new(),
            );
        }
    };
    assert_eq!(dn_addrs, vec!["192.0.2.91:443".parse().unwrap()]);
    assert!(
        env.cache
            .lookup(
                &CacheKey::global(name("host.old.example.com."), RecordType::Cname),
                env.now
            )
            .is_none(),
        "RFC 6672 DNAME-only synthesis must not insert a synthetic CNAME into DnsCache"
    );
}

#[test]
fn dnssec_untrusted_insecure_servfail_wildcard_split_dns_local_route_and_yxdomain_boundary() {
    let hierarchy = MockSignedHierarchy::new();
    let s1_untrusted = NameServer::udp("192.0.2.53:53".parse().unwrap())
        .unwrap()
        .with_trust_negative_responses(false);
    let s2_trusted = NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap();
    let vpn_srv = NameServer::udp("203.0.113.53:53".parse().unwrap()).unwrap();

    // 1. `[S1(UDP, untrusted_neg, Insecure NXDOMAIN), S2(UDP, trusted, SERVFAIL)]`
    //    under `DnssecPolicy::Validate` MUST fail closed with `S2`'s `SERVFAIL`
    //    (RFC 9460 §3.1) rather than returning `Insecure` untrusted negative!
    let mut env1 = TestEnv::new(true)
        .with_servers(vec![s1_untrusted.clone(), s2_trusted.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env1.snapshot.config = env1
        .snapshot
        .config
        .clone()
        .with_attempts(1)
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env1.machine_config = env1
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let (mut m1, mut acts1) = env1.start_resolve(
        ResolveRequest::new("ghost.unsigned.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let err1 = loop {
        if acts1.len() == 1 && matches!(acts1[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts1).unwrap_err();
        }
        let sent = take_single_query(acts1);
        if let Some((rcode, answers, authorities)) = hierarchy.answer_chain_subquery(&sent.message)
        {
            acts1 = env1.respond(&mut m1, &sent, rcode, answers, authorities);
        } else if sent.server.addr == s1_untrusted.addr {
            acts1 = env1.respond(
                &mut m1,
                &sent,
                Rcode::NxDomain,
                Vec::new(),
                vec![soa_rr("unsigned.example.com.", 60, 60)],
            );
        } else {
            assert_eq!(sent.server.addr, s2_trusted.addr);
            acts1 = env1.respond(&mut m1, &sent, Rcode::ServFail, Vec::new(), Vec::new());
        }
    };
    assert!(
        matches!(
            err1.dns(),
            Some(DnsError::AllServersFailed { last_server, last_failure })
                if *last_server == s2_trusted.addr
                    && matches!(**last_failure, DnsError::ServerRcode { rcode: 2 })
        ),
        "Insecure untrusted fallback must not mask sibling SERVFAIL: {err1:?}"
    );

    // 2. `MdnsPolicy::Rfc6762` + `DomainRoute("svc.cluster.local", [vpn_srv])`
    //    + `DnssecPolicy::Validate`: walking ancestors `"." -> "local." -> ...` MUST NOT
    //    be blocked by `is_mdns_routed("local.")`!
    let mut env_k8s = TestEnv::new(true)
        .with_servers(vec![s2_trusted.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_k8s.snapshot.config = env_k8s
        .snapshot
        .config
        .clone()
        .with_mdns(MdnsPolicy::Rfc6762)
        .with_domain_route(DomainRoute::new("svc.cluster.local", [vpn_srv.clone()]).unwrap())
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_k8s.machine_config = env_k8s
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let (mut m_k8s, mut acts_k8s) = env_k8s.start_resolve(
        ResolveRequest::new("api.svc.cluster.local.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let mut saw_local_ds = false;
    let k8s_addrs = loop {
        if acts_k8s.len() == 1 && matches!(acts_k8s[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_k8s).unwrap();
        }
        let sent = take_single_query(acts_k8s);
        assert_eq!(sent.server.addr, vpn_srv.addr);
        let qn = sent.qname().to_lowercase();
        if qn == name(".") && sent.qtype() == RecordType::Dnskey {
            let (rc, ans, auth) = hierarchy.answer_chain_subquery(&sent.message).unwrap();
            acts_k8s = env_k8s.respond(&mut m_k8s, &sent, rc, ans, auth);
        } else if qn == name("local.") && sent.qtype() == RecordType::Ds {
            saw_local_ds = true;
            // Signed root NSEC proving `local.` is an unsigned delegation.
            let nsec = Record::new(
                name("local."),
                DnsClass::In,
                120,
                Rdata::Nsec(NsecRecord::from_types(
                    name("zzz."),
                    &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
                )),
            );
            let nsec_sig = hierarchy.sign_rrset(
                &name("."),
                &hierarchy.root_key,
                std::slice::from_ref(&nsec),
                hierarchy.expiration,
            );
            let soa = soa_rr(".", 120, 120);
            let soa_sig = hierarchy.sign_rrset(
                &name("."),
                &hierarchy.root_key,
                std::slice::from_ref(&soa),
                hierarchy.expiration,
            );
            acts_k8s = env_k8s.respond(
                &mut m_k8s,
                &sent,
                Rcode::NoError,
                Vec::new(),
                vec![soa, soa_sig, nsec, nsec_sig],
            );
        } else {
            acts_k8s = env_k8s.respond(
                &mut m_k8s,
                &sent,
                Rcode::NoError,
                vec![a_rr("api.svc.cluster.local.", 60, "10.96.0.1")],
                Vec::new(),
            );
        }
    };
    assert!(saw_local_ds);
    assert_eq!(k8s_addrs, vec!["10.96.0.1:443".parse().unwrap()]);

    // 3. Enterprise wildcard `*.example.com. CNAME app.corp.example.com.`
    //    crossing into child split-DNS `DomainRoute("corp.example.com", [vpn_srv])`
    //    with BOTH wildcard denial NSEC AND public NXDOMAIN NSEC for `app.corp.example.com.`
    //    MUST verify `Secure`, emit zero `corp.example.com.` sub-queries on `Global`,
    //    and chase `vpn_srv` cleanly!
    let mut env_wc = TestEnv::new(true)
        .with_servers(vec![s2_trusted.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_wc.snapshot.config = env_wc
        .snapshot
        .config
        .clone()
        .with_domain_route(DomainRoute::new("corp.example.com", [vpn_srv.clone()]).unwrap())
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_wc.machine_config = env_wc
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let (mut m_wc, mut acts_wc) = env_wc.start_resolve(
        ResolveRequest::new("foo.example.com.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let wc_addrs = loop {
        if acts_wc.len() == 1 && matches!(acts_wc[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_wc).unwrap();
        }
        let sent = take_single_query(acts_wc);
        let qn = sent.qname().to_lowercase();
        if sent.server.addr == s2_trusted.addr {
            assert!(
                !qn.to_fqdn().ends_with("corp.example.com."),
                "Global server must never see corp.example.com. sub-queries: {qn}"
            );
            if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
                acts_wc = env_wc.respond(&mut m_wc, &sent, rc, ans, auth);
            } else {
                // Wildcard-expanded `*.example.com.` (labels=2) -> `app.corp.example.com.`.
                let cname = cname_rr("foo.example.com.", 60, "app.corp.example.com.");
                let cname_sig = hierarchy.sign_rrset_with_labels(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&cname),
                    2,
                    hierarchy.expiration,
                );
                // Wildcard denial NSEC covering `foo.example.com.`: `e.example.com. -> g.example.com.`.
                let wc_nsec = Record::new(
                    name("e.example.com."),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("g.example.com."),
                        &[RecordType::A, RecordType::Nsec, RecordType::Rrsig],
                    )),
                );
                let wc_nsec_sig = hierarchy.sign_rrset(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&wc_nsec),
                    hierarchy.expiration,
                );
                // Extra public NXDOMAIN NSEC covering `app.corp.example.com.` (also signed by `example.com.`).
                let nx_nsec = Record::new(
                    name("a.example.com."),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("d.example.com."),
                        &[RecordType::A, RecordType::Nsec, RecordType::Rrsig],
                    )),
                );
                let nx_nsec_sig = hierarchy.sign_rrset(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&nx_nsec),
                    hierarchy.expiration,
                );
                let soa = soa_rr("example.com.", 120, 120);
                let soa_sig = hierarchy.sign_rrset(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&soa),
                    hierarchy.expiration,
                );
                acts_wc = env_wc.respond(
                    &mut m_wc,
                    &sent,
                    Rcode::NxDomain,
                    vec![cname, cname_sig],
                    vec![soa, soa_sig, wc_nsec, wc_nsec_sig, nx_nsec, nx_nsec_sig],
                );
            }
        } else {
            assert_eq!(sent.server.addr, vpn_srv.addr);
            if qn == name("corp.example.com.") && sent.qtype() == RecordType::Ds {
                // Unsigned child delegation at `corp.example.com.`.
                let nsec = Record::new(
                    name("corp.example.com."),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("zzz.example.com."),
                        &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
                    )),
                );
                let nsec_sig = hierarchy.sign_rrset(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&nsec),
                    hierarchy.expiration,
                );
                let soa = soa_rr("example.com.", 120, 120);
                let soa_sig = hierarchy.sign_rrset(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&soa),
                    hierarchy.expiration,
                );
                acts_wc = env_wc.respond(
                    &mut m_wc,
                    &sent,
                    Rcode::NoError,
                    Vec::new(),
                    vec![soa, soa_sig, nsec, nsec_sig],
                );
            } else if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
                acts_wc = env_wc.respond(&mut m_wc, &sent, rc, ans, auth);
            } else {
                acts_wc = env_wc.respond(
                    &mut m_wc,
                    &sent,
                    Rcode::NoError,
                    vec![a_rr("app.corp.example.com.", 60, "10.20.30.40")],
                    Vec::new(),
                );
            }
        }
    };
    assert_eq!(wc_addrs, vec!["10.20.30.40:443".parse().unwrap()]);

    // 4. `DNAME`-only positive answer from a single server with
    //    `trust_negative_responses = false` is classified as positive by
    //    `ExchangeMachine` (not treated as an untrusted negative!).
    let mut env_dn = TestEnv::new(false)
        .with_servers(vec![s1_untrusted])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    let (mut m_dn, acts_dn) = env_dn.start_resolve(
        ResolveRequest::new("h.old.example.com.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let q_dn = take_single_query(acts_dn);
    let done_dn = env_dn.respond(
        &mut m_dn,
        &q_dn,
        Rcode::NoError,
        vec![
            Record::new(
                name("old.example.com."),
                DnsClass::In,
                120,
                Rdata::Dname(name("new.example.com.")),
            ),
            a_rr("h.new.example.com.", 120, "192.0.2.99"),
        ],
        Vec::new(),
    );
    assert_eq!(
        expect_finish_addresses(done_dn).unwrap(),
        vec!["192.0.2.99:443".parse().unwrap()]
    );

    // 5. `abort_fatal` in `CandidateMode::Endpoints` strips any
    //    queued unsent `LookupAction::EmitAnswer` from the same synchronous step!
    struct AlwaysFailRng;
    impl DnsRng for AlwaysFailRng {
        fn next_u16(&mut self) -> Result<u16, DnsError> {
            Err(DnsError::Entropy {
                os_code: None,
                message: "csprng unavailable".to_owned(),
            })
        }

        fn next_u64(&mut self) -> Result<u64, DnsError> {
            Err(DnsError::Entropy {
                os_code: None,
                message: "csprng unavailable".to_owned(),
            })
        }
    }

    let mut env_fatal =
        TestEnv::new(true).with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_fatal.cache.insert_positive(
        CacheKey::global(name("cached-v6.example.com."), RecordType::Aaaa),
        PositiveEntryInput {
            records: vec![aaaa_rr("cached-v6.example.com.", 60, "2001:db8::99")],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: s2_trusted.addr,
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env_fatal.now,
    );
    let mut failing_rng = AlwaysFailRng;
    let mut m_fatal = LookupMachine::new(
        endpoints_mode(endpoint_query("cached-v6.example.com.")),
        None,
        env_fatal.current(),
        env_fatal.machine_config.clone(),
    );
    m_fatal.start(
        &mut env_fatal.cache,
        &mut env_fatal.tracker,
        &mut failing_rng,
        LookupTime::same(env_fatal.now),
        env_fatal.wall_now,
    );
    let fatal_acts = drain_actions(&mut m_fatal);
    assert!(
        !fatal_acts
            .iter()
            .any(|act| matches!(act, LookupAction::EmitAnswer(_))),
        "abort_fatal must strip queued unsent EmitAnswer actions: {fatal_acts:?}"
    );
    assert!(matches!(
        fatal_acts.as_slice(),
        [LookupAction::Finish(LookupResult::Endpoints(Err(_)))]
    ));

    // 6. Split-DNS `Route("corp.internal")` receiving `RCODE=YXDOMAIN`
    //    with `app.corp.internal. CNAME long.public.example.com.` + out-of-scope
    //    `public.example.com. DNAME <overflow>` MUST trim at the boundary, emit
    //    ZERO `example.com.` sub-queries to `vpn_srv`, and chase `Global` cleanly!
    let mut env_yx = TestEnv::new(true)
        .with_servers(vec![s2_trusted.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_yx.snapshot.config = env_yx
        .snapshot
        .config
        .clone()
        .with_domain_route(DomainRoute::new("corp.internal", [vpn_srv.clone()]).unwrap())
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_yx.machine_config = env_yx
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let long_label = "a".repeat(60);
    let target_global = format!("{long_label}.public.example.com.");
    let overflow_dname_target = format!(
        "{}.{}.{}.{}.overflow.example.com.",
        "b".repeat(55),
        "c".repeat(55),
        "d".repeat(55),
        "e".repeat(55)
    );
    let (mut m_yx, mut acts_yx) = env_yx.start_resolve(
        ResolveRequest::new("app.corp.internal.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let mut chased_global = false;
    let yx_addrs = loop {
        if acts_yx.len() == 1 && matches!(acts_yx[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_yx).unwrap();
        }
        let sent = take_single_query(acts_yx);
        let qn = sent.qname().to_lowercase();
        if sent.server.addr == vpn_srv.addr {
            assert!(
                !qn.to_fqdn().ends_with("example.com.") && qn.to_fqdn() != "com.",
                "split-DNS server must never receive Global example.com./com. sub-queries: {qn}"
            );
            if qn == name(".") && sent.qtype() == RecordType::Dnskey {
                let (rc, ans, auth) = hierarchy.answer_chain_subquery(&sent.message).unwrap();
                acts_yx = env_yx.respond(&mut m_yx, &sent, rc, ans, auth);
            } else if qn == name("internal.") && sent.qtype() == RecordType::Ds {
                let nsec = Record::new(
                    name("internal."),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("zzz."),
                        &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
                    )),
                );
                let nsec_sig = hierarchy.sign_rrset(
                    &name("."),
                    &hierarchy.root_key,
                    std::slice::from_ref(&nsec),
                    hierarchy.expiration,
                );
                let soa = soa_rr(".", 120, 120);
                let soa_sig = hierarchy.sign_rrset(
                    &name("."),
                    &hierarchy.root_key,
                    std::slice::from_ref(&soa),
                    hierarchy.expiration,
                );
                acts_yx = env_yx.respond(
                    &mut m_yx,
                    &sent,
                    Rcode::NoError,
                    Vec::new(),
                    vec![soa, soa_sig, nsec, nsec_sig],
                );
            } else {
                acts_yx = env_yx.respond(
                    &mut m_yx,
                    &sent,
                    Rcode::YxDomain,
                    vec![
                        cname_rr("app.corp.internal.", 60, &target_global),
                        Record::new(
                            name("public.example.com."),
                            DnsClass::In,
                            60,
                            Rdata::Dname(name(&overflow_dname_target)),
                        ),
                    ],
                    Vec::new(),
                );
            }
        } else {
            assert_eq!(sent.server.addr, s2_trusted.addr);
            chased_global = true;
            if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
                acts_yx = env_yx.respond(&mut m_yx, &sent, rc, ans, auth);
            } else {
                let a = a_rr(&target_global, 60, "192.0.2.123");
                let sig = hierarchy.sign_rrset(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&a),
                    hierarchy.expiration,
                );
                acts_yx =
                    env_yx.respond(&mut m_yx, &sent, Rcode::NoError, vec![a, sig], Vec::new());
            }
        }
    };
    assert!(chased_global);
    assert_eq!(yx_addrs, vec!["192.0.2.123:443".parse().unwrap()]);
}

#[test]
fn dnssec_dual_stack_endpoint_query_fails_closed_on_async_skew_and_cache_hit() {
    let hierarchy = MockSignedHierarchy::new();
    let mut env =
        TestEnv::new(true).with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env.snapshot.config = env
        .snapshot
        .config
        .clone()
        .with_attempts(1)
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env.machine_config = env
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    // Warm zone trust so initial dual-stack answers validate directly without
    // extra subquery choreography.
    let (mut warm_m, mut warm_acts) = env.start_resolve(
        ResolveRequest::new("warm.example.com.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    loop {
        if warm_acts.len() == 1 && matches!(warm_acts[0], LookupAction::Finish(_)) {
            expect_finish_addresses(warm_acts).unwrap();
            break;
        }
        let sent = take_single_query(warm_acts);
        if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
            warm_acts = env.respond(&mut warm_m, &sent, rc, ans, auth);
        } else {
            let a = a_rr("warm.example.com.", 300, "192.0.2.10");
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&a),
                hierarchy.expiration,
            );
            warm_acts = env.respond(&mut warm_m, &sent, Rcode::NoError, vec![a, sig], Vec::new());
        }
    }

    // 1. Async arrival skew: `AAAA` arrives `Secure` at t+5ms while `A` is
    //    still in flight; `AAAA` MUST be buffered (zero `EmitAnswer`), and when
    //    `A` arrives `Bogus` at t+15ms the query MUST fail closed with zero
    //    emitted answers and `DnsError::DnssecValidation(MissingRrsig)`.
    let (mut m_skew, acts_skew) = env.start_endpoints(endpoint_query("skew.example.com."));
    let (q_a, q_aaaa) = take_dual_queries(acts_skew, "skew.example.com.");

    env.advance(Duration::from_millis(5));
    let aaaa = aaaa_rr("skew.example.com.", 300, "2001:db8::5");
    let aaaa_sig = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        std::slice::from_ref(&aaaa),
        hierarchy.expiration,
    );
    let acts_after_v6 = env.respond(
        &mut m_skew,
        &q_aaaa,
        Rcode::NoError,
        vec![aaaa, aaaa_sig],
        Vec::new(),
    );
    assert!(
        acts_after_v6.is_empty(),
        "dual-stack DNSSEC EndpointQuery must buffer AAAA until sibling A settles: {acts_after_v6:?}"
    );

    env.advance(Duration::from_millis(10));
    let bogus_a = a_rr("skew.example.com.", 300, "192.0.2.55");
    let mut acts_after_v4 =
        env.respond(&mut m_skew, &q_a, Rcode::NoError, vec![bogus_a], Vec::new());
    let skew_err = loop {
        assert!(
            !acts_after_v4
                .iter()
                .any(|act| matches!(act, LookupAction::EmitAnswer(_))),
            "dual-stack DNSSEC EndpointQuery must emit zero answers when sibling A validates Bogus: {acts_after_v4:?}"
        );
        if acts_after_v4.len() == 1 && matches!(acts_after_v4[0], LookupAction::Finish(_)) {
            break match acts_after_v4.pop().unwrap() {
                LookupAction::Finish(LookupResult::Endpoints(Err(err))) => err,
                other => panic!("expected Endpoints(Err(MissingRrsig)), got {other:?}"),
            };
        }
        let sent = take_single_query(acts_after_v4);
        let (rc, ans, auth) = hierarchy.answer_chain_subquery(&sent.message).unwrap();
        acts_after_v4 = env.respond(&mut m_skew, &sent, rc, ans, auth);
    };
    assert_eq!(
        skew_err.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::MissingRrsig)
    );

    // 2. Cache hit + wire miss: `AAAA` is already fresh in cache from step 1
    //    while `A` misses cache and goes to wire; `start()` MUST hold the cached
    //    `AAAA` until `A` settles, and a `Bogus` `A` response MUST fail closed
    //    with zero emitted answers.
    let (mut m_hit, acts_hit) = env.start_endpoints(endpoint_query("skew.example.com."));
    assert!(
        !acts_hit
            .iter()
            .any(|act| matches!(act, LookupAction::EmitAnswer(_))),
        "cached AAAA must not emit before wire sibling A settles under DNSSEC: {acts_hit:?}"
    );
    let q_a_hit = take_single_query(acts_hit);
    assert_eq!(q_a_hit.qtype(), RecordType::A);
    let mut acts_hit_bogus = env.respond(
        &mut m_hit,
        &q_a_hit,
        Rcode::NoError,
        vec![a_rr("skew.example.com.", 300, "192.0.2.56")],
        Vec::new(),
    );
    let hit_err = loop {
        assert!(
            !acts_hit_bogus
                .iter()
                .any(|act| matches!(act, LookupAction::EmitAnswer(_))),
            "cache-hit AAAA must not leak when wire sibling A validates Bogus: {acts_hit_bogus:?}"
        );
        if acts_hit_bogus.len() == 1 && matches!(acts_hit_bogus[0], LookupAction::Finish(_)) {
            break match acts_hit_bogus.pop().unwrap() {
                LookupAction::Finish(LookupResult::Endpoints(Err(err))) => err,
                other => panic!("expected Endpoints(Err(MissingRrsig)), got {other:?}"),
            };
        }
        let sent = take_single_query(acts_hit_bogus);
        let (rc, ans, auth) = hierarchy.answer_chain_subquery(&sent.message).unwrap();
        acts_hit_bogus = env.respond(&mut m_hit, &sent, rc, ans, auth);
    };
    assert_eq!(
        hit_err.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::MissingRrsig)
    );

    // 3. Positive dual-stack: once both `AAAA` (cached) and `A` (wire `Secure`)
    //    settle cleanly, BOTH buffered answers flush before `Finish(Ok(()))`.
    let (mut m_ok, acts_ok) = env.start_endpoints(endpoint_query("skew.example.com."));
    let q_a_ok = take_single_query(acts_ok);
    let good_a = a_rr("skew.example.com.", 300, "192.0.2.57");
    let good_a_sig = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        std::slice::from_ref(&good_a),
        hierarchy.expiration,
    );
    let acts_done = env.respond(
        &mut m_ok,
        &q_a_ok,
        Rcode::NoError,
        vec![good_a, good_a_sig],
        Vec::new(),
    );
    assert_eq!(acts_done.len(), 3);
    assert!(matches!(acts_done[0], LookupAction::EmitAnswer(_)));
    assert!(matches!(acts_done[1], LookupAction::EmitAnswer(_)));
    assert!(matches!(
        acts_done[2],
        LookupAction::Finish(LookupResult::Endpoints(Ok(())))
    ));
}

#[test]
fn dnssec_secure_soa_less_negative_dname_eviction_and_subquery_tracker_accounting() {
    let hierarchy = MockSignedHierarchy::new();
    let s1 = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
    let vpn_srv = NameServer::udp("203.0.113.53:53".parse().unwrap()).unwrap();

    // 1. Cryptographically `Secure` SOA-less `NSEC` `NXDOMAIN` in `FamilyTask`
    //    (`EndpointQuery`): MUST settle as verified uncached
    //    `EndpointOutcome::NxDomain` (`valid_until: None`), NOT `Failed("missing SOA")`.
    let mut env_nx = TestEnv::new(true)
        .with_servers(vec![s1.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_nx.snapshot.config = env_nx
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_nx.machine_config = env_nx
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let mut eq_nx = endpoint_query("missing-no-soa.example.com.");
    eq_nx.address_family = AddressFamily::Ipv4Only;
    let (mut m_nx, mut acts_nx) = env_nx.start_endpoints(eq_nx);
    let nx_ans = loop {
        if acts_nx.len() == 2
            && matches!(acts_nx[0], LookupAction::EmitAnswer(_))
            && matches!(acts_nx[1], LookupAction::Finish(_))
        {
            break expect_single_answer_and_finish(acts_nx);
        }
        let sent = take_single_query(acts_nx);
        if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
            acts_nx = env_nx.respond(&mut m_nx, &sent, rc, ans, auth);
        } else {
            // Signed apex NSEC wrapping `example.com. -> example.com.` proves
            // NXDOMAIN for any subdomain without including an SOA record.
            let nsec = Record::new(
                name("example.com."),
                DnsClass::In,
                120,
                Rdata::Nsec(NsecRecord::from_types(
                    name("example.com."),
                    &[
                        RecordType::Soa,
                        RecordType::Ns,
                        RecordType::Nsec,
                        RecordType::Rrsig,
                    ],
                )),
            );
            let nsec_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&nsec),
                hierarchy.expiration,
            );
            acts_nx = env_nx.respond(
                &mut m_nx,
                &sent,
                Rcode::NxDomain,
                Vec::new(),
                vec![nsec, nsec_sig],
            );
        }
    };
    assert!(
        matches!(nx_ans.outcome, EndpointOutcome::NxDomain),
        "expected NxDomain, got {:?}",
        nx_ans.outcome
    );
    assert_eq!(
        nx_ans.valid_until, None,
        "SOA-less Secure NXDOMAIN must remain uncached per RFC 2308 §3"
    );
    assert!(
        env_nx
            .cache
            .lookup(
                &CacheKey::global(name("missing-no-soa.example.com."), RecordType::A),
                env_nx.now
            )
            .is_none()
    );

    // 2. `StagedAliasHop::Dname` MUST evict any stale/fresh cached `CNAME` at
    //    `owner` so an old CNAME cannot survive a DNAME-only hop (RFC 6672 §2.4).
    env_nx.cache.insert_positive(
        CacheKey::global(name("sub.old.example.com."), RecordType::Cname),
        PositiveEntryInput {
            records: vec![cname_rr("sub.old.example.com.", 300, "stale.example.com.")],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: s1.addr,
                trust_negative_responses: true,
                authenticated_data: true,
            },
        },
        env_nx.now,
    );
    let (mut m_dn, mut acts_dn) = env_nx.start_resolve(
        ResolveRequest::new("alias.example.com.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let dn_addrs = loop {
        if acts_dn.len() == 1 && matches!(acts_dn[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_dn).unwrap();
        }
        let sent = take_single_query(acts_dn);
        if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
            acts_dn = env_nx.respond(&mut m_dn, &sent, rc, ans, auth);
        } else {
            let cname = cname_rr("alias.example.com.", 120, "sub.old.example.com.");
            let cname_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&cname),
                hierarchy.expiration,
            );
            let dname = Record::new(
                name("old.example.com."),
                DnsClass::In,
                120,
                Rdata::Dname(name("new.example.com.")),
            );
            let dname_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&dname),
                hierarchy.expiration,
            );
            let target_a = a_rr("sub.new.example.com.", 120, "192.0.2.88");
            let target_sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&target_a),
                hierarchy.expiration,
            );
            acts_dn = env_nx.respond(
                &mut m_dn,
                &sent,
                Rcode::NoError,
                vec![cname, cname_sig, dname, dname_sig, target_a, target_sig],
                Vec::new(),
            );
        }
    };
    assert_eq!(dn_addrs, vec!["192.0.2.88:443".parse().unwrap()]);
    assert!(
        env_nx
            .cache
            .lookup(
                &CacheKey::global(name("sub.old.example.com."), RecordType::Cname),
                env_nx.now
            )
            .is_none(),
        "DNAME hop must evict pre-existing cached CNAME at the redirected owner"
    );

    // 3. `BoundaryPrefix` wildcard `CNAME` crossing into a split-DNS route MUST
    //    strip out-of-scope malformed `Rdata::Unknown { rtype: Nsec }` in
    //    Authority so it does not falsely fail with `OpaqueKnownRdata`.
    let mut env_wc = TestEnv::new(true)
        .with_servers(vec![s1.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_wc.snapshot.config = env_wc
        .snapshot
        .config
        .clone()
        .with_domain_route(DomainRoute::new("corp.internal", [vpn_srv.clone()]).unwrap())
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_wc.machine_config = env_wc
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let (mut m_wc, mut acts_wc) = env_wc.start_resolve(
        ResolveRequest::new("w1.example.com.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let wc_addrs = loop {
        if acts_wc.len() == 1 && matches!(acts_wc[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_wc).unwrap();
        }
        let sent = take_single_query(acts_wc);
        if sent.server.addr == s1.addr {
            if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
                acts_wc = env_wc.respond(&mut m_wc, &sent, rc, ans, auth);
            } else {
                // Wildcard CNAME `*.example.com.` -> `target.corp.internal.`
                // (RRSIG labels = 2 for `example.com.`), valid in-scope NSEC
                // proving `w1.example.com.` does not exist, PLUS a malformed
                // out-of-scope `Rdata::Unknown { rtype: Nsec }` at `corp.internal.`.
                let wc_cname = cname_rr("w1.example.com.", 120, "target.corp.internal.");
                let wc_sig = hierarchy.sign_rrset_with_labels(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&wc_cname),
                    2,
                    hierarchy.expiration,
                );
                let in_scope_nsec = Record::new(
                    name("example.com."),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("example.com."),
                        &[
                            RecordType::Soa,
                            RecordType::Ns,
                            RecordType::Nsec,
                            RecordType::Rrsig,
                        ],
                    )),
                );
                let in_scope_nsec_sig = hierarchy.sign_rrset(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&in_scope_nsec),
                    hierarchy.expiration,
                );
                let out_of_scope_malformed_nsec = Record::new(
                    name("corp.internal."),
                    DnsClass::In,
                    120,
                    Rdata::Unknown {
                        rtype: RecordType::Nsec,
                        data: vec![0x00],
                    },
                );
                acts_wc = env_wc.respond(
                    &mut m_wc,
                    &sent,
                    Rcode::NoError,
                    vec![wc_cname, wc_sig],
                    vec![
                        in_scope_nsec,
                        in_scope_nsec_sig,
                        out_of_scope_malformed_nsec,
                    ],
                );
            }
        } else {
            assert_eq!(sent.server.addr, vpn_srv.addr);
            if sent.qname().to_lowercase() == name(".") && sent.qtype() == RecordType::Dnskey {
                let (rc, ans, auth) = hierarchy.answer_chain_subquery(&sent.message).unwrap();
                acts_wc = env_wc.respond(&mut m_wc, &sent, rc, ans, auth);
            } else if sent.qname().to_lowercase() == name("internal.")
                && sent.qtype() == RecordType::Ds
            {
                let nsec = Record::new(
                    name("internal."),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("zzz."),
                        &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
                    )),
                );
                let nsec_sig = hierarchy.sign_rrset(
                    &name("."),
                    &hierarchy.root_key,
                    std::slice::from_ref(&nsec),
                    hierarchy.expiration,
                );
                acts_wc = env_wc.respond(
                    &mut m_wc,
                    &sent,
                    Rcode::NoError,
                    Vec::new(),
                    vec![nsec, nsec_sig],
                );
            } else {
                acts_wc = env_wc.respond(
                    &mut m_wc,
                    &sent,
                    Rcode::NoError,
                    vec![a_rr("target.corp.internal.", 60, "10.0.0.9")],
                    Vec::new(),
                );
            }
        }
    };
    assert_eq!(wc_addrs, vec!["10.0.0.9:443".parse().unwrap()]);

    // 4. RFC 6672 §3.1 `DNAME` + synthesized `CNAME` interactions:
    //    (a) `DNAME (TTL=300)` + synthesized `CNAME (TTL=0)` derives `valid_until`
    //        from `DNAME` TTL (`now + 300s`) without caching the `TTL=0` CNAME;
    //    (b) `DNAME (TTL=60)` + synthesized `CNAME (TTL=3600)` clamps cached
    //        `CNAME` TTL to `60s`;
    //    (c) contradictory `DNAME` + mismatched `CNAME` is rejected even under
    //        `DnssecPolicy::Disabled`.
    let mut env_dname = TestEnv::new(true)
        .with_servers(vec![s1.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));

    let mut eq_ttl0 = endpoint_query("zero.old.example.com.");
    eq_ttl0.address_family = AddressFamily::Ipv4Only;
    let (mut m_ttl0, acts_ttl0) = env_dname.start_endpoints(eq_ttl0);
    let q_ttl0 = take_single_query(acts_ttl0);
    let acts_ttl0 = env_dname.respond(
        &mut m_ttl0,
        &q_ttl0,
        Rcode::NoError,
        vec![
            Record::new(
                name("old.example.com."),
                DnsClass::In,
                300,
                Rdata::Dname(name("new.example.com.")),
            ),
            cname_rr("zero.old.example.com.", 0, "zero.new.example.com."),
            a_rr("zero.new.example.com.", 300, "192.0.2.71"),
        ],
        Vec::new(),
    );
    let ans_ttl0 = expect_single_answer_and_finish(acts_ttl0);
    assert_eq!(
        ans_ttl0.valid_until,
        Some(env_dname.now.plus(Duration::from_secs(300))),
        "TTL=0 synthesized CNAME must not collapse chain valid_until to 0s"
    );
    assert!(
        env_dname
            .cache
            .lookup(
                &CacheKey::global(name("zero.old.example.com."), RecordType::Cname),
                env_dname.now
            )
            .is_none(),
        "TTL=0 synthesized CNAME must be discarded uncached per RFC 6672 §3.1"
    );

    let mut eq_clamp = endpoint_query("clamp.old.example.com.");
    eq_clamp.address_family = AddressFamily::Ipv4Only;
    let (mut m_clamp, acts_clamp) = env_dname.start_endpoints(eq_clamp);
    let q_clamp = take_single_query(acts_clamp);
    let acts_clamp = env_dname.respond(
        &mut m_clamp,
        &q_clamp,
        Rcode::NoError,
        vec![
            Record::new(
                name("old.example.com."),
                DnsClass::In,
                60,
                Rdata::Dname(name("new.example.com.")),
            ),
            cname_rr("clamp.old.example.com.", 3600, "clamp.new.example.com."),
            a_rr("clamp.new.example.com.", 300, "192.0.2.72"),
        ],
        Vec::new(),
    );
    let ans_clamp = expect_single_answer_and_finish(acts_clamp);
    assert_eq!(
        ans_clamp.valid_until,
        Some(env_dname.now.plus(Duration::from_secs(60))),
        "synthesized CNAME TTL must be clamped to governing DNAME TTL"
    );

    let (mut m_bad_dn, acts_bad_dn) = env_dname.start_resolve(
        ResolveRequest::new("bad.old.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let q_bad_dn = take_single_query(acts_bad_dn);
    let acts_bad_dn = env_dname.respond(
        &mut m_bad_dn,
        &q_bad_dn,
        Rcode::NoError,
        vec![
            Record::new(
                name("old.example.com."),
                DnsClass::In,
                60,
                Rdata::Dname(name("new.example.com.")),
            ),
            cname_rr("bad.old.example.com.", 60, "evil.other.example."),
            a_rr("evil.other.example.", 60, "192.0.2.73"),
        ],
        Vec::new(),
    );
    assert!(
        expect_finish_addresses(acts_bad_dn).is_err(),
        "contradictory DNAME + CNAME must be rejected even under DnssecPolicy::Disabled"
    );

    // 5. Encrypted `S1(DoH, untrusted_neg)` `Insecure` negative survives
    //    plaintext `S2(UDP)` `SERVFAIL` under `DnssecPolicy::Validate` (matching
    //    `Disabled + trust_ad`), while sibling encrypted `S2(DoH)` `SERVFAIL`
    //    still fails closed.
    let doh_untrusted = NameServer::new(
        "192.0.2.53:443".parse().unwrap(),
        NameServerProtocol::DoH {
            endpoint: Arc::new(parse_doh_endpoint_url("https://s1.example/dns-query").unwrap()),
        },
    )
    .with_trust_negative_responses(false);
    let doh_trusted = NameServer::new(
        "198.51.100.53:443".parse().unwrap(),
        NameServerProtocol::DoH {
            endpoint: Arc::new(parse_doh_endpoint_url("https://s2.example/dns-query").unwrap()),
        },
    );
    let udp_trusted = NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap();

    for (sibling, expect_servfail) in [(udp_trusted, false), (doh_trusted, true)] {
        let mut env_enc = TestEnv::new(true)
            .with_servers(vec![doh_untrusted.clone(), sibling.clone()])
            .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
        env_enc.snapshot.config = env_enc
            .snapshot
            .config
            .clone()
            .with_attempts(1)
            .with_dnssec(DnssecPolicy::Validate)
            .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
        env_enc.machine_config = env_enc
            .machine_config
            .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

        let (mut m_enc, mut acts_enc) = env_enc.start_resolve(
            ResolveRequest::new("ghost.unsigned.example.com.", 443)
                .with_address_family(AddressFamily::Ipv4Only),
        );
        let res_enc = loop {
            if acts_enc.len() == 1 && matches!(acts_enc[0], LookupAction::Finish(_)) {
                break expect_finish_addresses(acts_enc);
            }
            let sent = take_single_query(acts_enc);
            let (rc, ans, auth) =
                if let Some(chain) = hierarchy.answer_chain_subquery(&sent.message) {
                    chain
                } else if sent.server.addr == doh_untrusted.addr {
                    (
                        Rcode::NxDomain,
                        Vec::new(),
                        vec![soa_rr("unsigned.example.com.", 60, 60)],
                    )
                } else {
                    (Rcode::ServFail, Vec::new(), Vec::new())
                };
            if sent.transport.kind() == QueryTransportKind::DoH {
                let pkt = encode_reply(&sent.message, rc, false, ans, auth);
                m_enc.handle_event(
                    LookupEvent::ExchangeDohResponse {
                        id: sent.id,
                        from: sent.server.addr,
                        packet: &pkt,
                        age_secs: 0,
                        now: LookupTime::same(env_enc.now),
                    },
                    &mut env_enc.cache,
                    &mut env_enc.tracker,
                    &mut env_enc.rng,
                    env_enc.wall_now,
                );
                acts_enc = drain_actions(&mut m_enc);
            } else {
                acts_enc = env_enc.respond(&mut m_enc, &sent, rc, ans, auth);
            }
        };
        let err = res_enc.unwrap_err();
        if expect_servfail {
            assert!(
                matches!(
                    err.dns(),
                    Some(DnsError::AllServersFailed { last_failure, .. })
                        if matches!(**last_failure, DnsError::ServerRcode { rcode: 2 })
                ),
                "sibling encrypted SERVFAIL must fail closed over Insecure untrusted negative: {err:?}"
            );
        } else {
            assert!(
                !matches!(
                    err.dns(),
                    Some(DnsError::AllServersFailed { last_failure, .. })
                        if matches!(**last_failure, DnsError::ServerRcode { rcode: 2 })
                ),
                "plaintext UDP SERVFAIL must not override TLS-authenticated DoH Insecure negative: {err:?}"
            );
        }
    }

    // 6. `ServerTracker` MUST NOT double-count failures when a pinned
    //    `DS`/`DNSKEY` sub-query fails with `SERVFAIL`.
    let mut env_trk = TestEnv::new(true)
        .with_servers(vec![s1.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_trk.snapshot.config = env_trk
        .snapshot
        .config
        .clone()
        .with_attempts(1)
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_trk.machine_config = env_trk
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let (mut m_trk, mut acts_trk) = env_trk.start_resolve(
        ResolveRequest::new("app.example.com.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let trk_err = loop {
        if acts_trk.len() == 1 && matches!(acts_trk[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_trk).unwrap_err();
        }
        let sent = take_single_query(acts_trk);
        if sent.qtype() == RecordType::A {
            let a = a_rr("app.example.com.", 60, "192.0.2.91");
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&a),
                hierarchy.expiration,
            );
            acts_trk = env_trk.respond(&mut m_trk, &sent, Rcode::NoError, vec![a, sig], Vec::new());
        } else {
            // Fail the root DNSKEY sub-query with SERVFAIL once.
            acts_trk = env_trk.respond(&mut m_trk, &sent, Rcode::ServFail, Vec::new(), Vec::new());
        }
    };
    assert_eq!(
        trk_err.dns().and_then(DnsError::dnssec_validation_kind),
        Some(DnssecValidationKind::DnskeyAuthenticationFailed)
    );
    assert_eq!(
        env_trk.tracker.health(&s1).unwrap().consecutive_failures,
        1,
        "sub-query transport failure must be counted once, not double-penalized"
    );
}

#[test]
fn dnssec_split_cname_dname_referrals_parent_delegation_nsec_deadline_and_attempt_budget() {
    let hierarchy = MockSignedHierarchy::new();
    let s1 = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
    let s2 = NameServer::udp("198.51.100.53:53".parse().unwrap()).unwrap();
    let vpn_srv = NameServer::udp("203.0.113.53:53".parse().unwrap()).unwrap();

    // 1. Signed split `CNAME` referral (`NOERROR`, signed `CNAME` in Answer,
    //    empty Authority -> `ValidatedAnswerKind::CnameReferral`) MUST keep
    //    chasing `target` instead of falsely settling as `Secure` `NoData`!
    //    Same for signed split `DNAME` referral.
    let mut env_ref = TestEnv::new(true)
        .with_servers(vec![s1.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_ref.snapshot.config = env_ref
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_ref.machine_config = env_ref
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let (mut m_cname_ref, mut acts_cr) = env_ref.start_resolve(
        ResolveRequest::new("split-alias.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let mut saw_target_query = false;
    let cr_addrs = loop {
        if acts_cr.len() == 1 && matches!(acts_cr[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_cr).unwrap();
        }
        let sent = take_single_query(acts_cr);
        if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
            acts_cr = env_ref.respond(&mut m_cname_ref, &sent, rc, ans, auth);
        } else if sent.qname().to_lowercase() == name("split-alias.example.com.") {
            // Bare signed CNAME referral (no target A, no SOA, empty Authority).
            let cname = cname_rr("split-alias.example.com.", 120, "split-target.example.com.");
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&cname),
                hierarchy.expiration,
            );
            acts_cr = env_ref.respond(
                &mut m_cname_ref,
                &sent,
                Rcode::NoError,
                vec![cname, sig],
                Vec::new(),
            );
        } else {
            assert_eq!(
                sent.qname().to_lowercase(),
                name("split-target.example.com.")
            );
            saw_target_query = true;
            let a = a_rr("split-target.example.com.", 120, "192.0.2.141");
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&a),
                hierarchy.expiration,
            );
            acts_cr = env_ref.respond(
                &mut m_cname_ref,
                &sent,
                Rcode::NoError,
                vec![a, sig],
                Vec::new(),
            );
        }
    };
    assert!(
        saw_target_query,
        "signed split CNAME referral must chase target"
    );
    assert_eq!(cr_addrs, vec!["192.0.2.141:443".parse().unwrap()]);

    // Signed split `DNAME`-only referral (no target A, empty Authority).
    let (mut m_dname_ref, mut acts_dr) = env_ref.start_resolve(
        ResolveRequest::new("app.split-old.example.com.", 443)
            .with_address_family(AddressFamily::Ipv4Only),
    );
    let mut saw_dname_target = false;
    let dr_addrs = loop {
        if acts_dr.len() == 1 && matches!(acts_dr[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_dr).unwrap();
        }
        let sent = take_single_query(acts_dr);
        if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
            acts_dr = env_ref.respond(&mut m_dname_ref, &sent, rc, ans, auth);
        } else if sent.qname().to_lowercase() == name("app.split-old.example.com.") {
            let dname = Record::new(
                name("split-old.example.com."),
                DnsClass::In,
                120,
                Rdata::Dname(name("split-new.example.com.")),
            );
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&dname),
                hierarchy.expiration,
            );
            acts_dr = env_ref.respond(
                &mut m_dname_ref,
                &sent,
                Rcode::NoError,
                vec![dname, sig],
                Vec::new(),
            );
        } else {
            assert_eq!(
                sent.qname().to_lowercase(),
                name("app.split-new.example.com.")
            );
            saw_dname_target = true;
            let a = a_rr("app.split-new.example.com.", 120, "192.0.2.142");
            let sig = hierarchy.sign_rrset(
                &name("example.com."),
                &hierarchy.example_key,
                std::slice::from_ref(&a),
                hierarchy.expiration,
            );
            acts_dr = env_ref.respond(
                &mut m_dname_ref,
                &sent,
                Rcode::NoError,
                vec![a, sig],
                Vec::new(),
            );
        }
    };
    assert!(
        saw_dname_target,
        "signed split DNAME referral must chase synthesized target"
    );
    assert_eq!(dr_addrs, vec!["192.0.2.142:443".parse().unwrap()]);

    // 2. `BoundaryPrefix` wildcard `CNAME` (`*.example.com. CNAME target.a.example.com.`)
    //    with split-DNS `DomainRoute("a.example.com")` and parent-zone delegation
    //    `NSEC` (`a.example.com. NSEC z.example.com. NS DS NSEC RRSIG`, signed by
    //    `example.com.`) covering `b.example.com.`: MUST preserve the parent-zone
    //    delegation `NSEC` and its `example.com.` `RRSIG` so wildcard validation
    //    succeeds `Secure` and chases `vpn_srv` cleanly (RFC 4035 §§2.3, 5.3.2)!
    let mut env_del = TestEnv::new(true)
        .with_servers(vec![s1.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_del.snapshot.config = env_del
        .snapshot
        .config
        .clone()
        .with_domain_route(DomainRoute::new("a.example.com", [vpn_srv.clone()]).unwrap())
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_del.machine_config = env_del
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

    let (mut m_del, mut acts_del) = env_del.start_resolve(
        ResolveRequest::new("b.example.com.", 443).with_address_family(AddressFamily::Ipv4Only),
    );
    let del_addrs = loop {
        if acts_del.len() == 1 && matches!(acts_del[0], LookupAction::Finish(_)) {
            break expect_finish_addresses(acts_del).unwrap();
        }
        let sent = take_single_query(acts_del);
        if sent.server.addr == s1.addr {
            if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
                acts_del = env_del.respond(&mut m_del, &sent, rc, ans, auth);
            } else {
                let wc_cname = cname_rr("b.example.com.", 120, "target.a.example.com.");
                let wc_sig = hierarchy.sign_rrset_with_labels(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&wc_cname),
                    2,
                    hierarchy.expiration,
                );
                // Parent-zone delegation NSEC owned by `a.example.com.` (NO SOA bit!)
                // signed by `example.com.` covering `b.example.com.`.
                let parent_deleg_nsec = Record::new(
                    name("a.example.com."),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("z.example.com."),
                        &[
                            RecordType::Ns,
                            RecordType::Ds,
                            RecordType::Nsec,
                            RecordType::Rrsig,
                        ],
                    )),
                );
                let parent_deleg_sig = hierarchy.sign_rrset(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&parent_deleg_nsec),
                    hierarchy.expiration,
                );
                acts_del = env_del.respond(
                    &mut m_del,
                    &sent,
                    Rcode::NoError,
                    vec![wc_cname, wc_sig],
                    vec![parent_deleg_nsec, parent_deleg_sig],
                );
            }
        } else {
            assert_eq!(sent.server.addr, vpn_srv.addr);
            if sent.qname().to_lowercase() == name("a.example.com.")
                && sent.qtype() == RecordType::Ds
            {
                let nsec = Record::new(
                    name("a.example.com."),
                    DnsClass::In,
                    120,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("z.example.com."),
                        &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
                    )),
                );
                let sig = hierarchy.sign_rrset(
                    &name("example.com."),
                    &hierarchy.example_key,
                    std::slice::from_ref(&nsec),
                    hierarchy.expiration,
                );
                acts_del = env_del.respond(
                    &mut m_del,
                    &sent,
                    Rcode::NoError,
                    Vec::new(),
                    vec![nsec, sig],
                );
            } else if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
                acts_del = env_del.respond(&mut m_del, &sent, rc, ans, auth);
            } else {
                acts_del = env_del.respond(
                    &mut m_del,
                    &sent,
                    Rcode::NoError,
                    vec![a_rr("target.a.example.com.", 60, "10.1.2.3")],
                    Vec::new(),
                );
            }
        }
    };
    assert_eq!(del_addrs, vec!["10.1.2.3:443".parse().unwrap()]);

    // 3. `EndpointEmissionMode::WaitAllFamilies` + `expire_deadline`:
    //    (a) When `A` validated `Secure` (buffered) and sibling `AAAA` is
    //        waiting on OS `ProbeRoutes` (not mid-DNSSEC-validation), deadline
    //        expiry MUST flush buffered `A` and finish `Ok(())`.
    //    (b) When `A` validated `Secure` (buffered) and sibling `AAAA` is
    //        actively mid-DNSSEC-validation (`ExchangePhase::Validating`),
    //        deadline expiry MUST fail closed (`Err(Timeout)`) with zero emit.
    //    (c) Under `DnssecPolicy::Validate` + `MdnsPolicy::Rfc6762`, dual-stack
    //        `.local.` uses `Streaming` and emits `A` immediately on arrival.
    let deadline_a = env_ref.now.plus(Duration::from_secs(2));
    let (mut m_probe_dl, acts_probe_dl) = env_ref
        .start_endpoints_with_deadline(endpoint_query("probe-dl.example.com."), Some(deadline_a));
    let (q_a_pd, q_aaaa_pd) = take_dual_queries(acts_probe_dl, "probe-dl.example.com.");
    let a_pd = a_rr("probe-dl.example.com.", 120, "192.0.2.150");
    let a_pd_sig = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        std::slice::from_ref(&a_pd),
        hierarchy.expiration,
    );
    assert!(
        env_ref
            .respond(
                &mut m_probe_dl,
                &q_a_pd,
                Rcode::NoError,
                vec![a_pd, a_pd_sig],
                Vec::new(),
            )
            .is_empty()
    );
    let aaaa_pd1 = aaaa_rr("probe-dl.example.com.", 120, "2001:db8::150");
    let aaaa_pd2 = aaaa_rr("probe-dl.example.com.", 120, "2001:db8::151");
    let aaaa_pd_sig = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        &[aaaa_pd1.clone(), aaaa_pd2.clone()],
        hierarchy.expiration,
    );
    let acts_probe_start = env_ref.respond(
        &mut m_probe_dl,
        &q_aaaa_pd,
        Rcode::NoError,
        vec![aaaa_pd1, aaaa_pd2, aaaa_pd_sig],
        Vec::new(),
    );
    assert!(
        matches!(
            acts_probe_start.as_slice(),
            [LookupAction::ProbeRoutes { .. }]
        ),
        "expected pending ProbeRoutes, got {acts_probe_start:?}"
    );
    env_ref.advance(Duration::from_secs(2));
    let acts_pd_exp = env_ref.expire_deadline(&mut m_probe_dl);
    assert!(
        acts_pd_exp
            .iter()
            .any(|a| matches!(a, LookupAction::CancelRouteProbe { .. }))
            && acts_pd_exp
                .iter()
                .any(|a| matches!(a, LookupAction::EmitAnswer(_)))
            && matches!(
                acts_pd_exp.last(),
                Some(LookupAction::Finish(LookupResult::Endpoints(Ok(()))))
            ),
        "deadline during ProbeRoutes must flush validated buffered A and finish Ok(()): {acts_pd_exp:?}"
    );

    // (b) Sibling actively mid-DNSSEC-validation (`ExchangePhase::Validating`):
    //     fresh uncached `example.com.` -> `AAAA` awaits `DNSKEY` sub-query.
    let mut env_midval = TestEnv::new(true)
        .with_servers(vec![s1.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_midval.snapshot.config = env_midval
        .snapshot
        .config
        .clone()
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    env_midval.machine_config = env_midval
        .machine_config
        .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    // Seed cached A (so A buffers immediately) while AAAA must validate on wire.
    env_midval.cache.insert_positive(
        CacheKey::global(name("midval.example.com."), RecordType::A),
        PositiveEntryInput {
            records: vec![a_rr("midval.example.com.", 300, "192.0.2.155")],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder: s1.addr,
                trust_negative_responses: true,
                authenticated_data: true,
            },
        },
        env_midval.now,
    );
    let dl_midval = env_midval.now.plus(Duration::from_secs(2));
    let (mut m_midval, acts_mv) = env_midval
        .start_endpoints_with_deadline(endpoint_query("midval.example.com."), Some(dl_midval));
    let q_mv_v6 = take_single_query(acts_mv);
    let aaaa_mv = aaaa_rr("midval.example.com.", 120, "2001:db8::155");
    let aaaa_mv_sig = hierarchy.sign_rrset(
        &name("example.com."),
        &hierarchy.example_key,
        std::slice::from_ref(&aaaa_mv),
        hierarchy.expiration,
    );
    let acts_mv_sub = env_midval.respond(
        &mut m_midval,
        &q_mv_v6,
        Rcode::NoError,
        vec![aaaa_mv, aaaa_mv_sig],
        Vec::new(),
    );
    let q_mv_dnskey = take_single_query(acts_mv_sub);
    assert_eq!(q_mv_dnskey.qtype(), RecordType::Dnskey);
    env_midval.advance(Duration::from_secs(2));
    let acts_mv_exp = env_midval.expire_deadline(&mut m_midval);
    assert!(
        !acts_mv_exp
            .iter()
            .any(|a| matches!(a, LookupAction::EmitAnswer(_))),
        "deadline while sibling is mid-DNSSEC-validation must NOT leak buffered A: {acts_mv_exp:?}"
    );
    assert!(matches!(
        acts_mv_exp.last(),
        Some(LookupAction::Finish(LookupResult::Endpoints(Err(
            AioductError::Timeout
        ))))
    ));

    // (c) Dual-stack `.local.` under `Validate` + `MdnsPolicy::Rfc6762` streams `A` immediately.
    let mut env_mdns = TestEnv::new(true)
        .with_servers(vec![s1.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    env_mdns.snapshot.config = env_mdns
        .snapshot
        .config
        .clone()
        .with_mdns(MdnsPolicy::Rfc6762)
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
    let (mut m_mdns, acts_mdns) = env_mdns.start_endpoints(endpoint_query("printer.local."));
    let (q_mdns_a, _q_mdns_aaaa) = take_dual_queries(acts_mdns, "printer.local.");
    let pkt_mdns_a = encode_reply(
        &q_mdns_a.message,
        Rcode::NoError,
        false,
        vec![a_rr("printer.local.", 120, "169.254.1.5")],
        Vec::new(),
    );
    m_mdns.handle_event(
        LookupEvent::ExchangeMdnsResponse {
            id: q_mdns_a.id,
            from: "169.254.1.5:5353".parse().unwrap(),
            scope_id: 0,
            packet: &pkt_mdns_a,
            now: LookupTime::same(env_mdns.now),
        },
        &mut env_mdns.cache,
        &mut env_mdns.tracker,
        &mut env_mdns.rng,
        env_mdns.wall_now,
    );
    let acts_mdns_after = drain_actions(&mut m_mdns);
    assert!(
        acts_mdns_after
            .iter()
            .any(|a| matches!(a, LookupAction::EmitAnswer(_))),
        "mDNS dual-stack EndpointQuery must stream immediately even under DnssecPolicy::Validate"
    );

    // 4. `ValidatedExchange` attempt-budget accounting: `[S1(dead), S2(Bogus)]`
    //    with `attempts = 1` MUST NOT re-query dead `S1` (1 total query to `S1`,
    //    immediate `DnsError::DnssecValidation`), and with `attempts = 2` MUST
    //    query `S1` at most 2 total times (never 3).
    for (attempts, expected_s1_queries) in [(1u8, 1usize), (2u8, 2usize)] {
        let mut env_b = TestEnv::new(true)
            .with_servers(vec![s1.clone(), s2.clone()])
            .with_cache_config(DnsCacheConfig::default().with_max_entries(64));
        env_b.snapshot.config = env_b
            .snapshot
            .config
            .clone()
            .with_attempts(attempts)
            .with_dnssec(DnssecPolicy::Validate)
            .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
        env_b.machine_config = env_b
            .machine_config
            .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));

        let (mut m_b, mut acts_b) = env_b.start_resolve(
            ResolveRequest::new("budget.example.com.", 443)
                .with_address_family(AddressFamily::Ipv4Only),
        );
        let mut s1_queries = 0usize;
        let err_b = loop {
            if acts_b.len() == 1 && matches!(acts_b[0], LookupAction::Finish(_)) {
                break expect_finish_addresses(acts_b).unwrap_err();
            }
            let sent = take_single_query(acts_b);
            if sent.server.addr == s1.addr {
                s1_queries += 1;
                env_b.advance(Duration::from_secs(5));
                acts_b = env_b.timeout(&mut m_b, sent.id);
            } else if let Some((rc, ans, auth)) = hierarchy.answer_chain_subquery(&sent.message) {
                acts_b = env_b.respond(&mut m_b, &sent, rc, ans, auth);
            } else {
                // Unsigned response in signed zone -> Bogus(MissingRrsig).
                acts_b = env_b.respond(
                    &mut m_b,
                    &sent,
                    Rcode::NoError,
                    vec![a_rr("budget.example.com.", 60, "192.0.2.199")],
                    Vec::new(),
                );
            }
        };
        assert_eq!(
            s1_queries, expected_s1_queries,
            "dead S1 must not exceed configured attempts={attempts}"
        );
        assert_eq!(
            err_b.dns().and_then(DnsError::dnssec_validation_kind),
            Some(DnssecValidationKind::MissingRrsig)
        );
    }
}

#[test]
fn divergent_execution_and_store_clocks_anchor_cache_ttl_and_deadlines_separately() {
    let mut env = TestEnv::new(true).with_cache_config(
        DnsCacheConfig::default()
            .with_max_entries(16)
            .with_stale_grace(Duration::from_secs(60)),
    );
    let exec_t0 = MonoTime::ZERO;
    let store_t0 = MonoTime::ZERO.plus(Duration::from_secs(5_000));

    // 1. EndpointQuery: deadlines live on `execution`, cached `valid_until` lives on `store`.
    let mut ep_machine = LookupMachine::new(
        endpoints_mode(EndpointQuery {
            host: "split-clock.example.test".to_owned(),
            port: 443,
            address_family: AddressFamily::Ipv4Only,
            selection: EndpointSelection::Initial,
            timeout: None,
        }),
        Some(exec_t0.plus(Duration::from_secs(3))),
        env.current(),
        env.machine_config.clone(),
    );
    ep_machine.start(
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        LookupTime {
            execution: exec_t0,
            store: store_t0,
        },
        env.wall_now,
    );
    let sent = take_single_query(drain_actions(&mut ep_machine));
    assert_eq!(sent.deadline, exec_t0.plus(Duration::from_secs(3)));

    let reply_pkt = encode_reply(
        &sent.message,
        Rcode::NoError,
        false,
        vec![a_rr("split-clock.example.test.", 60, "192.0.2.88")],
        Vec::new(),
    );
    let store_t1 = store_t0.plus(Duration::from_millis(200));
    ep_machine.handle_event(
        LookupEvent::ExchangeResponse {
            id: sent.id,
            from: sent.server.addr,
            transport: sent.transport.kind(),
            packet: &reply_pkt,
            now: LookupTime {
                execution: exec_t0.plus(Duration::from_millis(200)),
                store: store_t1,
            },
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let actions = drain_actions(&mut ep_machine);
    let emitted = actions
        .into_iter()
        .find_map(|a| match a {
            LookupAction::EmitAnswer(ans) => Some(ans),
            _ => None,
        })
        .expect("expected EmitAnswer");
    assert_eq!(
        emitted.valid_until,
        Some(store_t1.plus(Duration::from_secs(60)))
    );
    assert_eq!(
        emitted.into_public(store_t1).ttl,
        Some(Duration::from_secs(60))
    );

    // 2. Subsequent lookup with wildly diverged execution time (10000s) but fresh store
    //    time (`store_t1 + 30s`) hits cache with zero wire queries.
    let mut cached_machine = LookupMachine::new(
        resolve_mode(
            ResolveRequest::new("split-clock.example.test", 443)
                .with_address_family(AddressFamily::Ipv4Only),
        ),
        None,
        env.current(),
        env.machine_config.clone(),
    );
    cached_machine.start(
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        LookupTime {
            execution: MonoTime::ZERO.plus(Duration::from_secs(10_000)),
            store: store_t1.plus(Duration::from_secs(30)),
        },
        env.wall_now,
    );
    let cached_addrs = expect_finish_addresses(drain_actions(&mut cached_machine)).unwrap();
    assert_eq!(cached_addrs, vec!["192.0.2.88:443".parse().unwrap()]);

    // 3. Past 60s on `store` time (`store_t1 + 61s`), cache misses; when upstream fails
    //    before execution deadline, serve-stale returns the stale address from `store` grace.
    let mut stale_machine = LookupMachine::new(
        resolve_mode(
            ResolveRequest::new("split-clock.example.test", 443)
                .with_address_family(AddressFamily::Ipv4Only),
        ),
        Some(exec_t0.plus(Duration::from_secs(3))),
        env.current(),
        env.machine_config.clone(),
    );
    stale_machine.start(
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        LookupTime {
            execution: exec_t0,
            store: store_t1.plus(Duration::from_secs(61)),
        },
        env.wall_now,
    );
    let stale_sent = take_single_query(drain_actions(&mut stale_machine));
    let servfail = encode_reply(
        &stale_sent.message,
        Rcode::ServFail,
        false,
        Vec::new(),
        Vec::new(),
    );
    stale_machine.handle_event(
        LookupEvent::ExchangeResponse {
            id: stale_sent.id,
            from: stale_sent.server.addr,
            transport: stale_sent.transport.kind(),
            packet: &servfail,
            now: LookupTime {
                execution: exec_t0.plus(Duration::from_millis(100)),
                store: store_t1.plus(Duration::from_secs(61)),
            },
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let stale_addrs = expect_finish_addresses(drain_actions(&mut stale_machine)).unwrap();
    assert_eq!(stale_addrs, vec!["192.0.2.88:443".parse().unwrap()]);
}

#[test]
fn doh3_lookup_age_deduction_and_pre_query_service_binding_protection() {
    let doh3_srv = NameServer::doh3_for_test(
        "192.0.2.43:443".parse().unwrap(),
        "https://dns.doh3.example/dns-query",
    )
    .unwrap();
    let mut env = TestEnv::new(true)
        .with_servers(vec![doh3_srv.clone()])
        .with_cache_config(DnsCacheConfig::default().with_max_entries(64));

    // RFC 9460 §3.1: DoH3 routes are cryptographically protected for HTTPS pre-query checks.
    assert!(is_service_binding_pre_query_protected(
        &ServiceBindingQuery::https("app.example.com", 443),
        &env.snapshot,
        &env.view,
    ));

    let mut eq = endpoint_query("aged-doh3.example.com.");
    eq.address_family = AddressFamily::Ipv4Only;
    let (mut machine, acts) = env.start_endpoints(eq);
    let sent = take_single_query(acts);
    assert!(matches!(sent.transport, QueryTransport::DoH3 { .. }));
    let wire = encode_reply(
        &sent.message,
        Rcode::NoError,
        false,
        vec![a_rr("aged-doh3.example.com.", 60, "192.0.2.143")],
        Vec::new(),
    );
    machine.handle_event(
        LookupEvent::ExchangeDoh3Response {
            id: sent.id,
            from: doh3_srv.addr,
            packet: &wire,
            age_secs: 20,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let answer = expect_single_answer_and_finish(drain_actions(&mut machine));
    assert_eq!(
        answer.valid_until,
        Some(env.now.plus(Duration::from_secs(40)))
    );
    assert!(matches!(
        answer.outcome,
        EndpointOutcome::Addresses(ref addrs)
            if addrs == &["192.0.2.143:8443".parse::<SocketAddr>().unwrap()]
    ));
    assert_eq!(
        answer.into_public(env.now).ttl,
        Some(Duration::from_secs(40))
    );
}

#[test]
fn trusted_soa_less_nxdomain_evicts_cached_answer_rank_siblings() {
    let mut env =
        TestEnv::new(true).with_cache_config(DnsCacheConfig::default().with_max_entries(64));
    let owner = Name::from_ascii("gone-no-soa.example.com.").unwrap();
    let responder = env.snapshot.config.name_servers[0].addr;

    // Seed an Answer-rank A record in cache.
    env.cache.insert_positive(
        CacheKey::global(owner.clone(), RecordType::A),
        PositiveEntryInput {
            records: vec![a_rr("gone-no-soa.example.com.", 300, "192.0.2.55")],
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder,
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env.now,
    );
    assert!(
        env.cache
            .lookup(&CacheKey::global(owner.clone(), RecordType::A), env.now)
            .is_some()
    );

    // Issue an IPv6-only lookup and reply with a trusted SOA-less NXDOMAIN.
    let mut eq = endpoint_query("gone-no-soa.example.com.");
    eq.address_family = AddressFamily::Ipv6Only;
    let (mut machine, acts) = env.start_endpoints(eq);
    let sent = take_single_query(acts);
    let nx_no_soa = encode_reply(
        &sent.message,
        Rcode::NxDomain,
        false,
        Vec::new(),
        Vec::new(),
    );
    machine.handle_event(
        LookupEvent::ExchangeResponse {
            id: sent.id,
            from: sent.server.addr,
            transport: sent.transport.kind(),
            packet: &nx_no_soa,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let _ = drain_actions(&mut machine);

    // RFC 2308 §2.1: even without a cacheable SOA, a trusted NXDOMAIN on AAAA
    // MUST evict stale Answer-rank A entries at `(owner, Global)`.
    assert!(
        env.cache
            .lookup(&CacheKey::global(owner.clone(), RecordType::A), env.now)
            .is_none(),
        "trusted SOA-less NXDOMAIN must evict cached Answer-rank sibling A"
    );

    // RFC 2308 §§2.1-2.2: a trusted SOA-less NODATA (`RCODE=NOERROR`) proves
    // the owner exists and MUST evict a stale cross-type cached NXDOMAIN.
    let soa = soa_rr("example.com.", 300, 300);
    let _ = env.cache.insert_negative(
        CacheKey::global(owner.clone(), RecordType::A),
        NegativeEntryInput {
            kind: NegativeKind::NxDomain,
            target_name: &owner,
            soa_record: Some(&soa),
            chain_min_ttl: None,
            meta: CacheEntryMeta {
                responder,
                trust_negative_responses: true,
                authenticated_data: false,
            },
        },
        env.now,
    );
    assert!(env.cache.has_fresh_answer_rank_nxdomain_for_owner(
        &owner,
        &CacheScope::Global,
        env.now
    ));
    let mut eq2 = endpoint_query("gone-no-soa.example.com.");
    eq2.address_family = AddressFamily::Ipv6Only;
    let (mut machine2, acts2) = env.start_endpoints(eq2);
    let sent2 = take_single_query(acts2);
    let nodata_no_soa = encode_reply(
        &sent2.message,
        Rcode::NoError,
        false,
        Vec::new(),
        Vec::new(),
    );
    machine2.handle_event(
        LookupEvent::ExchangeResponse {
            id: sent2.id,
            from: sent2.server.addr,
            transport: sent2.transport.kind(),
            packet: &nodata_no_soa,
            now: LookupTime::same(env.now),
        },
        &mut env.cache,
        &mut env.tracker,
        &mut env.rng,
        env.wall_now,
    );
    let _ = drain_actions(&mut machine2);
    assert!(
        !env.cache
            .has_fresh_answer_rank_nxdomain_for_owner(&owner, &CacheScope::Global, env.now),
        "trusted SOA-less NODATA must evict stale cross-type NXDOMAIN"
    );
}
